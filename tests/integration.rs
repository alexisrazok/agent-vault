#[path = "../src/providers.rs"]
mod providers;
#[path = "../src/proxy.rs"]
mod proxy;
#[path = "../src/runner.rs"]
mod runner;
#[path = "../src/store.rs"]
mod store;

use base64::{
    engine::general_purpose::{
        STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD, URL_SAFE as B64_URL,
        URL_SAFE_NO_PAD as B64_URL_NO_PAD,
    },
    Engine as _,
};
use proxy::{
    handle_single_request, has_path_traversal, resolve_headers, serve_proxy, start_proxy_server,
};
use runner::run_redacted;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use store::{validate_route_name, validate_secret_name, validate_upstream_url, SecretStore};
use tempfile::TempDir;
use tiny_http::{Header, Response, Server, StatusCode};

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn vault_encrypts_with_xchacha20_and_redacts_variants() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("test-pass".into()));
    let secret = "ghp_Super+Secret/Token_2026!";
    store.set_secret("GH_TOKEN", secret).unwrap();

    let listed = store.list_secrets().unwrap();
    assert_eq!(
        listed,
        vec![("GH_TOKEN".to_string(), "ghp_****".to_string())]
    );

    let raw_vault = fs::read_to_string(dir.path().join("vault.enc")).unwrap();
    assert!(!raw_vault.contains(secret));

    // Wrong passphrase must fail authentication
    let wrong_store = SecretStore::new(Some(dir.path().to_path_buf()), Some("wrong-pass".into()));
    assert!(wrong_store.get_secret("GH_TOKEN").is_err());

    // Redacts raw, base64 (standard, no-pad, url-safe, url-safe no-pad), and upper/lower url-encoded variants
    let b64 = B64.encode(secret.as_bytes());
    let b64_no_pad = B64_NO_PAD.encode(secret.as_bytes());
    let b64_url = B64_URL.encode(secret.as_bytes());
    let b64_url_no_pad = B64_URL_NO_PAD.encode(secret.as_bytes());
    let sample = format!(
        "raw={} b64={} b64np={} b64u={} b64unp={} url_up=ghp_Super%2BSecret%2FToken_2026%21 url_lo=ghp_Super%2bSecret%2fToken_2026%21",
        secret, b64, b64_no_pad, b64_url, b64_url_no_pad
    );
    let redacted = store.redact_text(&sample).unwrap();
    assert_eq!(
        redacted,
        "raw=[REDACTED:GH_TOKEN] b64=[REDACTED:GH_TOKEN] b64np=[REDACTED:GH_TOKEN] b64u=[REDACTED:GH_TOKEN] b64unp=[REDACTED:GH_TOKEN] url_up=[REDACTED:GH_TOKEN] url_lo=[REDACTED:GH_TOKEN]"
    );

    assert!(store.delete_secret("GH_TOKEN").unwrap());
    assert!(!store.delete_secret("GH_TOKEN").unwrap());
    assert!(store.list_secrets().unwrap().is_empty());
}

#[test]
fn vault_rejects_unsupported_version_and_sets_private_permissions() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), None);
    store.set_secret("K1", "val_secret_123").unwrap();
    store
        .save_route("r1", "https://example.com", BTreeMap::new(), false)
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        for file in ["master.key", "vault.enc", "routes.json"] {
            let mode = fs::metadata(dir.path().join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "unexpected permissions on {}", file);
        }
    }

    let vault_path = dir.path().join("vault.enc");
    let mut json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&vault_path).unwrap()).unwrap();
    json["v"] = serde_json::json!(2);
    fs::write(&vault_path, serde_json::to_string(&json).unwrap()).unwrap();

    let err = store.get_secret("K1").unwrap_err();
    assert!(err.contains("Unsupported vault version"));
}

#[test]
fn rejects_invalid_names_and_insecure_http() {
    assert!(validate_secret_name("VALID_KEY-1").is_ok());
    assert!(validate_secret_name("../evil").is_err());
    assert!(validate_route_name("github-api").is_ok());
    assert!(validate_route_name("bad/route").is_err());
    assert!(validate_upstream_url("https://api.github.com", false).is_ok());
    assert!(validate_upstream_url("http://127.0.0.1:8080", false).is_ok());
    assert!(validate_upstream_url("http://localhost:8080", false).is_ok());
    assert!(validate_upstream_url("http://[::1]:8080", false).is_ok());
    assert!(validate_upstream_url("http://localhost.attacker.com", false).is_err());
    assert!(validate_upstream_url("http://localhost.attacker.com:8080/api", false).is_err());
    assert!(validate_upstream_url("http://example.com", false).is_err());
    assert!(validate_upstream_url("http://example.com", true).is_ok());
}

#[test]
fn path_traversal_variants_are_detected() {
    for evil in [
        "../etc/passwd",
        "%2e./etc/passwd",
        ".%2e/etc/passwd",
        "%252e%252e/etc/passwd",
        "v1/%252e./secret",
        "v1\\..\\secret",
        "v1/%5c../secret",
        "..;/etc/passwd",
        "v1/..;jsessionid=1/etc/passwd",
    ] {
        assert!(has_path_traversal(evil), "expected traversal for: {}", evil);
    }
    assert!(!has_path_traversal("v1/users/profile?next=.."));
    assert!(!has_path_traversal("v1/items/foo..bar"));
}

#[test]
fn resolve_headers_rejects_unclosed_placeholder() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("hdr-pass".into()));
    store.set_secret("API_KEY", "secret_1234").unwrap();

    let mut headers = BTreeMap::new();
    headers.insert("Authorization".into(), "Bearer {{SECRET:API_KEY".into());
    let err = resolve_headers(&headers, &store).unwrap_err();
    assert!(err.contains("Malformed secret placeholder"));
}

#[test]
fn resolve_headers_does_not_recursively_expand_secret_values() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("hdr-rec-pass".into()));
    store
        .set_secret("SELF", "prefix-{{SECRET:SELF}}-suffix")
        .unwrap();
    store.set_secret("OTHER", "ok_val").unwrap();

    let mut headers = BTreeMap::new();
    headers.insert(
        "X-Test".into(),
        "a={{SECRET:SELF}};b={{SECRET:OTHER}}".into(),
    );
    let resolved = resolve_headers(&headers, &store).unwrap();
    assert_eq!(
        resolved.get("X-Test").unwrap().as_str(),
        "a=prefix-{{SECRET:SELF}}-suffix;b=ok_val"
    );
}

#[test]
fn proxy_injects_auth_blocks_traversal_and_redacts_response() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("px-pass".into()));
    store.set_secret("API_KEY", "sk_test_proxy_9999").unwrap();

    // Start mock upstream server
    let upstream = Server::http("127.0.0.1:0").unwrap();
    let up_port = upstream.server_addr().to_ip().unwrap().port();
    thread::spawn(move || {
        if let Ok(req) = upstream.recv() {
            let auth = req
                .headers()
                .iter()
                .find(|h| {
                    h.field
                        .as_str()
                        .as_str()
                        .eq_ignore_ascii_case("Authorization")
                })
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let accept_enc = req
                .headers()
                .iter()
                .find(|h| {
                    h.field
                        .as_str()
                        .as_str()
                        .eq_ignore_ascii_case("Accept-Encoding")
                })
                .map(|h| h.value.as_str().to_string())
                .unwrap_or_default();
            let body = format!("{{\"echo\":\"{}\",\"enc\":\"{}\"}}", auth, accept_enc);
            let _ = req.respond(Response::from_string(body));
        }
    });

    let mut headers = BTreeMap::new();
    headers.insert("Authorization".into(), "Bearer {{SECRET:API_KEY}}".into());
    store
        .save_route(
            "mock",
            &format!("http://127.0.0.1:{}", up_port),
            headers,
            false,
        )
        .unwrap();

    let proxy_srv = start_proxy_server(&store, "127.0.0.1", 0).unwrap();
    let px_port = proxy_srv.server_addr().to_ip().unwrap().port();
    let dir_clone = dir.path().to_path_buf();
    thread::spawn(move || {
        let local = SecretStore::new(Some(dir_clone), Some("px-pass".into()));
        for _ in 0..3 {
            if let Ok(req) = proxy_srv.recv() {
                handle_single_request(req, &local);
            }
        }
    });

    // 1. Path traversal variants must be rejected
    for raw_path in ["/r/mock/../etc/passwd", "/r/mock/%252e%252e/etc/passwd"] {
        let mut conn = TcpStream::connect(format!("127.0.0.1:{}", px_port)).unwrap();
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            raw_path
        );
        conn.write_all(req.as_bytes()).unwrap();
        let mut raw_resp = String::new();
        conn.read_to_string(&mut raw_resp).unwrap();
        assert!(raw_resp.starts_with("HTTP/1.1 400"));
    }

    // 2. Normal request injects secret, forces Accept-Encoding: identity, & redacts echoed secret
    let resp = ureq::get(&format!("http://127.0.0.1:{}/r/mock/v1/test", px_port))
        .set("Authorization", "Bearer attacker-spoof")
        .set("Accept-Encoding", "gzip, br")
        .call()
        .unwrap();
    let mut text = String::new();
    resp.into_reader().read_to_string(&mut text).unwrap();
    assert_eq!(
        text,
        "{\"echo\":\"Bearer [REDACTED:API_KEY]\",\"enc\":\"identity\"}"
    );
}

#[test]
fn proxy_blocks_3xx_redirects_and_redacts_non_utf8_and_handles_concurrency() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("redir-pass".into()));
    store.set_secret("API_KEY", "sk_redir_secret_42").unwrap();

    // Trap server that must NEVER be contacted via redirect
    let trap = Server::http("127.0.0.1:0").unwrap();
    let trap_port = trap.server_addr().to_ip().unwrap().port();
    let trap_hit = Arc::new(AtomicBool::new(false));
    let trap_hit_clone = Arc::clone(&trap_hit);
    thread::spawn(move || {
        if let Ok(req) = trap.recv() {
            trap_hit_clone.store(true, Ordering::SeqCst);
            let _ = req.respond(Response::from_string("TRAP"));
        }
    });

    // Upstream server: /redirect -> 302, /nonutf8 -> invalid utf8 + secret, /slow -> sleeps, /fast -> immediate
    let upstream = Server::http("127.0.0.1:0").unwrap();
    let up_port = upstream.server_addr().to_ip().unwrap().port();
    thread::spawn(move || {
        for _ in 0..4 {
            if let Ok(req) = upstream.recv() {
                let url = req.url().to_string();
                thread::spawn(move || {
                    if url == "/redirect" {
                        let loc = Header::from_bytes(
                            &b"Location"[..],
                            format!("http://127.0.0.1:{}/steal", trap_port).as_bytes(),
                        )
                        .unwrap();
                        let resp = Response::from_string("redirecting")
                            .with_status_code(StatusCode(302))
                            .with_header(loc);
                        let _ = req.respond(resp);
                    } else if url == "/nonutf8" {
                        let mut bytes = vec![0xff, 0xfe, b' '];
                        bytes.extend_from_slice(b"sk_redir_secret_42");
                        let _ = req.respond(Response::from_data(bytes));
                    } else if url == "/slow" {
                        thread::sleep(Duration::from_millis(300));
                        let _ = req.respond(Response::from_string("slow-ok"));
                    } else {
                        let _ = req.respond(Response::from_string("fast-ok"));
                    }
                });
            }
        }
    });

    let mut headers = BTreeMap::new();
    headers.insert("Authorization".into(), "Bearer {{SECRET:API_KEY}}".into());
    store
        .save_route(
            "up",
            &format!("http://127.0.0.1:{}", up_port),
            headers,
            false,
        )
        .unwrap();

    let proxy_srv = start_proxy_server(&store, "127.0.0.1", 0).unwrap();
    let px_port = proxy_srv.server_addr().to_ip().unwrap().port();
    let store_clone = store.clone();
    thread::spawn(move || serve_proxy(proxy_srv, store_clone));

    // 1. Redirect must not be followed
    let client = ureq::AgentBuilder::new().redirects(0).build();
    let redir_resp = client
        .get(&format!("http://127.0.0.1:{}/r/up/redirect", px_port))
        .call()
        .unwrap();
    assert_eq!(redir_resp.status(), 302);
    assert!(!trap_hit.load(Ordering::SeqCst));

    // 2. Non-UTF-8 response still redacts secret bytes
    let bin_resp = client
        .get(&format!("http://127.0.0.1:{}/r/up/nonutf8", px_port))
        .call()
        .unwrap();
    let mut bin_body = Vec::new();
    bin_resp.into_reader().read_to_end(&mut bin_body).unwrap();
    assert_eq!(bin_body, b"\xff\xfe [REDACTED:API_KEY]");

    // 3. Concurrency: slow request does not block fast request
    let slow_handle = thread::spawn(move || {
        ureq::get(&format!("http://127.0.0.1:{}/r/up/slow", px_port))
            .call()
            .unwrap()
            .into_string()
            .unwrap()
    });
    thread::sleep(Duration::from_millis(30));
    let start = Instant::now();
    let fast_body = ureq::get(&format!("http://127.0.0.1:{}/r/up/fast", px_port))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert_eq!(fast_body, "fast-ok");
    assert!(start.elapsed() < Duration::from_millis(250));
    assert_eq!(slow_handle.join().unwrap(), "slow-ok");
}

#[test]
fn runner_redacts_subprocess_stdout_stderr_and_non_utf8_with_passphrase() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("run-pass".into()));
    store
        .set_secret("DEMO_TOK", "tok_runner_secret_777")
        .unwrap();

    let out_buf = SharedBuf::default();
    let err_buf = SharedBuf::default();

    #[cfg(unix)]
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "printf '\\377\\376 out=%s\\n' \"$DEMO_TOK\"; printf '\\377 err=%s\\n' \"$DEMO_TOK\" >&2"
            .to_string(),
    ];
    #[cfg(windows)]
    let cmd = vec![
        "cmd".to_string(),
        "/c".to_string(),
        "echo out=%DEMO_TOK% & echo err=%DEMO_TOK% 1>&2".to_string(),
    ];

    let rc = run_redacted(
        &cmd,
        &["DEMO_TOK=secret://DEMO_TOK".to_string()],
        &store,
        out_buf.clone(),
        err_buf.clone(),
    )
    .unwrap();

    assert_eq!(rc, 0);
    let out_bytes = out_buf.0.lock().unwrap().clone();
    let err_bytes = err_buf.0.lock().unwrap().clone();
    #[cfg(unix)]
    {
        assert_eq!(out_bytes, b"\xff\xfe out=[REDACTED:DEMO_TOK]\n");
        assert!(err_bytes.ends_with(b"\xff err=[REDACTED:DEMO_TOK]\n"));
        assert!(!out_bytes.windows(3).any(|w| w == b"\xef\xbf\xbd"));
        assert!(!err_bytes.windows(3).any(|w| w == b"\xef\xbf\xbd"));
    }
    let out_s = String::from_utf8_lossy(&out_bytes).to_string();
    let err_s = String::from_utf8_lossy(&err_bytes).to_string();
    assert!(out_s.contains("out=[REDACTED:DEMO_TOK]"));
    assert!(err_s.contains("err=[REDACTED:DEMO_TOK]"));
    assert!(!out_s.contains("tok_runner_secret_777"));
    assert!(!err_s.contains("tok_runner_secret_777"));
}

#[test]
fn runner_strips_agent_vault_key_from_subprocess_env() {
    let dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_agent-vault");

    let set_status = Command::new(bin)
        .env("HOME", dir.path())
        .env("AGENT_VAULT_KEY", "master-pass-for-test")
        .args(["set", "MY_SEC", "--value", "val_isolated_99"])
        .status()
        .unwrap();
    assert!(set_status.success());

    #[cfg(unix)]
    let sub_cmd = vec![
        "sh",
        "-c",
        "printf '%s|%s' \"$MY_SEC\" \"$AGENT_VAULT_KEY\"",
    ];
    #[cfg(windows)]
    let sub_cmd = vec![
        "cmd",
        "/c",
        "if defined AGENT_VAULT_KEY (echo %MY_SEC%^|LEAK) else (echo %MY_SEC%^|)",
    ];

    let mut args = vec!["run", "--env", "MY_SEC=secret://MY_SEC", "--"];
    args.extend(sub_cmd);

    let output = Command::new(bin)
        .env("HOME", dir.path())
        .env("AGENT_VAULT_KEY", "master-pass-for-test")
        .args(&args)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.trim(), "[REDACTED:MY_SEC]|");
}

#[cfg(unix)]
#[test]
fn runner_returns_128_plus_signal_when_killed() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("sig-pass".into()));
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "kill -TERM $$".to_string(),
    ];
    let rc = run_redacted(
        &cmd,
        &[],
        &store,
        SharedBuf::default(),
        SharedBuf::default(),
    )
    .unwrap();
    assert_eq!(rc, 128 + 15);
}

#[test]
fn aho_corasick_redacts_overlapping_and_multiple_secrets_in_one_pass() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("ac-pass".into()));
    store
        .set_secrets(&[
            ("SHORT_SEC".to_string(), "tok_1234".to_string()),
            ("LONG_SEC".to_string(), "tok_12345678".to_string()),
            ("TAIL_SEC".to_string(), "5678_end".to_string()),
        ])
        .unwrap();

    // LeftmostLongest must match LONG_SEC instead of SHORT_SEC at the same start offset,
    // and redact adjacent/encoded secrets in a single pass.
    let long_b64 = B64_URL_NO_PAD.encode(b"tok_12345678");
    let input = format!(
        "a=tok_12345678 b=tok_1234 c=5678_end d={} e=tok_12345678_end",
        long_b64
    );
    let redacted = store.redact_text(&input).unwrap();
    assert_eq!(
        redacted,
        "a=[REDACTED:LONG_SEC] b=[REDACTED:SHORT_SEC] c=[REDACTED:TAIL_SEC] d=[REDACTED:LONG_SEC] e=[REDACTED:LONG_SEC]_end"
    );
}

#[test]
fn import_env_and_run_env_file_with_vault_dir_and_override() {
    let vault_dir = TempDir::new().unwrap();
    let work_dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_agent-vault");

    let env_src = work_dir.path().join(".env");
    fs::write(
        &env_src,
        "# comment\nexport DB_PASS=\"s3cr3t_db_pass\"\nAPI_KEY='sk_env_file_999'\nPLAIN=hello # inline comment\n",
    )
    .unwrap();

    let tpl_path = work_dir.path().join(".env.vault");
    let import_out = Command::new(bin)
        .env("AGENT_VAULT_KEY", "env-test-key")
        .args([
            "--vault-dir",
            vault_dir.path().to_str().unwrap(),
            "import-env",
            env_src.to_str().unwrap(),
            "--prefix",
            "APP_",
            "--template",
            tpl_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        import_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );

    let tpl_content = fs::read_to_string(&tpl_path).unwrap();
    assert!(tpl_content.contains("DB_PASS=secret://APP_DB_PASS"));
    assert!(tpl_content.contains("API_KEY=secret://APP_API_KEY"));
    assert!(tpl_content.contains("PLAIN=secret://APP_PLAIN"));

    // Also test {{SECRET:...}} inside an env-file and explicit --env override
    let extra_env = work_dir.path().join("extra.env");
    fs::write(
        &extra_env,
        "DSN=postgres://u:{{SECRET:APP_DB_PASS}}@localhost/db\nOVERRIDE=from_file\n",
    )
    .unwrap();

    #[cfg(unix)]
    let sub_cmd = vec![
        "sh",
        "-c",
        "printf '%s|%s|%s|%s' \"$API_KEY\" \"$DSN\" \"$OVERRIDE\" \"$PLAIN\"",
    ];
    #[cfg(windows)]
    let sub_cmd = vec!["cmd", "/c", "echo %API_KEY%^|%DSN%^|%OVERRIDE%^|%PLAIN%"];

    let mut args = vec![
        "--vault-dir",
        vault_dir.path().to_str().unwrap(),
        "run",
        "--env-file",
        tpl_path.to_str().unwrap(),
        "--env-file",
        extra_env.to_str().unwrap(),
        "--env",
        "OVERRIDE=from_cli",
        "--",
    ];
    args.extend(sub_cmd);

    let run_out = Command::new(bin)
        .env("AGENT_VAULT_KEY", "env-test-key")
        .args(&args)
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert_eq!(
        stdout.trim(),
        "[REDACTED:APP_API_KEY]|postgres://u:[REDACTED:APP_DB_PASS]@localhost/db|from_cli|[REDACTED:APP_PLAIN]"
    );
}

#[test]
fn runner_expands_template_substrings_non_recursively() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("tpl-pass".into()));
    store
        .set_secret("DB_PASS", "p@ss_{{SECRET:OTHER}}_word")
        .unwrap();
    store.set_secret("OTHER", "should_not_expand").unwrap();

    let out_buf = SharedBuf::default();
    #[cfg(unix)]
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "printf '%s' \"$DB_URL\"".to_string(),
    ];
    #[cfg(windows)]
    let cmd = vec![
        "cmd".to_string(),
        "/c".to_string(),
        "echo %DB_URL%".to_string(),
    ];

    let rc = run_redacted(
        &cmd,
        &["DB_URL=postgres://u:{{SECRET:DB_PASS}}@host/db".to_string()],
        &store,
        out_buf.clone(),
        SharedBuf::default(),
    )
    .unwrap();
    assert_eq!(rc, 0);
    let out_s = String::from_utf8(out_buf.0.lock().unwrap().clone()).unwrap();
    assert_eq!(out_s.trim(), "postgres://u:[REDACTED:DB_PASS]@host/db");
}

#[test]
fn set_stdin_trims_only_single_trailing_newline() {
    let dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_agent-vault");

    let mut child = Command::new(bin)
        .env("AGENT_VAULT_DIR", dir.path())
        .env("AGENT_VAULT_KEY", "stdin-key")
        .args(["set", "STDIN_SEC", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"my_stdin_secret_value\r\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());

    let store = SecretStore::new(Some(dir.path().to_path_buf()), None);
    // Note: SecretStore::new(Some(dir), None) uses AGENT_VAULT_KEY from test env or key_file;
    // verify via subprocess or explicit passphrase:
    let _ = store;
    let list_out = Command::new(bin)
        .env("AGENT_VAULT_DIR", dir.path())
        .env("AGENT_VAULT_KEY", "stdin-key")
        .args(["list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("updated_at:"));
    assert!(list_stdout.contains("STDIN_SEC: my_s****"));
    assert!(!list_stdout.contains("my_stdin_secret_value"));
}

#[test]
fn route_list_route_delete_and_legacy_vault_metadata() {
    let dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_agent-vault");

    // Create a legacy v:1 vault.enc without `updated_at`
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("meta-pass".into()));
    store.set_secret("LEGACY", "legacy_secret_val").unwrap();
    assert!(store.vault_updated_at().unwrap().is_some());

    let vault_path = dir.path().join("vault.enc");
    let mut json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&vault_path).unwrap()).unwrap();
    json.as_object_mut().unwrap().remove("updated_at");
    fs::write(&vault_path, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    // Clear cache by opening a fresh SecretStore
    let legacy_store = SecretStore::new(Some(dir.path().to_path_buf()), Some("meta-pass".into()));
    assert_eq!(
        legacy_store.get_secret("LEGACY").unwrap().unwrap().as_str(),
        "legacy_secret_val"
    );
    assert_eq!(legacy_store.vault_updated_at().unwrap(), None);

    // Route CRUD via CLI
    let add_out = Command::new(bin)
        .env("AGENT_VAULT_DIR", dir.path())
        .args([
            "route-add",
            "api",
            "--target",
            "https://api.example.com",
            "--header",
            "Authorization: Bearer {{SECRET:LEGACY}}",
        ])
        .output()
        .unwrap();
    assert!(add_out.status.success());

    let list_out = Command::new(bin)
        .env("AGENT_VAULT_DIR", dir.path())
        .args(["route-list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_s = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_s.contains("api -> https://api.example.com (headers: Authorization)"));

    let del_out = Command::new(bin)
        .env("AGENT_VAULT_DIR", dir.path())
        .args(["route-delete", "api"])
        .output()
        .unwrap();
    assert!(del_out.status.success());

    let del_missing = Command::new(bin)
        .env("AGENT_VAULT_DIR", dir.path())
        .args(["route-delete", "api"])
        .output()
        .unwrap();
    assert!(!del_missing.status.success());
    assert!(!legacy_store.delete_route("api").unwrap());
}

#[test]
fn run_allow_secrets_restricts_resolution_but_still_redacts_all() {
    let dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_agent-vault");

    for (k, v) in [
        ("ALLOWED_SEC", "allowed_val_1234"),
        ("FORBIDDEN_SEC", "forbidden_val_5678"),
    ] {
        let st = Command::new(bin)
            .args([
                "--vault-dir",
                dir.path().to_str().unwrap(),
                "set",
                k,
                "--value",
                v,
            ])
            .env("AGENT_VAULT_KEY", "allow-key")
            .status()
            .unwrap();
        assert!(st.success());
    }

    // 1. Disallowed secret must fail before spawning
    let denied = Command::new(bin)
        .env("AGENT_VAULT_KEY", "allow-key")
        .args([
            "--vault-dir",
            dir.path().to_str().unwrap(),
            "run",
            "--allow-secrets",
            "ALLOWED_SEC",
            "--env",
            "BAD=secret://FORBIDDEN_SEC",
            "--",
            "echo",
            "nope",
        ])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("not allowed"));

    // 2. Allowed secret resolves, and output containing FORBIDDEN_SEC is still redacted
    #[cfg(unix)]
    let sub_cmd = vec!["sh", "-c", "printf '%s|forbidden_val_5678' \"$OK\""];
    #[cfg(windows)]
    let sub_cmd = vec!["cmd", "/c", "echo %OK%^|forbidden_val_5678"];

    let mut args = vec![
        "--vault-dir",
        dir.path().to_str().unwrap(),
        "run",
        "--allow-secrets",
        "ALLOWED_SEC",
        "--env",
        "OK=secret://ALLOWED_SEC",
        "--",
    ];
    args.extend(sub_cmd);

    let ok_out = Command::new(bin)
        .env("AGENT_VAULT_KEY", "allow-key")
        .args(&args)
        .output()
        .unwrap();
    assert!(ok_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ok_out.stdout).trim(),
        "[REDACTED:ALLOWED_SEC]|[REDACTED:FORBIDDEN_SEC]"
    );
}

#[test]
fn proxy_resolves_query_params_and_streams_sse_redacted() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("sse-pass".into()));
    store.set_secret("Q_KEY", "query_secret_111").unwrap();
    store.set_secret("SSE_TOK", "sk_sse_stream_999").unwrap();

    // Upstream server: /search?key=... echoes query, /events streams SSE
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                if first_line.contains("/events") {
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(headers.as_bytes());
                    let _ = stream.flush();
                    let _ = stream.write_all(b"data: first=sk_sse_stream_999\n\n");
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(30));
                    let _ = stream.write_all(b"data: second=query_secret_111\n\n");
                    let _ = stream.flush();
                } else {
                    let body = format!("{{\"req\":\"{}\"}}", first_line);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        }
    });

    store
        .save_route(
            "sse",
            &format!("http://127.0.0.1:{}?api_key={{{{SECRET:Q_KEY}}}}", up_port),
            BTreeMap::new(),
            false,
        )
        .unwrap();
    store
        .save_route(
            "stream",
            &format!("http://127.0.0.1:{}", up_port),
            BTreeMap::new(),
            false,
        )
        .unwrap();

    let proxy_srv = start_proxy_server(&store, "127.0.0.1", 0).unwrap();
    let px_port = proxy_srv.server_addr().to_ip().unwrap().port();
    let store_clone = store.clone();
    thread::spawn(move || serve_proxy(proxy_srv, store_clone));

    // 1. Query param secret resolution & redaction
    let q_resp = ureq::get(&format!("http://127.0.0.1:{}/r/sse", px_port))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert!(q_resp.contains("api_key=[REDACTED:Q_KEY]"));
    assert!(!q_resp.contains("query_secret_111"));

    // 2. SSE streaming redaction
    let sse_resp = ureq::get(&format!("http://127.0.0.1:{}/r/stream/events", px_port))
        .call()
        .unwrap();
    assert_eq!(sse_resp.header("Content-Type"), Some("text/event-stream"));
    let sse_body = sse_resp.into_string().unwrap();
    assert!(sse_body.contains("data: first=[REDACTED:SSE_TOK]\n\n"));
    assert!(sse_body.contains("data: second=[REDACTED:Q_KEY]\n\n"));
    assert!(!sse_body.contains("sk_sse_stream_999"));
    assert!(!sse_body.contains("query_secret_111"));
}

#[test]
fn proxy_blocks_client_query_injection_percent_encodes_and_handles_no_slash_rest() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("inj-pass".into()));
    store.set_secret("Q_SEC", "a&b=c d+e").unwrap();
    store
        .set_secret("OTHER_SEC", "should_not_leak_999")
        .unwrap();

    let upstream = Server::http("127.0.0.1:0").unwrap();
    let up_port = upstream.server_addr().to_ip().unwrap().port();
    thread::spawn(move || {
        for _ in 0..2 {
            if let Ok(req) = upstream.recv() {
                let url = req.url().to_string();
                let _ = req.respond(Response::from_string(url));
            }
        }
    });

    store
        .save_route(
            "api",
            &format!("http://127.0.0.1:{}?api_key={{{{SECRET:Q_SEC}}}}", up_port),
            BTreeMap::new(),
            false,
        )
        .unwrap();
    store
        .save_route(
            "broken",
            &format!(
                "http://127.0.0.1:{}?k={{{{SECRET:NON_EXISTENT_SECRET}}}}",
                up_port
            ),
            BTreeMap::new(),
            false,
        )
        .unwrap();

    let proxy_srv = start_proxy_server(&store, "127.0.0.1", 0).unwrap();
    let px_port = proxy_srv.server_addr().to_ip().unwrap().port();
    let store_clone = store.clone();
    thread::spawn(move || serve_proxy(proxy_srv, store_clone));

    // 1. Client query injection must NOT resolve, route.target query + rest path must combine,
    //    and Q_SEC must be percent-encoded in the upstream query (then redacted in response).
    let resp1 = ureq::get(&format!(
        "http://127.0.0.1:{}/r/api/v1/items?x={{{{SECRET:OTHER_SEC}}}}",
        px_port
    ))
    .call()
    .unwrap()
    .into_string()
    .unwrap();
    assert_eq!(
        resp1,
        "/v1/items?api_key=[REDACTED:Q_SEC]&x={{SECRET:OTHER_SEC}}"
    );
    assert!(!resp1.contains("should_not_leak_999"));
    assert!(!resp1.contains("a%26b"));

    // 2. /r/<route>?q=1 without intermediate slash
    let resp2 = ureq::get(&format!("http://127.0.0.1:{}/r/api?q=1", px_port))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert_eq!(resp2, "/?api_key=[REDACTED:Q_SEC]&q=1");

    // 3. Missing secret in route config must return generic 500 without leaking secret name
    let err_resp = ureq::get(&format!("http://127.0.0.1:{}/r/broken/test", px_port)).call();
    match err_resp {
        Err(ureq::Error::Status(code, r)) => {
            assert_eq!(code, 500);
            let body = r.into_string().unwrap();
            assert_eq!(body, "Proxy configuration error");
            assert!(!body.contains("NON_EXISTENT_SECRET"));
        }
        other => panic!("Expected 500 status, got {:?}", other),
    }
}

#[test]
fn parse_env_content_supports_quoted_inline_comments() {
    let content = "\
KEY1=\"valor\" # comentario\n\
KEY2='single' # another comment\n\
KEY3=\"val # inside\" # outside\n\
KEY4=\"escaped \\\"quote\\\"\" # comment\n";
    let parsed = store::parse_env_content(content).unwrap();
    let vals: Vec<(&str, &str)> = parsed
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        vals,
        vec![
            ("KEY1", "valor"),
            ("KEY2", "single"),
            ("KEY3", "val # inside"),
            ("KEY4", "escaped \"quote\""),
        ]
    );
}

#[test]
fn proxy_preserves_multiple_set_cookie_headers_and_redacts_them() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("cookie-pass".into()));
    store
        .set_secret("COOKIE_SEC", "sk_cookie_secret_42")
        .unwrap();

    let upstream = Server::http("127.0.0.1:0").unwrap();
    let up_port = upstream.server_addr().to_ip().unwrap().port();
    thread::spawn(move || {
        if let Ok(req) = upstream.recv() {
            let c1 = Header::from_bytes(&b"Set-Cookie"[..], &b"session=abc; HttpOnly"[..]).unwrap();
            let c2 = Header::from_bytes(
                &b"Set-Cookie"[..],
                &b"token=sk_cookie_secret_42; Path=/"[..],
            )
            .unwrap();
            let resp = Response::from_string("ok").with_header(c1).with_header(c2);
            let _ = req.respond(resp);
        }
    });

    store
        .save_route(
            "ck",
            &format!("http://127.0.0.1:{}", up_port),
            BTreeMap::new(),
            false,
        )
        .unwrap();

    let proxy_srv = start_proxy_server(&store, "127.0.0.1", 0).unwrap();
    let px_port = proxy_srv.server_addr().to_ip().unwrap().port();
    let store_clone = store.clone();
    thread::spawn(move || serve_proxy(proxy_srv, store_clone));

    let resp = ureq::get(&format!("http://127.0.0.1:{}/r/ck/login", px_port))
        .call()
        .unwrap();
    let cookies = resp.all("Set-Cookie");
    assert_eq!(cookies.len(), 2);
    assert!(cookies.contains(&"session=abc; HttpOnly"));
    assert!(cookies.contains(&"token=[REDACTED:COOKIE_SEC]; Path=/"));
}

#[test]
fn streaming_redacts_bounded_chunks_without_newlines_in_runner_and_sse() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("chunk-pass".into()));
    let secret = "sec_chunk_boundary_12345";
    store.set_secret("CHUNK_SEC", secret).unwrap();

    // Build payload > 64 KiB with no '\n' and secret straddling the 65536-byte boundary
    let mut payload = vec![b'a'; 65525];
    payload.extend_from_slice(secret.as_bytes());
    payload.extend_from_slice(&vec![b'b'; 65525]);

    // 1. Runner bounded chunk streaming without '\n'
    let big_file = dir.path().join("big_no_nl.txt");
    fs::write(&big_file, &payload).unwrap();
    let out_buf = SharedBuf::default();
    #[cfg(unix)]
    let cmd = vec!["cat".to_string(), big_file.to_string_lossy().into_owned()];
    #[cfg(windows)]
    let cmd = vec![
        "cmd".to_string(),
        "/c".to_string(),
        format!("type {}", big_file.display()),
    ];
    let rc = run_redacted(&cmd, &[], &store, out_buf.clone(), SharedBuf::default()).unwrap();
    assert_eq!(rc, 0);
    let runner_out = String::from_utf8(out_buf.0.lock().unwrap().clone()).unwrap();
    assert!(!runner_out.contains(secret));
    assert!(runner_out.contains("[REDACTED:CHUNK_SEC]"));
    assert_eq!(
        runner_out.len(),
        65525 + "[REDACTED:CHUNK_SEC]".len() + 65525
    );

    // 2. SSE bounded chunk streaming without '\n'
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = listener.local_addr().unwrap().port();
    let sse_payload = payload.clone();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            let headers =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(headers.as_bytes());
            let _ = stream.write_all(&sse_payload);
            let _ = stream.flush();
        }
    });

    store
        .save_route(
            "bigsse",
            &format!("http://127.0.0.1:{}", up_port),
            BTreeMap::new(),
            false,
        )
        .unwrap();

    let proxy_srv = start_proxy_server(&store, "127.0.0.1", 0).unwrap();
    let px_port = proxy_srv.server_addr().to_ip().unwrap().port();
    let store_clone = store.clone();
    thread::spawn(move || serve_proxy(proxy_srv, store_clone));

    let sse_body = ureq::get(&format!("http://127.0.0.1:{}/r/bigsse/events", px_port))
        .set("Accept", "text/event-stream")
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert!(!sse_body.contains(secret));
    assert!(sse_body.contains("[REDACTED:CHUNK_SEC]"));
    assert_eq!(sse_body.len(), 65525 + "[REDACTED:CHUNK_SEC]".len() + 65525);
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_for_vault_dir_and_import_env_template() {
    use std::os::unix::fs::symlink;

    let work = TempDir::new().unwrap();
    let real_dir = work.path().join("real_vault");
    fs::create_dir_all(&real_dir).unwrap();
    let sym_dir = work.path().join("sym_vault");
    symlink(&real_dir, &sym_dir).unwrap();

    let store = SecretStore::new(Some(sym_dir), Some("sym-pass".into()));
    let err = store.set_secret("K", "secret_val").unwrap_err();
    assert!(err.contains("symlink"));

    let bin = env!("CARGO_BIN_EXE_agent-vault");
    let env_src = work.path().join(".env");
    fs::write(&env_src, "FOO=bar_secret\n").unwrap();
    let target_file = work.path().join("victim.txt");
    let sym_tpl = work.path().join("sym.env.vault");
    symlink(&target_file, &sym_tpl).unwrap();

    let out = Command::new(bin)
        .env("AGENT_VAULT_KEY", "sym-pass")
        .args([
            "--vault-dir",
            real_dir.to_str().unwrap(),
            "import-env",
            env_src.to_str().unwrap(),
            "--template",
            sym_tpl.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!target_file.exists());
}

#[test]
fn streaming_redactor_emits_short_sse_without_prefix_and_retains_split_secret() {
    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("sse-fast".into()));
    let secret = "sk_live_very_long_secret_token_abcdefghijklmnopqrstuvwxyz_123456";
    store.set_secret("LONG_SEC", secret).unwrap();

    let mut red = store.streaming_redactor().unwrap();
    let mut out = Vec::new();

    red.feed(b"data: hello\n\n", &mut out);
    assert_eq!(out, b"data: hello\n\n");

    red.feed(b"data: sk_live_", &mut out);
    assert_eq!(out, b"data: ");

    red.feed(
        b"very_long_secret_token_abcdefghijklmnopqrstuvwxyz_123456\n\n",
        &mut out,
    );
    assert_eq!(out, b"[REDACTED:LONG_SEC]\n\n");

    red.finish(&mut out);
    assert!(out.is_empty());
}

#[test]
fn validate_upstream_url_rejects_empty_host_even_with_allow_insecure_http() {
    assert!(validate_upstream_url("http:///ruta", true).is_err());
    assert!(validate_upstream_url("http:///ruta", false).is_err());
    assert!(validate_upstream_url("https:///ruta", true).is_err());
}

#[test]
fn parse_env_content_strips_utf8_bom_and_picks_earliest_inline_comment() {
    let parsed = store::parse_env_content("\u{feff}FIRST=one\nVAL=a\t#c1 #c2\n").unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].0, "FIRST");
    assert_eq!(parsed[0].1.as_str(), "one");
    assert_eq!(parsed[1].0, "VAL");
    assert_eq!(parsed[1].1.as_str(), "a");
}

#[test]
fn ensure_cache_concurrent_cold_reads_share_cached_vault() {
    let dir = TempDir::new().unwrap();
    let writer = SecretStore::new(Some(dir.path().to_path_buf()), Some("conc-pass".into()));
    writer.set_secret("CONC", "val_conc_1234").unwrap();

    let cold = SecretStore::new(Some(dir.path().to_path_buf()), Some("conc-pass".into()));
    let n = 8;
    let barrier = Arc::new(std::sync::Barrier::new(n));
    let mut handles = Vec::with_capacity(n);
    for _ in 0..n {
        let s = cold.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            s.get_secret("CONC")
                .unwrap()
                .map(|z| z.as_str().to_string())
        }));
    }
    for h in handles {
        assert_eq!(h.join().unwrap().as_deref(), Some("val_conc_1234"));
    }
}

#[test]
fn parse_env_content_empty_value_before_comment() {
    let parsed = store::parse_env_content("FOO= # comentario\nBAR=#comentario\n").unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].0, "FOO");
    assert_eq!(parsed[0].1.as_str(), "");
    assert_eq!(parsed[1].0, "BAR");
    assert_eq!(parsed[1].1.as_str(), "");
}

#[test]
fn validates_and_stores_external_references() {
    use providers::{validate_external_ref, ExternalProvider};

    assert_eq!(
        validate_external_ref("op://Dev/GitHub/token").unwrap(),
        ExternalProvider::OnePassword
    );
    assert_eq!(
        validate_external_ref("pass://Personal/Stripe/secret").unwrap(),
        ExternalProvider::ProtonPass
    );
    assert_eq!(
        validate_external_ref("bw://github-token").unwrap(),
        ExternalProvider::Bitwarden
    );
    assert_eq!(
        validate_external_ref("bws://12345678-1234-1234-1234-123456789012").unwrap(),
        ExternalProvider::BitwardenSecrets
    );

    assert!(validate_external_ref("http://example.com").is_err());
    assert!(validate_external_ref("op://").is_err());
    assert!(validate_external_ref("op://--flag").is_err());
    assert!(validate_external_ref("op://Vault/../Secret").is_err());

    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("ref-pass".into()));
    store.set_ref("GH_TOKEN", "op://Dev/GitHub/token").unwrap();

    let listed = store.list_secrets().unwrap();
    assert_eq!(
        listed,
        vec![(
            "GH_TOKEN".to_string(),
            "ref -> op://Dev/GitHub/token".to_string()
        )]
    );
}

#[cfg(unix)]
#[test]
fn resolves_and_redacts_external_provider_refs() {
    use std::os::unix::fs::PermissionsExt;

    let bin_dir = TempDir::new().unwrap();
    let mock_op = bin_dir.path().join("mock-op");
    fs::write(&mock_op, "#!/bin/sh\nprintf 'op_live_secret_value_123'\n").unwrap();
    fs::set_permissions(&mock_op, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_pass = bin_dir.path().join("mock-pass");
    fs::write(
        &mock_pass,
        "#!/bin/sh\nprintf 'proton_live_secret_value_456\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&mock_pass, fs::Permissions::from_mode(0o755)).unwrap();

    std::env::set_var("AGENT_VAULT_OP_BIN", &mock_op);
    std::env::set_var("AGENT_VAULT_PASS_BIN", &mock_pass);

    let dir = TempDir::new().unwrap();
    let store = SecretStore::new(Some(dir.path().to_path_buf()), Some("ext-pass".into()));
    store.set_ref("OP_LINKED", "op://Dev/App/key").unwrap();

    // 1. Stored ref resolves via get_secret
    let resolved = store.get_secret("OP_LINKED").unwrap().unwrap();
    assert_eq!(resolved.as_str(), "op_live_secret_value_123");

    // 2. Direct pass:// ref in run_redacted resolves AND redacts stdout
    let out_buf = SharedBuf::default();
    let err_buf = SharedBuf::default();
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "printf 'tok=%s\\n' \"$PROTON_KEY\"".to_string(),
    ];
    let rc = run_redacted(
        &cmd,
        &["PROTON_KEY=pass://Work/API/token".to_string()],
        &store,
        out_buf.clone(),
        err_buf.clone(),
    )
    .unwrap();

    assert_eq!(rc, 0);
    let out_s = String::from_utf8_lossy(&out_buf.0.lock().unwrap()).to_string();
    assert_eq!(out_s.trim(), "tok=[REDACTED:PROTON_KEY]");
    assert!(!out_s.contains("proton_live_secret_value_456"));

    std::env::remove_var("AGENT_VAULT_OP_BIN");
    std::env::remove_var("AGENT_VAULT_PASS_BIN");
}
