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
    store.set_secret("SELF", "prefix-{{SECRET:SELF}}-suffix").unwrap();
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
    let sub_cmd = vec!["sh", "-c", "printf '%s|%s' \"$MY_SEC\" \"$AGENT_VAULT_KEY\""];
    #[cfg(windows)]
    let sub_cmd = vec!["cmd", "/c", "echo %MY_SEC%|%AGENT_VAULT_KEY%"];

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
    let rc = run_redacted(&cmd, &[], &store, SharedBuf::default(), SharedBuf::default()).unwrap();
    assert_eq!(rc, 128 + 15);
}
