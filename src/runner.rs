use crate::providers::{is_external_ref, resolve_external_ref};
use crate::store::{parse_env_content, render_secret_template, SecretStore};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use zeroize::Zeroizing;

fn apply_env_binding(
    env: &mut HashMap<String, Zeroizing<String>>,
    key: &str,
    val: &str,
    store: &SecretStore,
    allowed_secrets: Option<&HashSet<String>>,
) -> Result<(), String> {
    let val = if let Some(sec_name) = val.strip_prefix("secret://") {
        if let Some(allowed) = allowed_secrets {
            if !allowed.contains(sec_name) {
                return Err(format!(
                    "Secret '{}' is not allowed by --allow-secrets",
                    sec_name
                ));
            }
        }
        store
            .get_secret(sec_name)?
            .ok_or_else(|| format!("Secret '{}' not found in vault", sec_name))?
    } else if is_external_ref(val) {
        let resolved = resolve_external_ref(val)?;
        store.register_ephemeral_secret(key, resolved.clone());
        resolved
    } else {
        render_secret_template(val, &format!("env '{}'", key), store, allowed_secrets)?
    };
    #[cfg(windows)]
    env.retain(|existing, _| !existing.eq_ignore_ascii_case(key));
    env.insert(key.to_string(), val);
    Ok(())
}

pub fn resolve_env_bindings_with_options(
    bindings: &[String],
    env_files: &[PathBuf],
    allowed_secrets: Option<&HashSet<String>>,
    store: &SecretStore,
) -> Result<HashMap<String, Zeroizing<String>>, String> {
    let mut env: HashMap<String, Zeroizing<String>> = std::env::vars()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect();
    env.retain(|k, _| !k.eq_ignore_ascii_case("AGENT_VAULT_KEY"));

    for path in env_files {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read env file '{}': {}", path.display(), e))?;
        for (k, v) in parse_env_content(&content)? {
            apply_env_binding(&mut env, &k, &v, store, allowed_secrets)?;
        }
    }

    for item in bindings {
        let Some((k, v)) = item.split_once('=') else {
            return Err(format!(
                "Invalid --env format (expected KEY=VALUE): {}",
                item
            ));
        };
        apply_env_binding(&mut env, k, v, store, allowed_secrets)?;
    }
    Ok(env)
}

#[allow(dead_code)]
pub fn resolve_env_bindings(
    bindings: &[String],
    store: &SecretStore,
) -> Result<HashMap<String, Zeroizing<String>>, String> {
    resolve_env_bindings_with_options(bindings, &[], None, store)
}

const STREAM_CHUNK_SIZE: usize = 64 * 1024;

fn stream_redacted<R: Read, W: Write>(
    mut stream: R,
    mut writer: W,
    store: &SecretStore,
) -> Result<(), String> {
    let mut redactor = store.streaming_redactor()?;
    let mut chunk = Zeroizing::new(vec![0u8; STREAM_CHUNK_SIZE]);
    let mut out = Vec::new();
    loop {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            redactor.finish(&mut out);
            if !out.is_empty() {
                writer.write_all(&out).map_err(|e| e.to_string())?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            break;
        }
        redactor.feed(&chunk[..n], &mut out);
        if !out.is_empty() {
            writer.write_all(&out).map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub fn run_redacted<W1, W2>(
    cmd: &[String],
    env_bindings: &[String],
    store: &SecretStore,
    out_writer: W1,
    err_writer: W2,
) -> Result<i32, String>
where
    W1: Write + Send + 'static,
    W2: Write + Send + 'static,
{
    run_redacted_with_options(cmd, env_bindings, &[], None, store, out_writer, err_writer)
}

pub fn run_redacted_with_options<W1, W2>(
    cmd: &[String],
    env_bindings: &[String],
    env_files: &[PathBuf],
    allowed_secrets: Option<&HashSet<String>>,
    store: &SecretStore,
    out_writer: W1,
    err_writer: W2,
) -> Result<i32, String>
where
    W1: Write + Send + 'static,
    W2: Write + Send + 'static,
{
    if cmd.is_empty() {
        return Err("Missing command to execute".into());
    }
    let env = resolve_env_bindings_with_options(env_bindings, env_files, allowed_secrets, store)?;
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn '{}': {}", cmd[0], e))?;
    drop(env);

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let store_out = store.clone();
    let t_out = thread::spawn(move || -> Result<(), String> {
        if let Some(s) = stdout {
            stream_redacted(s, out_writer, &store_out)?;
        }
        Ok(())
    });

    let store_err = store.clone();
    let t_err = thread::spawn(move || -> Result<(), String> {
        if let Some(s) = stderr {
            stream_redacted(s, err_writer, &store_err)?;
        }
        Ok(())
    });

    let status = child.wait().map_err(|e| e.to_string())?;
    let out_res = t_out
        .join()
        .map_err(|_| "stdout redactor thread panicked".to_string())?;
    let err_res = t_err
        .join()
        .map_err(|_| "stderr redactor thread panicked".to_string())?;
    out_res?;
    err_res?;

    #[cfg(unix)]
    let code = {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1))
    };
    #[cfg(not(unix))]
    let code = status.code().unwrap_or(1);

    Ok(code)
}
