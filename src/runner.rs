use crate::store::SecretStore;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use zeroize::Zeroizing;

pub fn resolve_env_bindings(
    bindings: &[String],
    store: &SecretStore,
) -> Result<HashMap<String, Zeroizing<String>>, String> {
    let mut env: HashMap<String, Zeroizing<String>> = std::env::vars()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect();
    env.retain(|k, _| !k.eq_ignore_ascii_case("AGENT_VAULT_KEY"));

    for item in bindings {
        let Some((k, v)) = item.split_once('=') else {
            return Err(format!(
                "Invalid --env format (expected KEY=VALUE): {}",
                item
            ));
        };
        if let Some(sec_name) = v.strip_prefix("secret://") {
            let resolved = store
                .get_secret(sec_name)?
                .ok_or_else(|| format!("Secret '{}' not found in vault", sec_name))?;
            env.insert(k.to_string(), resolved);
        } else {
            env.insert(k.to_string(), Zeroizing::new(v.to_string()));
        }
    }
    Ok(env)
}

fn stream_redacted<R: Read, W: Write>(
    stream: R,
    mut writer: W,
    store: &SecretStore,
) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let clean = store.redact_bytes(&buf)?;
        writer.write_all(&clean).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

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
    if cmd.is_empty() {
        return Err("Missing command to execute".into());
    }
    let env = resolve_env_bindings(env_bindings, store)?;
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
