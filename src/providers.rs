use std::process::Command;
use zeroize::Zeroizing;

pub const REF_PREFIX: &str = "ref:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalProvider {
    OnePassword,
    ProtonPass,
    Bitwarden,
    BitwardenSecrets,
}

impl ExternalProvider {
    pub fn parse_uri(uri: &str) -> Option<(Self, &str)> {
        if let Some(rest) = uri.strip_prefix("op://") {
            Some((Self::OnePassword, rest))
        } else if let Some(rest) = uri.strip_prefix("pass://") {
            Some((Self::ProtonPass, rest))
        } else if let Some(rest) = uri.strip_prefix("bw://") {
            Some((Self::Bitwarden, rest))
        } else if let Some(rest) = uri.strip_prefix("bws://") {
            Some((Self::BitwardenSecrets, rest))
        } else {
            None
        }
    }

    fn bin_name(self) -> String {
        let (env_var, default_bin) = match self {
            Self::OnePassword => ("AGENT_VAULT_OP_BIN", "op"),
            Self::ProtonPass => ("AGENT_VAULT_PASS_BIN", "pass-cli"),
            Self::Bitwarden => ("AGENT_VAULT_BW_BIN", "bw"),
            Self::BitwardenSecrets => ("AGENT_VAULT_BWS_BIN", "bws"),
        };
        std::env::var(env_var)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| default_bin.to_string())
    }
}

pub fn is_external_ref(value: &str) -> bool {
    ExternalProvider::parse_uri(value).is_some()
}

pub fn validate_external_ref(uri: &str) -> Result<ExternalProvider, String> {
    let Some((provider, target)) = ExternalProvider::parse_uri(uri) else {
        return Err(format!(
            "Unsupported external reference '{}'. Expected op://, pass://, bw://, or bws://",
            uri
        ));
    };
    if target.is_empty()
        || target.starts_with('-')
        || target.chars().any(|c| c.is_control())
        || target.split('/').any(|seg| seg == "..")
    {
        return Err(format!("Invalid external reference '{}'", uri));
    }
    Ok(provider)
}

pub fn resolve_external_ref(uri: &str) -> Result<Zeroizing<String>, String> {
    let provider = validate_external_ref(uri)?;
    let target = ExternalProvider::parse_uri(uri)
        .map(|(_, t)| t)
        .unwrap_or_default();
    let bin = provider.bin_name();

    let mut cmd = Command::new(&bin);
    match provider {
        ExternalProvider::OnePassword => {
            cmd.args(["read", uri, "--no-newline"]);
        }
        ExternalProvider::ProtonPass => {
            cmd.args(["item", "view", uri]);
        }
        ExternalProvider::Bitwarden => {
            cmd.args(["get", "password", target]);
        }
        ExternalProvider::BitwardenSecrets => {
            cmd.args(["secret", "get", target, "--output", "json"]);
        }
    }

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to execute '{}' for '{}': {}", bin, uri, e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("Provider '{}' failed for '{}'", bin, uri)
        } else {
            format!("Provider '{}' failed for '{}': {}", bin, uri, msg)
        });
    }

    let raw = Zeroizing::new(
        String::from_utf8(output.stdout)
            .map_err(|_| format!("Provider '{}' returned non-UTF-8 output for '{}'", bin, uri))?,
    );

    if provider == ExternalProvider::BitwardenSecrets {
        let parsed: serde_json::Value = serde_json::from_str(raw.as_str())
            .map_err(|e| format!("Invalid JSON from '{}' for '{}': {}", bin, uri, e))?;
        let val = parsed
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("Missing 'value' field in '{}' output for '{}'", bin, uri))?;
        return Ok(Zeroizing::new(val.to_string()));
    }

    let trimmed = raw.trim_end_matches(['\r', '\n']).to_string();
    Ok(Zeroizing::new(trimmed))
}
