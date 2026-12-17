mod providers;
mod proxy;
mod runner;
mod store;

use clap::{Parser, Subcommand};
use proxy::{serve_proxy, start_proxy_server};
use runner::run_redacted_with_options;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use store::{parse_env_content, SecretStore};
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "agent-vault",
    version,
    about = "Zero-knowledge secret proxy and output redactor for AI agents and MCP servers."
)]
struct Cli {
    /// Override vault directory (defaults to AGENT_VAULT_DIR or ~/.agent-vault)
    #[arg(long, global = true)]
    vault_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Store a secret or external manager reference (op://, pass://, bw://, bws://) in the encrypted vault
    Set {
        name: String,
        #[arg(long, conflicts_with_all = ["stdin", "ref_uri"])]
        value: Option<String>,
        #[arg(long, conflicts_with_all = ["value", "ref_uri"])]
        stdin: bool,
        /// Link to an external password manager URI (e.g. op://Vault/Item/field, pass://...)
        #[arg(long = "ref", value_name = "URI")]
        ref_uri: Option<String>,
    },
    /// List stored secret names (masked)
    List,
    /// Delete a secret from the vault
    Delete { name: String },
    /// Import secrets from a .env file into the encrypted vault
    ImportEnv {
        file: PathBuf,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long)]
        template: Option<PathBuf>,
    },
    /// Add an HTTP egress proxy route with secret header injection
    RouteAdd {
        name: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        header: Vec<String>,
        #[arg(long)]
        allow_insecure_http: bool,
    },
    /// List configured HTTP egress proxy routes
    RouteList,
    /// Delete a configured HTTP egress proxy route
    RouteDelete { name: String },
    /// Start the local secret-injecting HTTP proxy
    Proxy {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8787)]
        port: u16,
    },
    /// Run a command or MCP server with secret:// env vars and stdout/stderr redaction
    Run {
        #[arg(long)]
        env: Vec<String>,
        #[arg(long = "env-file")]
        env_file: Vec<PathBuf>,
        #[arg(long, value_delimiter = ',')]
        allow_secrets: Option<Vec<String>>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Generate an mcpServers JSON snippet wrapped with agent-vault
    McpSnippet {
        server_name: String,
        #[arg(long)]
        env: Vec<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
}

fn read_secret_from_stdin() -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new(String::new());
    io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| format!("Failed to read secret from stdin: {}", e))?;
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw.as_str());
    Ok(Zeroizing::new(trimmed.to_string()))
}

fn run_cli(cli: Cli, store: &SecretStore) -> Result<i32, String> {
    match cli.command {
        Commands::Set {
            name,
            value,
            stdin,
            ref_uri,
        } => {
            if let Some(uri) = ref_uri {
                store.set_ref(&name, &uri)?;
                println!("Secret '{}' linked to external reference '{}'.", name, uri);
            } else {
                let val = if let Some(v) = value {
                    Zeroizing::new(v)
                } else if stdin {
                    read_secret_from_stdin()?
                } else {
                    Zeroizing::new(
                        rpassword::prompt_password(format!("Value for {}: ", name))
                            .map_err(|e| e.to_string())?,
                    )
                };
                store.set_secret(&name, &val)?;
                println!("Secret '{}' stored in encrypted vault.", name);
            }
            Ok(0)
        }
        Commands::List => {
            let items = store.list_secrets()?;
            let updated_at = store.vault_updated_at()?;
            if items.is_empty() {
                println!("Vault is empty.");
            } else {
                if let Some(ts) = updated_at {
                    println!("Vault updated_at: {}", ts);
                }
                for (k, preview) in items {
                    println!("  {}: {}", k, preview);
                }
            }
            Ok(0)
        }
        Commands::Delete { name } => {
            if store.delete_secret(&name)? {
                println!("Secret '{}' deleted.", name);
                Ok(0)
            } else {
                eprintln!("Secret '{}' not found.", name);
                Ok(1)
            }
        }
        Commands::ImportEnv {
            file,
            prefix,
            template,
        } => {
            let content = fs::read_to_string(&file)
                .map_err(|e| format!("Failed to read '{}': {}", file.display(), e))?;
            let pairs = parse_env_content(&content)?;
            let mut entries = Vec::with_capacity(pairs.len());
            let mut template_lines = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                let sec_name = match &prefix {
                    Some(p) => format!("{}{}", p, k),
                    None => k.clone(),
                };
                template_lines.push(format!("{}=secret://{}", k, sec_name));
                entries.push((sec_name, v));
            }
            let count = entries.len();
            store.set_secrets(&entries)?;
            println!("Imported {} secret(s) into encrypted vault.", count);
            if let Some(out_path) = template {
                if let Ok(meta) = fs::symlink_metadata(&out_path) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "Refusing to write template to symlink '{}'",
                            out_path.display()
                        ));
                    }
                }
                let out_content = if template_lines.is_empty() {
                    String::new()
                } else {
                    template_lines.join("\n") + "\n"
                };
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out_path)
                    .map_err(|e| format!("Failed to write '{}': {}", out_path.display(), e))?;
                file.write_all(out_content.as_bytes())
                    .map_err(|e| format!("Failed to write '{}': {}", out_path.display(), e))?;
                println!("Template written to {}.", out_path.display());
            }
            Ok(0)
        }
        Commands::RouteAdd {
            name,
            target,
            header,
            allow_insecure_http,
        } => {
            let mut map = BTreeMap::new();
            for h in header {
                let Some((k, v)) = h.split_once(':') else {
                    return Err(format!("Invalid header format: {}", h));
                };
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
            store.save_route(&name, &target, map, allow_insecure_http)?;
            println!("Route '{}' -> {} saved.", name, target);
            Ok(0)
        }
        Commands::RouteList => {
            let routes_arc = store.load_routes()?;
            let routes: BTreeMap<_, _> = routes_arc.iter().collect();
            if routes.is_empty() {
                println!("No routes configured.");
            } else {
                for (name, cfg) in routes {
                    let hdrs: Vec<&str> = cfg.headers.keys().map(String::as_str).collect();
                    if hdrs.is_empty() {
                        println!("  {} -> {}", name, cfg.target);
                    } else {
                        println!(
                            "  {} -> {} (headers: {})",
                            name,
                            cfg.target,
                            hdrs.join(", ")
                        );
                    }
                }
            }
            Ok(0)
        }
        Commands::RouteDelete { name } => {
            if store.delete_route(&name)? {
                println!("Route '{}' deleted.", name);
                Ok(0)
            } else {
                eprintln!("Route '{}' not found.", name);
                Ok(1)
            }
        }
        Commands::Proxy { host, port } => {
            let server = start_proxy_server(store, &host, port)?;
            println!("agent-vault proxy listening on http://{}:{}", host, port);
            for (rname, rdata) in store.load_routes()?.iter() {
                println!(
                    "  http://{}:{}/r/{}/... -> {}",
                    host, port, rname, rdata.target
                );
            }
            serve_proxy(server, store.clone());
            Ok(0)
        }
        Commands::Run {
            env,
            env_file,
            allow_secrets,
            cmd,
        } => {
            let allowed: Option<HashSet<String>> = allow_secrets.map(|list| {
                list.into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            });
            run_redacted_with_options(
                &cmd,
                &env,
                &env_file,
                allowed.as_ref(),
                store,
                io::stdout(),
                io::stderr(),
            )
        }
        Commands::McpSnippet {
            server_name,
            env,
            cmd,
        } => {
            let mut args = vec!["run".to_string()];
            for e in env {
                args.push("--env".to_string());
                args.push(e);
            }
            args.push("--".to_string());
            args.extend(cmd);
            let snippet = serde_json::json!({
                "mcpServers": {
                    server_name: {
                        "command": "agent-vault",
                        "args": args
                    }
                }
            });
            println!("{}", serde_json::to_string_pretty(&snippet).unwrap());
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let store = SecretStore::new(cli.vault_dir.clone(), None);
    match run_cli(cli, &store) {
        Ok(code) => {
            let exit_u8 = if code == 0 {
                0
            } else {
                u8::try_from(code).unwrap_or(1).max(1)
            };
            ExitCode::from(exit_u8)
        }
        Err(err) => {
            eprintln!("Error: {}", err);
            ExitCode::from(1)
        }
    }
}
