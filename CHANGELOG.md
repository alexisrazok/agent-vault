# Changelog

## [0.3.0] - 2026-12-17

### Added
- External password manager provider support (`op://` for 1Password CLI, `pass://` for Proton Pass CLI, `bw://` for Bitwarden CLI, and `bws://` for Bitwarden Secrets Manager).
- `agent-vault set <NAME> --ref <URI>` to link vault entries to external password manager references without storing secret values on disk.
- Direct external reference resolution and automatic output redaction in `agent-vault run` (`--env`, `--env-file`) and `agent-vault proxy` (with in-memory `Zeroizing` cache).

## [0.2.1] - 2026-12-09

### Changed
- Added `authors`, `homepage`, and `publisher` metadata across `Cargo.toml` and `SKILL.md` manifests.

## [0.2.0] - 2026-12-04

### Added
- Single-pass `aho-corasick` output redaction cached alongside decrypted vault entries (`XChaCha20-Poly1305` + `Argon2id` with stamp-based invalidation and concurrent cold-start locking).
- Native `.env` workflows: `import-env <FILE>` (with `--prefix` and `--template`) and `run --env-file <FILE>`.
- Substring `{{SECRET:NAME}}` expansion in `run --env` and route query parameters, plus `set --stdin`, `route-list`, `route-delete`, `--vault-dir` / `AGENT_VAULT_DIR`, `--allow-secrets`, and `updated_at` vault metadata.
- Concurrent HTTP proxy worker pool, shared `ureq` agents, route caching, and bounded-memory SSE (`text/event-stream`) streaming redaction.

### Security & Fixed
- Fail-closed redaction across proxy and runner preserving non-UTF-8 bytes, covering Base64 URL-safe/no-pad and lowercase `%xx` variants.
- Strict `url::Url` host validation, `redirects(0)`, `Accept-Encoding: identity`, iterative path-traversal checks, symlink rejection on vault dirs/templates, atomic `0o600` writes, `AGENT_VAULT_KEY` scrubbing, and `Zeroizing` buffers throughout.

## [0.1.0] - 2026-11-27

### Added
- Initial Rust release of `agent-vault`.
- `XChaCha20-Poly1305` + `Argon2id` encrypted local vault with `zeroize` memory wiping.
- Local HTTP egress proxy (`agent-vault proxy`) with route-scoped secret injection, path traversal protection, and multi-encoding response redaction (raw, Base64, URL-encoded).
- Subprocess wrapper (`agent-vault run`) with real-time `stdout`/`stderr` redaction and `mcp-snippet` generator.
- `skill/SKILL.md` for AI agent integration.
