use crate::store::SecretStore;
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tiny_http::{Header, Response, Server, StatusCode};
use zeroize::Zeroizing;

const MAX_HTTP_BODY: u64 = 10 * 1024 * 1024; // 10 MiB cap
const PROXY_WORKERS: usize = 32;

type UpstreamResponse = (u16, Vec<(String, String)>, Vec<u8>);

pub fn resolve_headers(
    templates: &BTreeMap<String, String>,
    store: &SecretStore,
) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
    let mut out = BTreeMap::new();
    for (hk, tpl) in templates {
        let mut rendered = Zeroizing::new(tpl.clone());
        let mut cursor = 0;
        while let Some(rel_start) = rendered[cursor..].find("{{SECRET:") {
            let start = cursor + rel_start;
            let after = &rendered[start + 9..];
            let Some(end) = after.find("}}") else {
                return Err(format!(
                    "Malformed secret placeholder in header '{}': missing closing '}}}}'",
                    hk
                ));
            };
            let sec_name = &after[..end];
            let secret = store
                .get_secret(sec_name)?
                .ok_or_else(|| format!("Secret '{}' not found in vault", sec_name))?;
            let replacement = secret.as_str();
            let next_cursor = start + replacement.len();
            rendered = Zeroizing::new(format!(
                "{}{}{}",
                &rendered[..start],
                replacement,
                &after[end + 2..]
            ));
            cursor = next_cursor;
        }
        out.insert(hk.clone(), rendered);
    }
    Ok(out)
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_traversal_segments(path: &str) -> bool {
    if path.contains('\\') {
        return true;
    }
    path.split('/').any(|seg| {
        let clean_seg = seg.split(';').next().unwrap_or(seg);
        seg == ".." || clean_seg == ".."
    })
}

pub fn has_path_traversal(rest: &str) -> bool {
    let path_only = rest.split(['?', '#']).next().unwrap_or(rest);
    let mut current = path_only.to_string();
    for _ in 0..8 {
        if has_traversal_segments(&current) {
            return true;
        }
        let next = percent_decode_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    has_traversal_segments(&current)
}

fn build_http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .timeout_write(Duration::from_secs(30))
        .build()
}

pub fn start_proxy_server(_store: &SecretStore, host: &str, port: u16) -> Result<Server, String> {
    let addr = format!("{}:{}", host, port);
    Server::http(&addr).map_err(|e| format!("Failed to bind {}: {}", addr, e))
}

pub fn serve_proxy(server: Server, store: SecretStore) {
    let server = Arc::new(server);
    let mut handles = Vec::with_capacity(PROXY_WORKERS);
    for _ in 0..PROXY_WORKERS {
        let srv = Arc::clone(&server);
        let st = store.clone();
        handles.push(thread::spawn(move || {
            while let Ok(req) = srv.recv() {
                handle_single_request(req, &st);
            }
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }
}

pub fn handle_single_request(mut req: tiny_http::Request, store: &SecretStore) {
    let url_path = req.url().to_string();
    let trimmed = url_path.trim_start_matches('/');
    let mut parts = trimmed.splitn(3, '/');
    let prefix = parts.next().unwrap_or("");
    let route_name = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");

    if prefix != "r" || route_name.is_empty() {
        let _ = req.respond(
            Response::from_string("Use /r/<route_name>/<path>").with_status_code(StatusCode(400)),
        );
        return;
    }

    if has_path_traversal(rest) {
        let _ = req.respond(
            Response::from_string("Path traversal rejected").with_status_code(StatusCode(400)),
        );
        return;
    }

    let routes = match store.load_routes() {
        Ok(r) => r,
        Err(e) => {
            let _ = req.respond(Response::from_string(e).with_status_code(StatusCode(500)));
            return;
        }
    };
    let Some(route) = routes.get(route_name) else {
        let _ = req.respond(
            Response::from_string(format!("Unknown route: {}", route_name))
                .with_status_code(StatusCode(404)),
        );
        return;
    };

    let upstream_url = if rest.is_empty() {
        route.target.clone()
    } else {
        format!("{}/{}", route.target, rest)
    };

    let mut body = Vec::new();
    if let Err(e) = req
        .as_reader()
        .take(MAX_HTTP_BODY + 1)
        .read_to_end(&mut body)
    {
        let _ = req.respond(Response::from_string(e.to_string()).with_status_code(StatusCode(400)));
        return;
    }
    if body.len() as u64 > MAX_HTTP_BODY {
        let _ = req.respond(
            Response::from_string("Request body too large").with_status_code(StatusCode(413)),
        );
        return;
    }

    let method = req.method().as_str().to_string();
    let agent = build_http_agent();
    let mut up_req = agent.request(&method, &upstream_url);

    // Copy safe headers; strip auth, cookies, host, accept-encoding, and hop-by-hop headers
    for h in req.headers() {
        let name_lower = h.field.as_str().as_str().to_ascii_lowercase();
        if matches!(
            name_lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "authorization"
                | "proxy-authorization"
                | "cookie"
                | "transfer-encoding"
                | "accept-encoding"
        ) {
            continue;
        }
        up_req = up_req.set(h.field.as_str().as_str(), h.value.as_str());
    }
    up_req = up_req.set("Accept-Encoding", "identity");

    match resolve_headers(&route.headers, store) {
        Ok(injected) => {
            for (k, v) in injected {
                up_req = up_req.set(&k, v.as_str());
            }
        }
        Err(e) => {
            let _ = req.respond(Response::from_string(e).with_status_code(StatusCode(500)));
            return;
        }
    }

    let up_res = if body.is_empty() {
        up_req.call()
    } else {
        up_req.send_bytes(&body)
    };

    let extracted = match up_res {
        Ok(r) => extract_ureq_response(r),
        Err(ureq::Error::Status(_, r)) => extract_ureq_response(r),
        Err(e) => Err(format!("Upstream error: {}", e)),
    };

    let (status, resp_headers, raw_body) = match extracted {
        Ok(res) => res,
        Err(e) => {
            let _ = req.respond(Response::from_string(e).with_status_code(StatusCode(502)));
            return;
        }
    };

    let final_body = match store.redact_bytes(&raw_body) {
        Ok(b) => b,
        Err(e) => {
            let _ = req.respond(
                Response::from_string(format!("Redaction error: {}", e))
                    .with_status_code(StatusCode(500)),
            );
            return;
        }
    };

    let mut clean_headers = Vec::new();
    for (hk, hv) in resp_headers {
        let low = hk.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "transfer-encoding" | "content-length" | "connection"
        ) {
            continue;
        }
        let clean_v = match store.redact_text(&hv) {
            Ok(v) => v,
            Err(e) => {
                let _ = req.respond(
                    Response::from_string(format!("Redaction error: {}", e))
                        .with_status_code(StatusCode(500)),
                );
                return;
            }
        };
        if let Ok(header) = Header::from_bytes(hk.as_bytes(), clean_v.as_bytes()) {
            clean_headers.push(header);
        }
    }

    let mut out_resp = Response::from_data(final_body).with_status_code(StatusCode(status));
    for header in clean_headers {
        out_resp.add_header(header);
    }
    let _ = req.respond(out_resp);
}

fn extract_ureq_response(resp: ureq::Response) -> Result<UpstreamResponse, String> {
    let status = resp.status();
    let headers: Vec<(String, String)> = resp
        .headers_names()
        .into_iter()
        .filter_map(|name| resp.header(&name).map(|val| (name, val.to_string())))
        .collect();
    let mut buf = Vec::new();
    resp.into_reader()
        .take(MAX_HTTP_BODY + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading upstream response: {}", e))?;
    if buf.len() as u64 > MAX_HTTP_BODY {
        return Err(format!(
            "Upstream response exceeded {} bytes limit",
            MAX_HTTP_BODY
        ));
    }
    Ok((status, headers, buf))
}
