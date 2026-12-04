use crate::store::{
    push_percent_encoded, render_secret_template, render_secret_template_with, SecretStore,
    StreamingRedactor,
};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;
use tiny_http::{Header, Response, Server, StatusCode};
use zeroize::Zeroizing;

const MAX_HTTP_BODY: u64 = 10 * 1024 * 1024; // 10 MiB cap
const PROXY_WORKERS: usize = 32;
const SSE_CHUNK_SIZE: usize = 64 * 1024;

pub fn resolve_headers(
    templates: &BTreeMap<String, String>,
    store: &SecretStore,
) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
    let mut out = BTreeMap::new();
    for (hk, tpl) in templates {
        let rendered = render_secret_template(tpl, &format!("header '{}'", hk), store, None)?;
        out.insert(hk.clone(), rendered);
    }
    Ok(out)
}

fn resolve_query_secrets(url: &str, store: &SecretStore) -> Result<Zeroizing<String>, String> {
    let Some(q_idx) = url.find('?') else {
        return Ok(Zeroizing::new(url.to_string()));
    };
    let (base, query_and_frag) = url.split_at(q_idx);
    let (query_part, frag_part) = match query_and_frag.find('#') {
        Some(f_idx) => query_and_frag.split_at(f_idx),
        None => (query_and_frag, ""),
    };
    let rendered_query =
        render_secret_template_with(query_part, "query", store, None, |val, out| {
            push_percent_encoded(val, true, out);
        })?;
    Ok(Zeroizing::new(format!(
        "{}{}{}",
        base,
        rendered_query.as_str(),
        frag_part
    )))
}

fn parse_proxy_path(url_path: &str) -> Option<(&str, &str)> {
    let trimmed = url_path.trim_start_matches('/');
    let (prefix, after_prefix) = trimmed.split_once('/')?;
    if prefix != "r" {
        return None;
    }
    let (route_name, rest) = match after_prefix.find(['/', '?', '#']) {
        Some(idx) => {
            let name = &after_prefix[..idx];
            let tail = &after_prefix[idx..];
            (name, tail.strip_prefix('/').unwrap_or(tail))
        }
        None => (after_prefix, ""),
    };
    if route_name.is_empty() {
        return None;
    }
    Some((route_name, rest))
}

fn split_url_parts(s: &str) -> (&str, Option<&str>, Option<&str>) {
    let (before_frag, frag) = match s.find('#') {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let (base, query) = match before_frag.find('?') {
        Some(i) => (&before_frag[..i], Some(&before_frag[i + 1..])),
        None => (before_frag, None),
    };
    (base, query, frag)
}

fn build_upstream_url(resolved_target: &str, rest: &str) -> Zeroizing<String> {
    let (t_base, t_query, t_frag) = split_url_parts(resolved_target);
    let (r_path, r_query, r_frag) = split_url_parts(rest);

    let mut out = Zeroizing::new(String::with_capacity(
        resolved_target.len() + rest.len() + 2,
    ));
    out.push_str(t_base.trim_end_matches('/'));
    let clean_r_path = r_path.trim_start_matches('/');
    if !clean_r_path.is_empty() {
        out.push('/');
        out.push_str(clean_r_path);
    }
    match (t_query, r_query) {
        (Some(tq), Some(rq)) if !tq.is_empty() && !rq.is_empty() => {
            out.push('?');
            out.push_str(tq);
            out.push('&');
            out.push_str(rq);
        }
        (Some(tq), _) if !tq.is_empty() => {
            out.push('?');
            out.push_str(tq);
        }
        (_, Some(rq)) if !rq.is_empty() => {
            out.push('?');
            out.push_str(rq);
        }
        (Some(_), _) | (_, Some(_)) => {
            out.push('?');
        }
        (None, None) => {}
    }
    if let Some(f) = r_frag.or(t_frag) {
        out.push('#');
        out.push_str(f);
    }
    out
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

struct ProxyAgents {
    standard: ureq::Agent,
    sse: ureq::Agent,
}

impl ProxyAgents {
    fn new() -> Self {
        let standard = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(30))
            .timeout_write(Duration::from_secs(30))
            .build();
        let sse = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .timeout_write(Duration::from_secs(30))
            .build();
        Self { standard, sse }
    }

    #[allow(dead_code)]
    fn shared() -> &'static Self {
        static AGENTS: OnceLock<ProxyAgents> = OnceLock::new();
        AGENTS.get_or_init(ProxyAgents::new)
    }
}

pub fn start_proxy_server(_store: &SecretStore, host: &str, port: u16) -> Result<Server, String> {
    let addr = format!("{}:{}", host, port);
    Server::http(&addr).map_err(|e| format!("Failed to bind {}: {}", addr, e))
}

pub fn serve_proxy(server: Server, store: SecretStore) {
    let server = Arc::new(server);
    let agents = Arc::new(ProxyAgents::new());
    let mut handles = Vec::with_capacity(PROXY_WORKERS);
    for _ in 0..PROXY_WORKERS {
        let srv = Arc::clone(&server);
        let st = store.clone();
        let ag = Arc::clone(&agents);
        handles.push(thread::spawn(move || {
            while let Ok(req) = srv.recv() {
                handle_single_request_with_agents(req, &st, &ag);
            }
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }
}

#[allow(dead_code)]
pub fn handle_single_request(req: tiny_http::Request, store: &SecretStore) {
    handle_single_request_with_agents(req, store, ProxyAgents::shared());
}

fn handle_single_request_with_agents(
    mut req: tiny_http::Request,
    store: &SecretStore,
    agents: &ProxyAgents,
) {
    let url_path = req.url().to_string();
    let Some((route_name, rest)) = parse_proxy_path(&url_path) else {
        let _ = req.respond(
            Response::from_string("Use /r/<route_name>/<path>").with_status_code(StatusCode(400)),
        );
        return;
    };

    if has_path_traversal(rest) {
        let _ = req.respond(
            Response::from_string("Path traversal rejected").with_status_code(StatusCode(400)),
        );
        return;
    }

    let route = match store.get_route(route_name) {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = req.respond(
                Response::from_string(format!("Unknown route: {}", route_name))
                    .with_status_code(StatusCode(404)),
            );
            return;
        }
        Err(_) => {
            let _ = req.respond(
                Response::from_string("Proxy configuration error")
                    .with_status_code(StatusCode(500)),
            );
            return;
        }
    };

    let resolved_target = match resolve_query_secrets(&route.target, store) {
        Ok(u) => u,
        Err(_) => {
            let _ = req.respond(
                Response::from_string("Proxy configuration error")
                    .with_status_code(StatusCode(500)),
            );
            return;
        }
    };
    let upstream_url = build_upstream_url(resolved_target.as_str(), rest);
    drop(resolved_target);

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

    let wants_sse = req.headers().iter().any(|h| {
        h.field.as_str().as_str().eq_ignore_ascii_case("accept")
            && h.value
                .as_str()
                .to_ascii_lowercase()
                .contains("text/event-stream")
    });
    let agent = if wants_sse {
        &agents.sse
    } else {
        &agents.standard
    };
    let method = req.method().as_str().to_string();
    let mut up_req = agent.request(&method, upstream_url.as_str());

    // Copy safe headers; strip auth, cookies, host, accept-encoding, and hop-by-hop headers
    for h in req.headers() {
        let name_lower = h.field.as_str().as_str().to_ascii_lowercase();
        if is_hop_by_hop_header(&name_lower)
            || matches!(
                name_lower.as_str(),
                "host"
                    | "content-length"
                    | "authorization"
                    | "proxy-authorization"
                    | "cookie"
                    | "accept-encoding"
            )
        {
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
        Err(_) => {
            let _ = req.respond(
                Response::from_string("Proxy configuration error")
                    .with_status_code(StatusCode(500)),
            );
            return;
        }
    }

    let up_res = if body.is_empty() {
        up_req.call()
    } else {
        up_req.send_bytes(&body)
    };
    drop(upstream_url);

    let up_resp = match up_res {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => {
            let msg = format!("Upstream error: {}", e);
            let clean = store
                .redact_text(&msg)
                .unwrap_or_else(|_| "Upstream error".to_string());
            let _ = req.respond(Response::from_string(clean).with_status_code(StatusCode(502)));
            return;
        }
    };

    let status = up_resp.status();
    let resp_headers = collect_ureq_headers(&up_resp);
    let clean_headers = match redact_response_headers(&resp_headers, store) {
        Ok(h) => h,
        Err(e) => {
            let _ = req.respond(
                Response::from_string(format!("Redaction error: {}", e))
                    .with_status_code(StatusCode(500)),
            );
            return;
        }
    };

    if is_sse_response(&resp_headers) {
        let redactor = match store.streaming_redactor() {
            Ok(r) => r,
            Err(e) => {
                let _ = req.respond(
                    Response::from_string(format!("Redaction error: {}", e))
                        .with_status_code(StatusCode(500)),
                );
                return;
            }
        };
        let sse_reader = SseRedactingReader::new(up_resp.into_reader(), redactor);
        let out_resp = Response::new(StatusCode(status), clean_headers, sse_reader, None, None);
        let _ = req.respond(out_resp);
        return;
    }

    let raw_body = match read_bounded_body(up_resp.into_reader()) {
        Ok(b) => b,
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

    let mut out_resp = Response::from_data(final_body).with_status_code(StatusCode(status));
    for header in clean_headers {
        out_resp.add_header(header);
    }
    let _ = req.respond(out_resp);
}

fn collect_ureq_headers(resp: &ureq::Response) -> Vec<(String, String)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for name in resp.headers_names() {
        if !seen.insert(name.to_ascii_lowercase()) {
            continue;
        }
        for val in resp.all(&name) {
            out.push((name.clone(), val.to_string()));
        }
    }
    out
}

fn is_sse_response(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.split(';')
                .next()
                .map(|ct| ct.trim().eq_ignore_ascii_case("text/event-stream"))
                .unwrap_or(false)
    })
}

fn is_hop_by_hop_header(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn redact_response_headers(
    resp_headers: &[(String, String)],
    store: &SecretStore,
) -> Result<Vec<Header>, String> {
    let mut clean_headers = Vec::new();
    for (hk, hv) in resp_headers {
        let low = hk.to_ascii_lowercase();
        if is_hop_by_hop_header(&low) || low == "content-length" {
            continue;
        }
        let clean_v = store.redact_text(hv)?;
        if let Ok(header) = Header::from_bytes(hk.as_bytes(), clean_v.as_bytes()) {
            clean_headers.push(header);
        }
    }
    Ok(clean_headers)
}

fn read_bounded_body<R: Read>(reader: R) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    reader
        .take(MAX_HTTP_BODY + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading upstream response: {}", e))?;
    if buf.len() as u64 > MAX_HTTP_BODY {
        return Err(format!(
            "Upstream response exceeded {} bytes limit",
            MAX_HTTP_BODY
        ));
    }
    Ok(buf)
}

struct SseRedactingReader<R: Read> {
    reader: R,
    redactor: StreamingRedactor,
    chunk_buf: Zeroizing<Vec<u8>>,
    pending: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<R: Read> SseRedactingReader<R> {
    fn new(reader: R, redactor: StreamingRedactor) -> Self {
        Self {
            reader,
            redactor,
            chunk_buf: Zeroizing::new(vec![0u8; SSE_CHUNK_SIZE]),
            pending: Vec::new(),
            pos: 0,
            eof: false,
        }
    }
}

impl<R: Read> Read for SseRedactingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.pending.len() {
            if self.eof {
                return Ok(0);
            }
            self.pending.clear();
            self.pos = 0;
            let n = self.reader.read(&mut self.chunk_buf)?;
            if n == 0 {
                self.eof = true;
                self.redactor.finish(&mut self.pending);
            } else {
                self.redactor.feed(&self.chunk_buf[..n], &mut self.pending);
            }
        }
        let n = (self.pending.len() - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.pending[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
