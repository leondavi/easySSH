//! The agent API's HTTP: one JSON request per connection on 127.0.0.1.
//!
//! Deliberately small, like the share-by-link server: HTTP/1.1 with
//! `Content-Length` bodies only, no keep-alive, no CORS. Everything that
//! reaches a handler has passed, in this order:
//!
//! 1. a `Host` of exactly `127.0.0.1:<port>` or `localhost:<port>`, so a web
//!    page that rebinds its own name to 127.0.0.1 is turned away;
//! 2. no `Origin` or `Sec-Fetch-Site` header and no `OPTIONS` — browsers add
//!    those, agents' HTTP clients do not — so a page cannot even try;
//! 3. the bearer token, compared in constant time;
//! 4. for a body, `Content-Type: application/json`, which no HTML form can
//!    send.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;

/// The longest request head accepted.
const MAX_HEAD: usize = 16 * 1024;
/// The largest body accepted. Requests are small JSON objects.
const MAX_BODY: usize = 1024 * 1024;
/// One deadline for the whole request, head and body, so a client trickling
/// bytes cannot hold a connection.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Most requests handled at once (after authentication). A long poll on a
/// transfer holds one for up to a minute.
pub const MAX_IN_FLIGHT: usize = 16;
/// Most connections open at once, authenticated or not. Beyond it new ones
/// are closed straight away, so no local user can exhaust easySSH's memory or
/// file handles by opening sockets.
pub const MAX_CONNECTIONS: usize = 64;

/// A parsed request.
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    /// The path, without the query, still percent-encoded.
    pub path: String,
    pub query: Vec<(String, String)>,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn query(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A response to write.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra: Vec<(&'static str, String)>,
}

impl Response {
    pub fn json(status: u16, value: &Value) -> Self {
        let mut body = serde_json::to_vec_pretty(value).unwrap_or_default();
        body.push(b'\n');
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body,
            extra: Vec::new(),
        }
    }

    pub fn text(status: u16, content_type: &'static str, text: &str) -> Self {
        Self {
            status,
            content_type,
            body: text.as_bytes().to_vec(),
            extra: Vec::new(),
        }
    }

    pub fn error(status: u16, code: &str, message: &str) -> Self {
        Self::json(
            status,
            &serde_json::json!({ "error": code, "message": message }),
        )
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

pub async fn write_response<S: AsyncWrite + Unpin>(stream: &mut S, resp: &Response) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
        resp.status,
        reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    for (name, value) in &resp.extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&resp.body).await;
    let _ = stream.flush().await;
}

/// Read and parse one request, or the response that refuses it.
async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    check: Option<(u16, &str)>,
) -> Result<Request, Response> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let head_len = loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| Response::error(400, "bad_request", "could not read the request"))?;
        if n == 0 {
            return Err(Response::error(
                400,
                "bad_request",
                "the request ended early",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD {
            return Err(Response::error(
                413,
                "too_large",
                "the request head is too large",
            ));
        }
    };
    if head_len > MAX_HEAD {
        return Err(Response::error(
            413,
            "too_large",
            "the request head is too large",
        ));
    }

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(&buf[..head_len]) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(Response::error(400, "bad_request", "malformed request")),
    }
    let method = parsed.method.unwrap_or_default().to_string();
    let target = parsed.path.unwrap_or_default().to_string();
    let headers: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_ascii_lowercase(),
                String::from_utf8_lossy(h.value).trim().to_string(),
            )
        })
        .collect();
    let header = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    };

    if header("transfer-encoding").is_some() {
        return Err(Response::error(
            501,
            "not_implemented",
            "chunked bodies are not supported; send Content-Length",
        ));
    }
    // No Content-Length and no Transfer-Encoding means no body (RFC 9112
    // 6.3) — which is what `curl -X POST` without `-d` sends.
    let length = match header("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| Response::error(400, "bad_request", "bad Content-Length"))?,
        None => 0,
    };
    if length > MAX_BODY {
        return Err(Response::error(413, "too_large", "the body is too large"));
    }
    // Who is asking is settled from the head alone, before reading a body:
    // a local user without the token must not make easySSH buffer a
    // megabyte per connection.
    if let Some(port_token) = check {
        let head = Request {
            method: method.clone(),
            headers: headers.clone(),
            ..Default::default()
        };
        if let Some(resp) = refuse_head(&head, port_token.0, port_token.1) {
            return Err(resp);
        }
    }
    let mut body = buf[head_len..].to_vec();
    while body.len() < length {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| Response::error(400, "bad_request", "could not read the body"))?;
        if n == 0 {
            return Err(Response::error(400, "bad_request", "the body ended early"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (target.clone(), ""),
    };
    let query = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (
                crate::publish::percent_decode(&k.replace('+', " ")),
                crate::publish::percent_decode(&v.replace('+', " ")),
            )
        })
        .collect();

    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

/// Checks 1-3 from the module comment, which need only the head.
fn refuse_head(req: &Request, port: u16, token: &str) -> Option<Response> {
    let host = req.header("host").unwrap_or("").to_ascii_lowercase();
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return Some(Response::error(
            403,
            "bad_host",
            "requests must be addressed to 127.0.0.1 or localhost with the API's port",
        ));
    }
    if req.header("origin").is_some()
        || req.header("sec-fetch-site").is_some()
        || req.method == "OPTIONS"
    {
        return Some(Response::error(
            403,
            "browser_refused",
            "the easySSH agent API does not answer web browsers",
        ));
    }
    let presented = req
        .header("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim();
    if !crate::publish::constant_time_eq(presented.as_bytes(), token.as_bytes()) {
        let mut r = Response::error(
            401,
            "unauthorized",
            "missing or out-of-date token: re-read the discovery file (it changes every time easySSH starts)",
        );
        r.extra.push(("WWW-Authenticate", "Bearer".into()));
        return Some(r);
    }
    None
}

/// Checks 1-4 from the module comment. `None` lets the request through.
pub fn refuse(req: &Request, port: u16, token: &str) -> Option<Response> {
    if let Some(r) = refuse_head(req, port, token) {
        return Some(r);
    }
    if !req.body.is_empty()
        && !req
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase()
            .starts_with("application/json")
    {
        return Some(Response::error(
            415,
            "unsupported_media_type",
            "send the body as JSON with Content-Type: application/json",
        ));
    }
    None
}

/// What answers an authenticated request.
pub type Handler =
    Arc<dyn Fn(Request) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync>;

/// Serve one connection: read, check, answer, close.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    port: u16,
    token: Arc<str>,
    limit: Arc<Semaphore>,
    handler: Handler,
) {
    let req = match tokio::time::timeout(
        REQUEST_DEADLINE,
        read_request(&mut stream, Some((port, &token))),
    )
    .await
    {
        Ok(Ok(req)) => req,
        Ok(Err(resp)) => return write_response(&mut stream, &resp).await,
        Err(_) => {
            let resp = Response::error(408, "timeout", "the request took too long to arrive");
            return write_response(&mut stream, &resp).await;
        }
    };
    if let Some(resp) = refuse(&req, port, &token) {
        return write_response(&mut stream, &resp).await;
    }
    // Taken only now, so idle or unauthenticated sockets cannot use up the
    // slots that agents need.
    let Ok(_permit) = limit.try_acquire() else {
        let resp = Response::error(503, "busy", "too many requests at once; try again shortly");
        return write_response(&mut stream, &resp).await;
    };
    let resp = handler(req).await;
    write_response(&mut stream, &resp).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn echo() -> Handler {
        Arc::new(|req: Request| {
            Box::pin(async move {
                Response::json(
                    200,
                    &serde_json::json!({
                        "method": req.method,
                        "path": req.path,
                        "q": req.query("x"),
                        "body": String::from_utf8_lossy(&req.body),
                    }),
                )
            })
        })
    }

    async fn roundtrip(raw: &str) -> (u16, String) {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(serve(
            server,
            4242,
            Arc::from(TOKEN),
            Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            echo(),
        ));
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        let status = text[9..12].parse().unwrap();
        (status, text)
    }

    fn get(path: &str, extra: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:4242\r\nAuthorization: Bearer {TOKEN}\r\n{extra}\r\n")
    }

    #[tokio::test]
    async fn a_good_request_gets_through_with_its_body_and_query() {
        let body = r#"{"a":1}"#;
        let raw = format!(
            "POST /v1/x?x=a%20b HTTP/1.1\r\nHost: localhost:4242\r\nAuthorization: Bearer {TOKEN}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (status, text) = roundtrip(&raw).await;
        assert_eq!(status, 200, "{text}");
        assert!(
            text.contains(r#""q": "a b""#) && text.contains(r#"{\"a\":1}"#),
            "{text}"
        );
        assert!(text.contains("Cache-Control: no-store"));
    }

    #[tokio::test]
    async fn browsers_rebinding_and_bad_tokens_are_refused() {
        let cases = [
            (get("/v1/status", "Origin: https://evil.example\r\n"), 403),
            (get("/v1/status", "Sec-Fetch-Site: cross-site\r\n"), 403),
            (
                format!("GET /v1/status HTTP/1.1\r\nHost: evil.example:4242\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"),
                403,
            ),
            (
                format!("GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"),
                403,
            ),
            ("GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:4242\r\n\r\n".to_string(), 401),
            (
                "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:4242\r\nAuthorization: Bearer nope\r\n\r\n".to_string(),
                401,
            ),
            (
                format!("OPTIONS /v1/status HTTP/1.1\r\nHost: 127.0.0.1:4242\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"),
                403,
            ),
        ];
        for (raw, want) in cases {
            let (status, text) = roundtrip(&raw).await;
            assert_eq!(status, want, "{raw}\n{text}");
        }
    }

    #[tokio::test]
    async fn bodies_must_be_json_with_a_length() {
        let form = format!(
            "POST /v1/x HTTP/1.1\r\nHost: 127.0.0.1:4242\r\nAuthorization: Bearer {TOKEN}\r\n\
             Content-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"
        );
        assert_eq!(roundtrip(&form).await.0, 415);
        let chunked = format!(
            "POST /v1/x HTTP/1.1\r\nHost: 127.0.0.1:4242\r\nAuthorization: Bearer {TOKEN}\r\n\
             Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );
        assert_eq!(roundtrip(&chunked).await.0, 501);
        let no_len = format!(
            "POST /v1/x HTTP/1.1\r\nHost: 127.0.0.1:4242\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
        );
        assert_eq!(
            roundtrip(&no_len).await.0,
            200,
            "no length is an empty body"
        );
        let huge = format!(
            "POST /v1/x HTTP/1.1\r\nHost: 127.0.0.1:4242\r\nAuthorization: Bearer {TOKEN}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert_eq!(roundtrip(&huge).await.0, 413);
        let big_head = format!("GET /v1/x HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert_eq!(roundtrip(&big_head).await.0, 413);
    }

    /// A client trickling its request is cut off at the one deadline.
    #[tokio::test(start_paused = true)]
    async fn a_trickled_request_runs_out_of_time() {
        let (mut client, server) = tokio::io::duplex(1024);
        let task = tokio::spawn(serve(
            server,
            4242,
            Arc::from(TOKEN),
            Arc::new(Semaphore::new(1)),
            echo(),
        ));
        for b in b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:4242\r\n" {
            // The server hangs up at its deadline, so a later write may fail.
            if client.write_all(&[*b]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 408"));
    }

    #[tokio::test]
    async fn too_many_at_once_is_busy() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let sem = Arc::new(Semaphore::new(1));
        let _held = sem.clone().try_acquire_owned().unwrap();
        let task = tokio::spawn(serve(server, 4242, Arc::from(TOKEN), sem, echo()));
        client
            .write_all(get("/v1/status", "").as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 503"));
    }
}
