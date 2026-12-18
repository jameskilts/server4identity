use crate::{
    interaction::SessionCookies,
    server::{IdentityServer, IdentityServerSpaces},
    util::{
        BoxFuture, block_on, parse_cookies, parse_form_urlencoded, parse_form_urlencoded_multi,
    },
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Options,
    Head,
    Other(String),
}

impl HttpMethod {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            "OPTIONS" => Self::Options,
            "HEAD" => Self::Head,
            other => Self::Other(other.to_owned()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Head => "HEAD",
            Self::Other(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpHeaders {
    entries: Vec<(String, String)>,
}

impl HttpHeaders {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.entries
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        self.entries.push((name, value.into()));
    }

    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.entries.push((name.into(), value.into()));
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub path: String,
    pub query: Option<String>,
    pub headers: HttpHeaders,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn new(method: HttpMethod, path_and_query: impl Into<String>) -> Self {
        let raw = path_and_query.into();
        let raw = raw.split('#').next().unwrap_or(&raw);
        let (path, query) = match raw.split_once('?') {
            Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
            None => (raw.to_owned(), None),
        };
        Self {
            method,
            path,
            query,
            headers: HttpHeaders::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.append(name, value);
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn query_str(&self) -> &str {
        self.query.as_deref().unwrap_or("")
    }

    pub fn body_str(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or("")
    }

    pub fn query_params(&self) -> HashMap<String, String> {
        parse_form_urlencoded(self.query_str())
    }

    pub fn query_params_multi(&self) -> Vec<(String, String)> {
        parse_form_urlencoded_multi(self.query_str())
    }

    pub fn form_params(&self) -> HashMap<String, String> {
        parse_form_urlencoded(self.body_str())
    }

    pub fn form_params_multi(&self) -> Vec<(String, String)> {
        parse_form_urlencoded_multi(self.body_str())
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }

    pub fn cookies(&self) -> BTreeMap<String, String> {
        parse_cookies(&self.headers)
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HttpHeaders,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: HttpHeaders::new(),
            body: Vec::new(),
        }
    }

    pub fn empty(status: u16) -> Self {
        Self::new(status)
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        let mut resp = Self::new(status);
        resp.headers.insert("Content-Type", "text/plain; charset=utf-8");
        resp.body = body.into().into_bytes();
        resp
    }

    pub fn html(status: u16, body: impl Into<String>) -> Self {
        let mut resp = Self::new(status);
        resp.headers.insert("Content-Type", "text/html; charset=utf-8");
        resp.body = body.into().into_bytes();
        resp
    }

    pub fn json<T: Serialize>(status: u16, mut headers: HttpHeaders, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(bytes) => {
                if !headers.contains("content-type") {
                    headers.insert("Content-Type", "application/json");
                }
                Self {
                    status,
                    headers,
                    body: bytes,
                }
            }
            Err(e) => Self::text(500, format!("JSON serialization error: {e}")),
        }
    }

    pub fn scim_json<T: Serialize>(status: u16, value: &T) -> Self {
        let mut headers = HttpHeaders::new();
        headers.insert("Content-Type", "application/scim+json");
        headers.insert("Cache-Control", "no-store");
        Self::json(status, headers, value)
    }

    pub fn redirect(location: impl Into<String>) -> Self {
        let mut resp = Self::new(302);
        resp.headers.insert("Location", location);
        resp
    }

    pub fn not_found() -> Self {
        Self::text(404, "Not Found")
    }

    pub fn method_not_allowed() -> Self {
        Self::text(405, "Method Not Allowed")
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub fn append_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.append(name, value);
        self
    }

    pub fn with_cookies(mut self, cookies: &SessionCookies) -> Self {
        cookies.apply(&mut self.headers);
        self
    }
}

// -----------------------------------------------------------------------------
// Zero-Framework HttpApp Router + Built-In Multi-Threaded HTTP/1.1 Server
// -----------------------------------------------------------------------------

type AsyncHandler = Arc<dyn Fn(HttpRequest) -> BoxFuture<'static, HttpResponse> + Send + Sync>;
type FallbackHandler = Arc<dyn Fn(HttpRequest) -> BoxFuture<'static, HttpResponse> + Send + Sync>;

#[derive(Clone)]
pub struct HttpApp {
    routes: Vec<(HttpMethod, String, AsyncHandler)>,
    fallback: FallbackHandler,
}

impl Default for HttpApp {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpApp {
    pub fn new() -> Self {
        Self {
            routes: Vec::new(),
            fallback: Arc::new(|_req| Box::pin(async { HttpResponse::not_found() })),
        }
    }

    pub(crate) fn from_server(server: IdentityServer) -> Self {
        Self {
            routes: Vec::new(),
            fallback: Arc::new(move |req| {
                let s = server.clone();
                Box::pin(async move { s.handle(req).await })
            }),
        }
    }

    pub(crate) fn from_spaces(spaces: IdentityServerSpaces) -> Self {
        let spaces = Arc::new(spaces);
        Self {
            routes: Vec::new(),
            fallback: Arc::new(move |req| {
                let sp = Arc::clone(&spaces);
                Box::pin(async move { sp.handle(req).await })
            }),
        }
    }

    pub fn route<F>(mut self, method: HttpMethod, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(HttpRequest) -> BoxFuture<'static, HttpResponse> + Send + Sync + 'static,
    {
        self.routes.push((method, path.into(), Arc::new(handler)));
        self
    }

    pub fn get<F>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(HttpRequest) -> BoxFuture<'static, HttpResponse> + Send + Sync + 'static,
    {
        self.route(HttpMethod::Get, path, handler)
    }

    pub fn post<F>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(HttpRequest) -> BoxFuture<'static, HttpResponse> + Send + Sync + 'static,
    {
        self.route(HttpMethod::Post, path, handler)
    }

    pub fn get_sync<F>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(HttpRequest) -> HttpResponse + Send + Sync + 'static,
    {
        self.get(path, move |req| {
            let resp = handler(req);
            Box::pin(async move { resp })
        })
    }

    pub fn post_sync<F>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(HttpRequest) -> HttpResponse + Send + Sync + 'static,
    {
        self.post(path, move |req| {
            let resp = handler(req);
            Box::pin(async move { resp })
        })
    }

    pub async fn handle(&self, req: HttpRequest) -> HttpResponse {
        for (method, path, handler) in &self.routes {
            if *method == req.method && *path == req.path {
                return handler(req).await;
            }
        }
        (self.fallback)(req).await
    }

    pub fn handle_sync(&self, req: HttpRequest) -> HttpResponse {
        block_on(self.handle(req))
    }

    pub fn bind(self, addr: &str) -> io::Result<BuiltInServer> {
        BuiltInServer::bind(addr, self)
    }

    pub fn serve(self, addr: &str) -> io::Result<()> {
        self.bind(addr)?.serve()
    }
}

pub struct BuiltInServer {
    listener: TcpListener,
    app: Arc<HttpApp>,
}

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(counter: &Arc<AtomicUsize>) -> Option<ConnGuard> {
    counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            (cur < MAX_CONCURRENT_CONNECTIONS).then_some(cur + 1)
        })
        .ok()
        .map(|_| ConnGuard(Arc::clone(counter)))
}

fn spawn_connection(mut stream: TcpStream, app: &Arc<HttpApp>, active: &Arc<AtomicUsize>) {
    if let Some(guard) = try_acquire_conn(active) {
        let app = Arc::clone(app);
        thread::spawn(move || {
            let _guard = guard;
            let _ = handle_connection(stream, &app);
        });
    } else {
        let resp = HttpResponse::text(503, reason_phrase(503));
        let _ = write_http_response(&mut stream, &resp);
    }
}

impl BuiltInServer {
    pub fn bind(addr: &str, app: HttpApp) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        Ok(Self {
            listener,
            app: Arc::new(app),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn serve(self) -> io::Result<()> {
        let active = Arc::new(AtomicUsize::new(0));
        for stream in self.listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            spawn_connection(stream, &self.app, &active);
        }
        Ok(())
    }

    pub fn spawn(self) -> io::Result<ServerHandle> {
        let addr = self.listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let listener = self.listener;
        let app = self.app;

        let thread = thread::spawn(move || {
            let active = Arc::new(AtomicUsize::new(0));
            for stream in listener.incoming() {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(s) = stream {
                    spawn_connection(s, &app, &active);
                }
            }
        });

        Ok(ServerHandle {
            addr,
            stop,
            thread: Some(thread),
        })
    }
}

pub struct ServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn handle_connection(mut stream: TcpStream, app: &HttpApp) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let req = match read_http_request(&mut stream) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(status) => {
            let resp = HttpResponse::text(status, reason_phrase(status));
            return write_http_response(&mut stream, &resp);
        }
    };

    let resp = block_on(app.handle(req));
    write_http_response(&mut stream, &resp)
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    overflow_status: u16,
) -> Result<Option<String>, u16> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(|_| 400u16)?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf).map(Some).map_err(|_| 400u16);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if take > max_bytes.saturating_sub(buf.len()) {
                return Err(overflow_status);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return String::from_utf8(buf).map(Some).map_err(|_| 400u16);
        }
        if available.len() > max_bytes.saturating_sub(buf.len()) {
            return Err(overflow_status);
        }
        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, u16> {
    let mut reader = BufReader::new(stream.try_clone().map_err(|_| 500u16)?);
    let Some(request_line) = read_bounded_line(&mut reader, MAX_HEADER_BYTES, 431)? else {
        return Ok(None);
    };
    let trimmed_line = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed_line.split_whitespace();
    let method_str = parts.next().ok_or(400u16)?;
    let target = parts.next().ok_or(400u16)?;
    let version = parts.next().ok_or(400u16)?;
    if parts.next().is_some() || !version.starts_with("HTTP/") {
        return Err(400);
    }

    let method = HttpMethod::parse(method_str);
    let target_no_frag = target.split('#').next().unwrap_or(target);
    let (path, query) = match target_no_frag.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (target_no_frag.to_owned(), None),
    };

    let mut headers = HttpHeaders::new();
    let mut header_bytes = request_line.len();
    while let Some(line) = read_bounded_line(&mut reader, MAX_HEADER_BYTES - header_bytes, 431)? {
        header_bytes += line.len();
        let line_trimmed = line.trim_end_matches(['\r', '\n']);
        if line_trimmed.is_empty() {
            break;
        }
        let Some((raw_k, raw_v)) = line_trimmed.split_once(':') else {
            return Err(400);
        };
        let k = raw_k.trim();
        if !is_valid_header_name(k) {
            return Err(400);
        }
        headers.append(k, raw_v.trim());
    }

    // RFC 9112 §6.3: Reject conflicting Transfer-Encoding + Content-Length or multiple Content-Lengths
    let has_te = headers.contains("transfer-encoding");
    let cl_values: Vec<&str> = headers.get_all("content-length").collect();
    if has_te && !cl_values.is_empty() {
        return Err(400);
    }

    let content_length = if cl_values.is_empty() {
        None
    } else {
        let mut parsed_len = None;
        for raw in cl_values {
            let val: usize = raw.trim().parse().map_err(|_| 400u16)?;
            match parsed_len {
                None => parsed_len = Some(val),
                Some(prev) if prev != val => return Err(400),
                Some(_) => {}
            }
        }
        parsed_len
    };

    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if has_te && !is_chunked {
        return Err(400);
    }

    let body = if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(413);
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|_| 400u16)?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, u16> {
    let mut out = Vec::new();
    loop {
        let Some(size_line) = read_bounded_line(reader, 256, 400)? else {
            return Err(400);
        };
        let size_hex = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| 400u16)?;
        if chunk_len == 0 {
            let mut trailer_bytes = 0usize;
            while let Some(trailer) =
                read_bounded_line(reader, MAX_HEADER_BYTES - trailer_bytes, 431)?
            {
                trailer_bytes += trailer.len();
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            break;
        }
        if chunk_len > MAX_BODY_BYTES.saturating_sub(out.len()) {
            return Err(413);
        }
        let mut chunk = vec![0u8; chunk_len];
        reader.read_exact(&mut chunk).map_err(|_| 400u16)?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|_| 400u16)?;
        if crlf != *b"\r\n" {
            return Err(400);
        }
    }
    Ok(out)
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        reason_phrase(resp.status),
        resp.body.len()
    );
    for (k, v) in resp.headers.iter() {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        let clean_k: String = k.chars().filter(|c| !matches!(c, '\r' | '\n' | ':')).collect();
        if clean_k.is_empty() {
            continue;
        }
        let clean_v = v.replace(['\r', '\n'], "");
        head.push_str(&format!("{clean_k}: {clean_v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !resp.body.is_empty() {
        stream.write_all(&resp.body)?;
    }
    stream.flush()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}
