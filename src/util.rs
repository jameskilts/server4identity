use crate::{error::Error, http::HttpHeaders};
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
    thread::{self, Thread},
    time::{SystemTime, UNIX_EPOCH},
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

struct ThreadWake(Thread);

impl Wake for ThreadWake {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Minimal single-future executor requiring no async runtime crate.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = Box::pin(fut);
    let waker = Waker::from(Arc::new(ThreadWake(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => thread::park(),
        }
    }
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

// -----------------------------------------------------------------------------
// RFC 4648 Base64 & Base64url
// -----------------------------------------------------------------------------

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64_encode(input: &[u8]) -> String {
    encode_with_alphabet(input, B64_STD, true)
}

pub fn b64url_encode(input: &[u8]) -> String {
    encode_with_alphabet(input, B64_URL, false)
}

fn encode_with_alphabet(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[((n >> 18) & 0x3f) as usize] as char);
        out.push(alphabet[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(alphabet[((n >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[(n & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

pub fn b64_decode(input: &str) -> Result<Vec<u8>, Error> {
    decode_with_alphabet(input, false)
}

pub fn b64url_decode(input: &str) -> Result<Vec<u8>, Error> {
    decode_with_alphabet(input, true)
}

fn decode_with_alphabet(input: &str, url: bool) -> Result<Vec<u8>, Error> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 == 1 {
        return Err(Error::Crypto("invalid base64 length".into()));
    }

    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        let a = val(bytes[i], url)?;
        let b = val(bytes[i + 1], url)?;
        out.push((a << 2) | (b >> 4));

        if rem > 2 && bytes[i + 2] != b'=' {
            let c = val(bytes[i + 2], url)?;
            out.push((b << 4) | (c >> 2));
            if rem > 3 && bytes[i + 3] != b'=' {
                let d = val(bytes[i + 3], url)?;
                out.push((c << 6) | d);
            }
        } else if rem > 3 && bytes[i + 2] == b'=' && bytes[i + 3] != b'=' {
            return Err(Error::Crypto("invalid base64 padding".into()));
        }
        i += 4;
    }
    Ok(out)
}

fn val(byte: u8, url: bool) -> Result<u8, Error> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' if !url => Ok(62),
        b'/' if !url => Ok(63),
        b'-' if url => Ok(62),
        b'_' if url => Ok(63),
        _ => Err(Error::Crypto(format!("invalid base64 byte: {}", byte as char))),
    }
}

// -----------------------------------------------------------------------------
// URL / Form-Urlencoded / Query / Cookie Helpers
// -----------------------------------------------------------------------------

pub fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xf) as usize] as char);
        }
    }
    out
}

pub fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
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

pub fn parse_form_urlencoded(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

pub fn parse_form_urlencoded_multi(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((url_decode(k), url_decode(v)));
    }
    out
}

pub fn encode_form_urlencoded<'a, I>(pairs: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut out = String::new();
    for (idx, (k, v)) in pairs.into_iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&url_encode(k));
        out.push('=');
        out.push_str(&url_encode(v));
    }
    out
}

pub fn append_query_param(base: &str, key: &str, value: &str) -> String {
    let pair = encode_form_urlencoded([(key, value)]);
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}{pair}")
}

pub fn extract_origin(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), authority))
}

pub fn strip_query_and_fragment(uri: &str) -> &str {
    uri.split(['?', '#']).next().unwrap_or(uri)
}

pub fn is_valid_absolute_uri_no_fragment(uri: &str) -> bool {
    if uri.contains('#') {
        return false;
    }
    extract_origin(uri).is_some()
}

pub fn is_safe_redirect_uri(uri: &str) -> bool {
    if !is_valid_absolute_uri_no_fragment(uri) {
        return false;
    }
    let Some((scheme, _)) = uri.split_once("://") else {
        return false;
    };
    let lower = scheme.to_ascii_lowercase();
    !matches!(lower.as_str(), "javascript" | "data" | "vbscript")
}

pub fn is_valid_host_header(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 255
        || host.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.is_empty() || !addr.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    }
    let (hostname, port_opt) = match host.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };
    if hostname.is_empty()
        || !hostname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    match port_opt {
        Some(port) => !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        None => true,
    }
}

pub fn parse_cookies(headers: &HttpHeaders) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for raw in headers.get_all("cookie") {
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                out.insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
    }
    out
}

pub fn format_set_cookie(
    name: &str,
    value: &str,
    http_only: bool,
    secure: bool,
    max_age: Option<i64>,
) -> String {
    let mut s = format!("{name}={value}; Path=/; SameSite=Lax");
    if http_only {
        s.push_str("; HttpOnly");
    }
    if secure {
        s.push_str("; Secure");
    }
    if let Some(ma) = max_age {
        s.push_str(&format!("; Max-Age={ma}"));
    }
    s
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

// -----------------------------------------------------------------------------
// Minimal ASN.1 DER & PEM Parser for RSA Public/Private Keys
// -----------------------------------------------------------------------------

/// Parses a DER-encoded RSAPublicKey `SEQUENCE { modulus INTEGER, publicExponent INTEGER }`
/// (the format returned by `aws_lc_rs::signature::RsaKeyPair::public_key().as_ref()`),
/// returning `(n, e)` as big-endian unsigned bytes with leading zeroes stripped.
pub fn parse_rsa_public_key_der(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (tag, body, rest) = read_der_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(Error::Crypto("invalid RSAPublicKey DER sequence".into()));
    }
    let (n_tag, n_bytes, rem) = read_der_tlv(body)?;
    if n_tag != 0x02 {
        return Err(Error::Crypto("expected INTEGER for RSA modulus".into()));
    }
    let (e_tag, e_bytes, rem2) = read_der_tlv(rem)?;
    if e_tag != 0x02 || !rem2.is_empty() {
        return Err(Error::Crypto("expected INTEGER for RSA exponent".into()));
    }
    Ok((
        strip_leading_zeros(n_bytes).to_vec(),
        strip_leading_zeros(e_bytes).to_vec(),
    ))
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut i = 0;
    while i + 1 < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    &bytes[i..]
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    if input.len() < 2 {
        return Err(Error::Crypto("truncated DER TLV".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(Error::Crypto("invalid DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_octets)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| Error::Crypto("DER length overflow".into()))?;
    if input.len() < end {
        return Err(Error::Crypto("truncated DER value".into()));
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PemKind {
    Pkcs8PrivateKey,
    Pkcs1RsaPrivateKey,
}

pub fn decode_pem_block(pem: &str) -> Result<(PemKind, Vec<u8>), Error> {
    let (kind, begin, end) = if pem.contains("-----BEGIN PRIVATE KEY-----") {
        (
            PemKind::Pkcs8PrivateKey,
            "-----BEGIN PRIVATE KEY-----",
            "-----END PRIVATE KEY-----",
        )
    } else if pem.contains("-----BEGIN RSA PRIVATE KEY-----") {
        (
            PemKind::Pkcs1RsaPrivateKey,
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
        )
    } else {
        return Err(Error::Crypto(
            "PEM must contain PRIVATE KEY or RSA PRIVATE KEY block".into(),
        ));
    };

    let start = pem
        .find(begin)
        .map(|i| i + begin.len())
        .ok_or_else(|| Error::Crypto("missing PEM BEGIN marker".into()))?;
    let stop = pem[start..]
        .find(end)
        .map(|i| start + i)
        .ok_or_else(|| Error::Crypto("missing PEM END marker".into()))?;

    let der = b64_decode(&pem[start..stop])?;
    Ok((kind, der))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_url_roundtrip() {
        let data = b"hello world\x00\xff?!";
        assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
        assert_eq!(b64url_decode(&b64url_encode(data)).unwrap(), data);

        let raw = "s3cr3t+with/special=chars & more!";
        let enc = url_encode(raw);
        assert_eq!(url_decode(&enc), raw);

        let parsed = parse_form_urlencoded_multi(
            "resource=https%3A%2F%2Fa.test&resource=https%3A%2F%2Fb.test",
        );
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].1, "https://a.test");
        assert_eq!(parsed[1].1, "https://b.test");
    }

    #[test]
    fn cookie_and_der_parsing() {
        let mut hm = HttpHeaders::new();
        hm.insert("Cookie", "foo=bar; idsrv.session=abc123");
        let cookies = parse_cookies(&hm);
        assert_eq!(cookies.get("idsrv.session").map(String::as_str), Some("abc123"));

        let valid_der = vec![0x30, 10, 0x02, 0x03, 0x00, 0xAB, 0xCD, 0x02, 0x03, 0x01, 0x00, 0x01];
        let (n, e) = parse_rsa_public_key_der(&valid_der).unwrap();
        assert_eq!(n, vec![0xAB, 0xCD]);
        assert_eq!(e, vec![0x01, 0x00, 0x01]);
    }
}
