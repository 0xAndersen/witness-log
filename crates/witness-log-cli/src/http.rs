//! Minimal HTTP/1.1 server and client for `tlog-witness`, std only.
//!
//! Deliberately small: the witness protocol is two endpoints carrying
//! signed plain text, so a framework would add far more attack surface
//! and dependency weight than it removes. Everything an attacker sends is
//! bounded: header bytes, body bytes, per-read time, total request time,
//! and concurrent connections. Every response closes the connection, so
//! there is no keep-alive or pipelining state to get wrong.
//!
//! Transport security note: the protocol's integrity does not depend on
//! TLS -- checkpoints are signed by the log and cosignatures by the
//! witness, and the client verifies both, so an on-path attacker can
//! only withhold or delay. Public witnesses SHOULD still sit behind a
//! TLS-terminating proxy for privacy, and the built-in client speaks both
//! `http://` and `https://` (the `https` feature, on by default: rustls on
//! ring, Mozilla roots compiled in; `WITNESS_LOG_CA_FILE=<pem>` trusts
//! exactly the CA certificates in that file instead, for a private PKI).
//! The server side is plain HTTP only; TLS terminates in front of it.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Largest request/response head accepted.
pub const MAX_HEADER_BYTES: usize = 8 * 1024;
/// Largest body accepted. A checkpoint plus 63 proof lines is ~3 KiB.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Per-read/write socket timeout.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Total time a client gets to deliver one request (slowloris bound).
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub peer: SocketAddr,
    /// The client per-client limits apply to: the TCP peer's address, or,
    /// when the peer is a `--trusted-proxy`, the client address that proxy
    /// forwarded ([`ProxyTrust::client_of`]). Never taken from a header
    /// sent by anyone else.
    pub client: IpAddr,
    /// The `Host` header, if sent.
    pub host: Option<String>,
    /// The `Origin` header, if sent. Browsers send it on every cross-origin
    /// request and every POST; command-line and library clients do not.
    pub origin: Option<String>,
    /// Headers a proxy names the client in, as sent. Read only when the
    /// peer is a trusted proxy.
    pub client_headers: ClientHeaders,
}

/// The values of every `X-Forwarded-For` and `Fly-Client-IP` header of a
/// request, in the order they came.
#[derive(Debug, Default, Clone)]
pub struct ClientHeaders {
    pub x_forwarded_for: Vec<String>,
    pub fly_client_ip: Vec<String>,
}

/// An address range, `10.0.0.0/8` or `fdaa::/16` (a bare address is one
/// host). IPv4-mapped IPv6 addresses match as the IPv4 address they carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let net: IpAddr = addr.parse().map_err(|_| {
            format!("{s:?} is not an address range (expected e.g. 10.0.0.0/8 or fdaa::/16)")
        })?;
        let net = canonical_ip(net);
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{s:?}: the prefix length must be 0 to {max}"))?,
        };
        Ok(Self {
            net: mask(net, prefix),
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        ip.is_ipv4() == self.net.is_ipv4() && mask(ip, self.prefix) == self.net
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

/// `ip` with every bit after the first `prefix` cleared.
fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let m = u32::MAX
                .checked_shl(32 - u32::from(prefix.min(32)))
                .unwrap_or(0);
            IpAddr::V4((bits & m).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let m = u128::MAX
                .checked_shl(128 - u32::from(prefix.min(128)))
                .unwrap_or(0);
            IpAddr::V6((bits & m).into())
        }
    }
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, how a dual-stack socket
/// reports an IPv4 peer) as the IPv4 address; anything else unchanged.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// Which header a trusted proxy names the client in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientIpHeader {
    /// `X-Forwarded-For`: the rightmost address that is not itself inside
    /// a trusted range (each proxy appends the address it was reached
    /// from, so everything left of that is the client's own say-so).
    XForwardedFor,
    /// `Fly-Client-IP`: the one address Fly.io's proxy sets.
    FlyClientIp,
}

impl ClientIpHeader {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "x-forwarded-for" => Ok(Self::XForwardedFor),
            "fly-client-ip" => Ok(Self::FlyClientIp),
            _ => Err(format!("{s:?}: expected x-forwarded-for or fly-client-ip")),
        }
    }
}

/// Which peers are reverse proxies whose word about the client is taken
/// (`--trusted-proxy`, `--client-ip-header`). Empty: none, and every limit
/// is keyed on the TCP peer, as before 0.7.3.
#[derive(Debug, Clone)]
pub struct ProxyTrust {
    pub ranges: Vec<Cidr>,
    pub header: ClientIpHeader,
}

impl Default for ProxyTrust {
    fn default() -> Self {
        Self {
            ranges: Vec::new(),
            header: ClientIpHeader::XForwardedFor,
        }
    }
}

impl ProxyTrust {
    pub fn trusts(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|c| c.contains(ip))
    }

    /// The client a request from `peer` came from. A peer outside the
    /// trusted ranges is the client, whatever it sends. From a trusted
    /// peer, the address in the configured header; when that header is
    /// missing or does not parse (or, for `X-Forwarded-For`, the first
    /// untrusted hop does not), the peer itself, so a client cannot pick
    /// an address by sending junk: it shares the proxy's budget instead.
    pub fn client_of(&self, peer: IpAddr, headers: &ClientHeaders) -> IpAddr {
        let peer = canonical_ip(peer);
        if !self.trusts(peer) {
            return peer;
        }
        match self.header {
            ClientIpHeader::FlyClientIp => match headers.fly_client_ip.as_slice() {
                [one] => forwarded_ip(one).unwrap_or(peer),
                _ => peer,
            },
            ClientIpHeader::XForwardedFor => {
                let hops = headers
                    .x_forwarded_for
                    .iter()
                    .flat_map(|v| v.split(','))
                    .map(str::trim);
                for hop in hops.rev() {
                    match forwarded_ip(hop) {
                        Some(ip) if self.trusts(ip) => continue,
                        Some(ip) => return ip,
                        None => return peer,
                    }
                }
                peer
            }
        }
    }
}

/// One address as a proxy writes it: `1.2.3.4`, `1.2.3.4:5678`,
/// `2001:db8::1`, `[2001:db8::1]` or `[2001:db8::1]:443`.
fn forwarded_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']')?;
        if !(tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok()))
        {
            return None;
        }
        return ip
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|v6| canonical_ip(v6.into()));
    }
    let (ip, port) = s.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    ip.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4)
}

/// For a server that only loopback clients may use: refuse what a web
/// page in the user's browser could send. Two attacks get past a
/// loopback-peer check: a page's `fetch("http://127.0.0.1:<port>/...",
/// {mode: "no-cors", method: "POST"})` (a CORS "simple request", sent with
/// no preflight; the peer is loopback because the browser is local), and
/// DNS rebinding (a page whose host name resolves to 127.0.0.1 reads the
/// responses). The first carries an `Origin` header, the second a `Host`
/// that is not a loopback name. Non-browser clients send neither problem,
/// so this costs them nothing. (Found by the 0.6.0 security sweep, F1.)
pub fn refuse_browser_request(req: &Request, port: u16) -> Option<Response> {
    if req.origin.is_some() {
        return Some(Response::text(
            403,
            "requests from web pages are refused (an Origin header was sent); \
             this server is for local programs only\n",
        ));
    }
    let loopback_host = |h: &str| {
        let h = h.trim().to_ascii_lowercase();
        let name = match h.strip_prefix('[') {
            Some(rest) => match rest.split_once(']') {
                Some((ip, tail)) if tail.is_empty() || tail == format!(":{port}") => ip.to_string(),
                _ => return false,
            },
            None => match h.rsplit_once(':') {
                Some((n, p)) if p == port.to_string() => n.to_string(),
                Some(_) => return false,
                None => h.clone(),
            },
        };
        name == "localhost"
            || name
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false)
    };
    match &req.host {
        Some(h) if loopback_host(h) => None,
        // HTTP/1.0 clients may omit Host; nothing to rebind.
        None => None,
        Some(_) => Some(Response::text(
            403,
            "Host is not a loopback name; refused (this server is for local programs only)\n",
        )),
    }
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// Sent as `Retry-After` (seconds) on 429/503.
    pub retry_after: Option<u64>,
}

impl Response {
    pub fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.into().into_bytes(),
            retry_after: None,
        }
    }
    pub fn typed(status: u16, content_type: &'static str, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type,
            body: body.into().into_bytes(),
            retry_after: None,
        }
    }
    pub fn json(status: u16, body: String) -> Self {
        Self::typed(status, "application/json", body)
    }
    pub fn retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs);
        self
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Unknown",
    }
}

/// The address connection caps are keyed on: the full address for IPv4,
/// the /64 for IPv6 (one IPv6 client routinely owns a whole /64, so
/// per-address limits would be trivially evaded).
pub fn client_key(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V6(v6) => mask(IpAddr::V6(v6), 64),
        v4 => v4,
    }
}

/// The address rate limits on new logs and on recorded evidence are keyed
/// on: the full address for IPv4, the /48 for IPv6. Those budgets are
/// spent over a minute, not held per connection, and a /48 is what one
/// site is routinely given, so keying them on the /64 would hand a single
/// client 65,536 budgets.
pub fn enroll_key(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V6(v6) => mask(IpAddr::V6(v6), 48),
        v4 => v4,
    }
}

/// Per-read timeout that never runs past the request deadline, so the
/// slowloris bound really is REQUEST_DEADLINE (not deadline + IO_TIMEOUT).
fn bound_read(stream: &TcpStream, start: Instant) -> bool {
    let left = REQUEST_DEADLINE.saturating_sub(start.elapsed());
    if left.is_zero() {
        return false;
    }
    let _ = stream.set_read_timeout(Some(left.min(IO_TIMEOUT)));
    true
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn timed_out(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Read and validate one request. Errors are ready-to-send responses.
pub fn read_request(stream: &mut TcpStream, peer: SocketAddr) -> Result<Request, Response> {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let start = Instant::now();
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];

    let head_end = loop {
        if let Some(pos) = find_head_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(Response::text(431, "request head too large\n"));
        }
        if !bound_read(stream, start) {
            return Err(Response::text(408, "request too slow\n"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Response::text(400, "connection closed mid-request\n")),
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            Err(e) if timed_out(&e) => return Err(Response::text(408, "request too slow\n")),
            Err(_) => return Err(Response::text(400, "read error\n")),
        }
    };
    if head_end > MAX_HEADER_BYTES {
        return Err(Response::text(431, "request head too large\n"));
    }

    let head = std::str::from_utf8(buf.get(..head_end).unwrap_or(&[]))
        .map_err(|_| Response::text(400, "request head is not UTF-8\n"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None) if !m.is_empty() && t.starts_with('/') => (m, t, v),
        _ => return Err(Response::text(400, "malformed request line\n")),
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(Response::text(505, "HTTP/1.0 or HTTP/1.1 only\n"));
    }

    let mut content_length: Option<usize> = None;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut client_headers = ClientHeaders::default();
    for line in lines {
        // Only CRLF ends a line. A bare CR or LF inside a "line" is the
        // classic way to hide a header from one parser and show it to
        // another; refuse it outright.
        if line.contains('\n') || line.contains('\r') {
            return Err(Response::text(400, "bare CR or LF in request head\n"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(Response::text(400, "malformed header line\n"));
        };
        if name.is_empty() || name.contains(' ') {
            return Err(Response::text(400, "malformed header name\n"));
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Err(Response::text(400, "duplicate Host\n"));
            }
            host = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("origin") {
            origin = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("x-forwarded-for") {
            client_headers.x_forwarded_for.push(value.to_string());
        } else if name.eq_ignore_ascii_case("fly-client-ip") {
            client_headers.fly_client_ip.push(value.to_string());
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            // Chunked request bodies are a classic request-smuggling
            // vector; the protocol never needs them.
            return Err(Response::text(
                501,
                "Transfer-Encoding not supported; send Content-Length\n",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(Response::text(400, "duplicate Content-Length\n"));
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Response::text(400, "invalid Content-Length\n"));
            }
            content_length = Some(
                value
                    .parse()
                    .map_err(|_| Response::text(400, "invalid Content-Length\n"))?,
            );
        }
    }

    let path = target.split('?').next().unwrap_or(target).to_string();
    let method = method.to_string();
    let body_len = match (method.as_str(), content_length) {
        ("POST", None) => return Err(Response::text(411, "Content-Length required\n")),
        (_, Some(n)) => n,
        (_, None) => 0,
    };
    if body_len > MAX_BODY_BYTES {
        return Err(Response::text(413, "body too large\n"));
    }

    let mut body: Vec<u8> = buf.get(head_end + 4..).unwrap_or(&[]).to_vec();
    while body.len() < body_len {
        if !bound_read(stream, start) {
            return Err(Response::text(408, "request too slow\n"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Response::text(400, "body shorter than Content-Length\n")),
            Ok(n) => body.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            Err(e) if timed_out(&e) => return Err(Response::text(408, "request too slow\n")),
            Err(_) => return Err(Response::text(400, "read error\n")),
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(Response::text(413, "body too large\n"));
        }
    }
    body.truncate(body_len);
    Ok(Request {
        method,
        path,
        body,
        peer,
        client: canonical_ip(peer.ip()),
        host,
        origin,
        client_headers,
    })
}

pub fn write_response(stream: &mut TcpStream, resp: &Response) {
    let retry = resp
        .retry_after
        .map(|s| format!("Retry-After: {s}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{retry}Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        resp.status,
        reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

struct IpGuard(Arc<Mutex<HashMap<IpAddr, usize>>>, IpAddr);
impl Drop for IpGuard {
    fn drop(&mut self) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Count one more connection for `key`, or `None` when it already has
/// `max` open.
fn take_slot(
    per_ip: &Arc<Mutex<HashMap<IpAddr, usize>>>,
    key: IpAddr,
    max: usize,
) -> Option<IpGuard> {
    let mut m = per_ip.lock().unwrap_or_else(|e| e.into_inner());
    let n = m.entry(key).or_insert(0);
    if *n >= max {
        if *n == 0 {
            m.remove(&key);
        }
        return None;
    }
    *n += 1;
    Some(IpGuard(per_ip.clone(), key))
}

fn busy_response() -> Response {
    Response::text(503, "busy, retry\n").retry_after(1)
}

/// Serve forever. One thread per connection, at most `max_conns` at
/// once; excess connections get an immediate 503 instead of queueing
/// unboundedly.
///
/// At most `max_per_ip` connections per client ([`client_key`]). A peer in
/// `trust`'s ranges is a reverse proxy carrying many clients: its
/// connections count only toward `max_conns` when accepted, and each
/// request toward the cap of the client the proxy names once its head is
/// read ([`ProxyTrust::client_of`]); that client is [`Request::client`].
pub fn serve<F>(
    listener: TcpListener,
    max_conns: usize,
    max_per_ip: usize,
    trust: ProxyTrust,
    handler: Arc<F>,
) where
    F: Fn(&Request) -> Response + Send + Sync + 'static,
{
    let active = Arc::new(AtomicUsize::new(0));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let trust = Arc::new(trust);
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => {
                // EMFILE/ENFILE and friends fail instantly and repeatedly;
                // without a pause this loop pins a CPU core.
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let Ok(peer) = stream.peer_addr() else {
            continue;
        };
        let busy = |stream: &mut TcpStream| {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            write_response(stream, &busy_response());
        };
        let via_proxy = trust.trusts(peer.ip());
        // Per-client cap first, so one client cannot occupy every slot
        // with idle sockets (each may be held up to REQUEST_DEADLINE). A
        // trusted proxy's client is known only once the head is read.
        let ip_guard = if via_proxy {
            None
        } else {
            match take_slot(&per_ip, client_key(peer.ip()), max_per_ip) {
                Some(g) => Some(g),
                None => {
                    busy(&mut stream);
                    continue;
                }
            }
        };
        if active.fetch_add(1, Ordering::SeqCst) >= max_conns {
            active.fetch_sub(1, Ordering::SeqCst);
            drop(ip_guard);
            busy(&mut stream);
            continue;
        }
        let guard = (ConnGuard(active.clone()), ip_guard);
        let handler = handler.clone();
        let (per_ip, trust) = (per_ip.clone(), trust.clone());
        let spawned = std::thread::Builder::new()
            .name("witness-conn".into())
            .spawn(move || {
                let _guard = guard;
                let resp = match read_request(&mut stream, peer) {
                    Ok(mut req) if via_proxy => {
                        req.client = trust.client_of(peer.ip(), &req.client_headers);
                        match take_slot(&per_ip, client_key(req.client), max_per_ip) {
                            Some(_client_slot) => handler(&req),
                            None => busy_response(),
                        }
                    }
                    Ok(req) => handler(&req),
                    Err(resp) => resp,
                };
                write_response(&mut stream, &resp);
            });
        // If the OS refuses a thread the guard was moved into the failed
        // closure and already dropped, so the slot is released.
        if spawned.is_err() {
            continue;
        }
    }
}

// ---------------------------------------------------------------- client

#[derive(Debug, Clone)]
pub struct Url {
    pub host: String,
    pub port: u16,
    /// Path prefix without a trailing slash ("" or "/witness").
    pub base_path: String,
    /// `https://`: the request goes over TLS (the `https` feature).
    pub tls: bool,
}

pub fn parse_url(s: &str) -> Result<Url, String> {
    // The URL as messages show it: on one line and bounded (it may come
    // from someone else's directory or registry entry).
    let shown = witness_log_core::echo::bounded(s);
    let (rest, tls, default_port) = if let Some(rest) = s.strip_prefix("https://") {
        if !cfg!(feature = "https") {
            return Err(format!(
                "{shown}: this witness-log was built without the `https` feature, so it speaks \
                 http:// only. Rebuild with default features, or use the library from any \
                 HTTP client"
            ));
        }
        (rest, true, 443)
    } else if let Some(rest) = s.strip_prefix("http://") {
        (rest, false, 80)
    } else {
        return Err(format!("{shown}: URL must start with http:// or https://"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (h, p) = after
            .split_once(']')
            .ok_or_else(|| format!("{shown}: bad IPv6 literal"))?;
        let port = match p.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| format!("{shown}: bad port"))?,
            None => default_port,
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse().map_err(|_| format!("{shown}: bad port"))?,
            ),
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return Err(format!("{shown}: missing host"));
    }
    // The host and path go into the request line and the Host header as
    // they are: a CR or LF would end the line and start a header (or a
    // request) of the URL's choosing, and a space would split the request
    // line. URLs come from directories and registries other people write.
    if let Some(c) = host
        .chars()
        .chain(path.chars())
        .find(|c| unfit_in_request_line(*c))
    {
        return Err(format!(
            "{}: a URL may not contain {}",
            shown,
            c.escape_unicode()
        ));
    }
    Ok(Url {
        host,
        port,
        base_path: path.trim_end_matches('/').to_string(),
        tls,
    })
}

/// White space or a control character (CR and LF included): never valid in
/// a request line or a Host header.
fn unfit_in_request_line(c: char) -> bool {
    c.is_whitespace() || c.is_control()
}

/// One request, connection closed after. Returns (status, body).
pub fn request(
    url: &Url,
    method: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>, Option<u64>), String> {
    // `parse_url` refuses these in the URL; the method and path are this
    // program's own, but a request line is never written with one either.
    if url
        .host
        .chars()
        .chain(url.base_path.chars())
        .chain(path.chars())
        .chain(method.chars())
        .any(unfit_in_request_line)
    {
        return Err(
            "refusing to send a request line with white space or a control character in it".into(),
        );
    }
    // A bad WITNESS_LOG_CA_FILE is a configuration error: say so before
    // any connection attempt can fail for some other reason.
    #[cfg(feature = "https")]
    if url.tls {
        tls::config()?;
    }
    let addrs: Vec<SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}: {e}", url.host))?
        .collect();
    let mut last_err = String::from("no addresses");
    let mut stream = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = format!("connect {a}: {e}"),
        }
    }
    let stream = stream.ok_or(last_err)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let host_header = if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let head = format!(
        "{method} {}{path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: witness-log/{}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        url.base_path,
        env!("CARGO_PKG_VERSION"),
        body.len()
    );
    if url.tls {
        #[cfg(feature = "https")]
        {
            let mut stream = tls::connect(&url.host, stream)?;
            return exchange(&mut stream, head.as_bytes(), body, timeout);
        }
        #[cfg(not(feature = "https"))]
        return Err("built without the `https` feature".into());
    }
    let mut stream = stream;
    exchange(&mut stream, head.as_bytes(), body, timeout)
}

/// Write one request and read the whole response, over plain TCP or TLS.
fn exchange<S: Read + Write>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>, Option<u64>), String> {
    stream
        .write_all(head)
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("send: {e}"))?;

    let start = Instant::now();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if start.elapsed() > timeout * 2 {
            return Err("response too slow".into());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            Err(e) if timed_out(&e) => return Err("response timed out".into()),
            Err(e) => {
                // A reset after a complete response is fine.
                if find_head_end(&buf).is_some() {
                    break;
                }
                return Err(format!("read: {e}"));
            }
        }
        if buf.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
            return Err("response too large".into());
        }
    }
    let head_end = find_head_end(&buf).ok_or("malformed response (no header terminator)")?;
    let head = std::str::from_utf8(buf.get(..head_end).unwrap_or(&[]))
        .map_err(|_| "response head not UTF-8")?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("malformed status line")?;
    let mut content_length = None;
    let mut chunked = false;
    let mut retry_after = None;
    for l in lines {
        if let Some((n, v)) = l.split_once(':') {
            if n.eq_ignore_ascii_case("retry-after") {
                retry_after = v.trim().parse::<u64>().ok();
            } else if n.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            } else if n.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let raw = buf.get(head_end + 4..).unwrap_or(&[]);
    let body = if chunked {
        decode_chunked(raw)?
    } else if let Some(n) = content_length {
        raw.get(..n)
            .ok_or("response body shorter than Content-Length")?
            .to_vec()
    } else {
        raw.to_vec()
    };
    Ok((status, body, retry_after))
}

/// Whether `https://` URLs can be used, and what their certificates are
/// checked against. A `WITNESS_LOG_CA_FILE` that does not load is the
/// `Err`, as is a build without the `https` feature.
pub fn https_ready() -> Result<String, String> {
    #[cfg(feature = "https")]
    {
        tls::config()?;
        Ok(match std::env::var_os("WITNESS_LOG_CA_FILE") {
            Some(p) => format!(
                "the CA certificates in WITNESS_LOG_CA_FILE ({})",
                p.to_string_lossy()
            ),
            None => "the Mozilla root set compiled into this binary".to_string(),
        })
    }
    #[cfg(not(feature = "https"))]
    Err("this binary was built without the `https` feature".into())
}

/// TLS for the client (`https://` witnesses and directory URLs).
#[cfg(feature = "https")]
mod tls {
    use std::net::TcpStream;
    use std::sync::{Arc, OnceLock};

    pub type Stream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

    /// Mozilla's root set compiled in, or exactly the certificates in
    /// `WITNESS_LOG_CA_FILE` (PEM) when that is set: a private CA, or a test.
    pub fn config() -> Result<Arc<rustls::ClientConfig>, String> {
        static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
        CONFIG
            .get_or_init(|| {
                let mut roots = rustls::RootCertStore::empty();
                match std::env::var_os("WITNESS_LOG_CA_FILE") {
                    Some(path) => {
                        use rustls::pki_types::pem::PemObject;
                        use rustls::pki_types::CertificateDer;
                        let shown = path.to_string_lossy().into_owned();
                        let certs = CertificateDer::pem_file_iter(&path)
                            .map_err(|e| format!("WITNESS_LOG_CA_FILE {shown}: {e}"))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| format!("WITNESS_LOG_CA_FILE {shown}: {e}"))?;
                        let (added, _) = roots.add_parsable_certificates(certs);
                        if added == 0 {
                            return Err(format!(
                                "WITNESS_LOG_CA_FILE {shown}: no usable certificates"
                            ));
                        }
                    }
                    None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
                }
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let config = rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| format!("tls: {e}"))?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Ok(Arc::new(config))
            })
            .clone()
    }

    pub fn connect(host: &str, sock: TcpStream) -> Result<Stream, String> {
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| format!("{host}: not a valid TLS server name"))?;
        let conn = rustls::ClientConnection::new(config()?, name)
            .map_err(|e| format!("tls {host}: {e}"))?;
        Ok(rustls::StreamOwned::new(conn, sock))
    }
}

/// Decode a chunked body (reverse proxies in front of witnesses use it).
fn decode_chunked(mut raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = raw
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("bad chunk header")?;
        let size_str = std::str::from_utf8(raw.get(..line_end).unwrap_or(&[]))
            .map_err(|_| "bad chunk size")?;
        let size_str = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| "bad chunk size")?;
        raw = raw.get(line_end + 2..).ok_or("truncated chunk")?;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err("chunked body too large".into());
        }
        out.extend_from_slice(raw.get(..size).ok_or("truncated chunk")?);
        raw = raw.get(size + 2..).ok_or("truncated chunk")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing() {
        let u = parse_url("http://127.0.0.1:7380/w").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.base_path.as_str()),
            ("127.0.0.1", 7380, "/w")
        );
        let u = parse_url("http://example.com").unwrap();
        assert_eq!((u.port, u.base_path.as_str()), (80, ""));
        let u = parse_url("http://[::1]:9/").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("::1", 9));
        assert!(!u.tls);
        #[cfg(feature = "https")]
        {
            let u = parse_url("https://witness.example/w/").unwrap();
            assert_eq!(
                (u.host.as_str(), u.port, u.base_path.as_str(), u.tls),
                ("witness.example", 443, "/w", true)
            );
            let u = parse_url("https://[::1]:8443").unwrap();
            assert_eq!((u.host.as_str(), u.port, u.tls), ("::1", 8443, true));
        }
        #[cfg(not(feature = "https"))]
        assert!(parse_url("https://x").is_err());
        assert!(parse_url("ftp://x").is_err());
        assert!(parse_url("http://:80").is_err());
        assert!(parse_url("http://h:notaport").is_err());
    }

    #[test]
    fn ipv6_clients_are_keyed_by_slash_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(client_key(a), client_key(b));
        assert_ne!(client_key(a), client_key(c));
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(client_key(v4), v4);
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(client_key(mapped), v4);
    }

    #[test]
    fn browser_requests_are_told_apart_from_local_programs() {
        let req = |host: Option<&str>, origin: Option<&str>| Request {
            method: "POST".into(),
            path: "/x".into(),
            body: vec![],
            peer: "127.0.0.1:1".parse().unwrap(),
            client: "127.0.0.1".parse().unwrap(),
            host: host.map(str::to_string),
            origin: origin.map(str::to_string),
            client_headers: ClientHeaders::default(),
        };
        for ok in [
            Some("127.0.0.1:7390"),
            Some("localhost:7390"),
            Some("[::1]:7390"),
            Some("127.0.0.1"),
            Some("localhost"),
            None,
        ] {
            assert!(
                refuse_browser_request(&req(ok, None), 7390).is_none(),
                "{ok:?}"
            );
        }
        for bad in [
            Some("evil.example:7390"),
            Some("evil.example"),
            Some("127.0.0.1:80"),
            Some("localhost.evil.example:7390"),
            Some("[::1]:80"),
            Some("10.0.0.1:7390"),
        ] {
            assert!(
                refuse_browser_request(&req(bad, None), 7390).is_some(),
                "{bad:?}"
            );
        }
        assert!(refuse_browser_request(&req(Some("127.0.0.1:7390"), Some("null")), 7390).is_some());
        assert!(refuse_browser_request(
            &req(Some("127.0.0.1:7390"), Some("http://127.0.0.1:7390")),
            7390
        )
        .is_some());
    }

    #[test]
    fn a_url_cannot_put_a_line_break_or_a_space_into_the_request() {
        for bad in [
            "http://witness.example\r\nX-Injected: 1/",
            "http://witness.example/w\r\n\r\nGET /admin HTTP/1.1",
            "http://witness.example/a b",
            "http://witness.example/w\n",
            "http://wit ness.example/",
            "http://witness.example/\u{0}",
            "http://witness.example/\u{85}",
            "https://witness.example\t/",
        ] {
            let e = parse_url(bad)
                .err()
                .unwrap_or_else(|| panic!("{bad:?} accepted"));
            assert!(!e.contains('\n') && !e.contains('\r'), "{e:?}");
        }
        let u = Url {
            host: "h".into(),
            port: 1,
            base_path: "/w\r\nX: y".into(),
            tls: false,
        };
        let e = request(&u, "GET", "/", b"", Duration::from_millis(10)).unwrap_err();
        assert!(e.contains("refusing"), "{e}");
        assert!(parse_url("http://witness.example/w?x=1").is_ok());
    }

    #[test]
    fn cidrs_parse_and_match() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.200.3.4".parse().unwrap()));
        assert!(c.contains("::ffff:10.1.1.1".parse().unwrap()), "mapped v4");
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
        assert!(
            !c.contains("::a00:1".parse().unwrap()),
            "not v4-compatible v6"
        );
        let c = Cidr::parse("fdaa::/16").unwrap();
        assert!(c.contains("fdaa:0:1::3".parse().unwrap()));
        assert!(!c.contains("fdab::1".parse().unwrap()));
        assert_eq!(
            Cidr::parse("192.168.1.7/24").unwrap().to_string(),
            "192.168.1.0/24"
        );
        assert_eq!(
            Cidr::parse("127.0.0.1").unwrap().to_string(),
            "127.0.0.1/32"
        );
        assert!(Cidr::parse("0.0.0.0/0")
            .unwrap()
            .contains("8.8.8.8".parse().unwrap()));
        for bad in ["10.0.0.0/33", "::/129", "nope", "10.0.0.0/x", ""] {
            assert!(Cidr::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_a_trusted_peer_names_the_client() {
        let trust = ProxyTrust {
            ranges: vec![
                Cidr::parse("10.0.0.0/8").unwrap(),
                Cidr::parse("fdaa::/16").unwrap(),
            ],
            header: ClientIpHeader::XForwardedFor,
        };
        let xff = |v: &[&str]| ClientHeaders {
            x_forwarded_for: v.iter().map(|s| s.to_string()).collect(),
            fly_client_ip: vec!["192.0.2.99".into()],
        };
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let proxy = ip("10.1.2.3");
        // An untrusted peer is the client, whatever it sends.
        assert_eq!(
            trust.client_of(ip("198.51.100.1"), &xff(&["203.0.113.5"])),
            ip("198.51.100.1")
        );
        assert_eq!(
            ProxyTrust::default().client_of(proxy, &xff(&["203.0.113.5"])),
            proxy
        );
        // The rightmost hop the proxies did not add themselves.
        assert_eq!(
            trust.client_of(proxy, &xff(&["203.0.113.5"])),
            ip("203.0.113.5")
        );
        assert_eq!(
            trust.client_of(proxy, &xff(&["6.6.6.6, 203.0.113.5", "10.9.9.9"])),
            ip("203.0.113.5"),
            "a client-supplied hop left of the real one is ignored"
        );
        assert_eq!(
            trust.client_of(proxy, &xff(&["[2001:db8::7]:443, fdaa::2"])),
            ip("2001:db8::7")
        );
        assert_eq!(
            trust.client_of(proxy, &xff(&["203.0.113.5:9999"])),
            ip("203.0.113.5")
        );
        // Junk, nothing but proxies, or no header: the proxy itself.
        for h in [
            &["unknown"][..],
            &["203.0.113.5, garbage"],
            &["10.0.0.9"],
            &[],
        ] {
            assert_eq!(trust.client_of(proxy, &xff(h)), proxy, "{h:?}");
        }
        // Fly-Client-IP: exactly one, parsed, from a trusted peer only.
        let fly = ProxyTrust {
            header: ClientIpHeader::FlyClientIp,
            ..trust.clone()
        };
        assert_eq!(
            fly.client_of(proxy, &xff(&["203.0.113.5"])),
            ip("192.0.2.99")
        );
        assert_eq!(fly.client_of(ip("192.0.2.1"), &xff(&[])), ip("192.0.2.1"));
        let two = ClientHeaders {
            x_forwarded_for: vec![],
            fly_client_ip: vec!["192.0.2.1".into(), "192.0.2.2".into()],
        };
        assert_eq!(fly.client_of(proxy, &two), proxy);
        assert_eq!(
            ClientIpHeader::parse("Fly-Client-IP").unwrap(),
            ClientIpHeader::FlyClientIp
        );
        assert!(ClientIpHeader::parse("x-real-ip").is_err());
    }

    #[test]
    fn enrollment_is_keyed_on_a_wider_ipv6_prefix_than_connections() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:ffff::1".parse().unwrap();
        assert_ne!(client_key(a), client_key(b), "different /64s");
        assert_eq!(enroll_key(a), enroll_key(b), "one /48");
        assert_ne!(
            enroll_key(a),
            enroll_key("2001:db8:2::1".parse().unwrap()),
            "another /48"
        );
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(enroll_key(v4), v4);
        assert_eq!(enroll_key("::ffff:10.0.0.1".parse().unwrap()), v4);
    }

    /// Behind a trusted proxy, the per-client connection cap applies to
    /// each forwarded client: one client cannot take every slot, and
    /// another still gets in.
    #[test]
    fn behind_a_trusted_proxy_each_client_has_its_own_cap() {
        use std::sync::atomic::AtomicBool;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let entered = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let (e, r) = (entered.clone(), release.clone());
        let handler = Arc::new(move |req: &Request| {
            if req.path == "/hold" {
                e.fetch_add(1, Ordering::SeqCst);
                let start = Instant::now();
                while !r.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(30) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            Response::text(200, req.client.to_string())
        });
        let trust = ProxyTrust {
            ranges: vec![Cidr::parse("127.0.0.0/8").unwrap()],
            header: ClientIpHeader::XForwardedFor,
        };
        std::thread::spawn(move || serve(listener, 8, 1, trust, handler));
        let send = move |path: &str, xff: &str| -> (u16, String) {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            write!(
                s,
                "GET {path} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {xff}\r\n\r\n"
            )
            .unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            let status = out.split(' ').nth(1).unwrap_or("0").parse().unwrap_or(0);
            (
                status,
                out.split("\r\n\r\n").nth(1).unwrap_or("").to_string(),
            )
        };
        let held = std::thread::spawn(move || send("/hold", "203.0.113.7"));
        let start = Instant::now();
        while entered.load(Ordering::SeqCst) == 0 {
            assert!(start.elapsed() < Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(send("/x", "203.0.113.7").0, 503, "A's one slot is taken");
        assert_eq!(
            send("/x", "203.0.113.7, 198.51.100.9"),
            (200, "198.51.100.9".to_string()),
            "B, behind a hop A could have written, gets its own slot"
        );
        release.store(true, Ordering::SeqCst);
        assert_eq!(held.join().unwrap(), (200, "203.0.113.7".to_string()));
    }

    #[test]
    fn chunk_size_overflow_is_an_error_not_a_panic() {
        assert!(decode_chunked(b"ffffffffffffffff\r\nab").is_err());
    }

    #[test]
    fn chunked_decoding() {
        assert_eq!(
            decode_chunked(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap(),
            b"abcde"
        );
        assert!(decode_chunked(b"zz\r\n").is_err());
        assert!(decode_chunked(b"5\r\nab").is_err());
    }
}
