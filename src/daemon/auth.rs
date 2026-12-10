use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{header, HeaderMap, Method, StatusCode};
use tokio::sync::Mutex;

/// Constant-time byte slice comparison to prevent timing side-channels on tokens.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Bootstrap code TTL (60 s).
pub const BOOTSTRAP_TTL: Duration = Duration::from_secs(60);
/// One-time WebSocket ticket TTL (30 s).
pub const WS_TICKET_TTL: Duration = Duration::from_secs(30);
/// Session cookie TTL (24 h).
pub const SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Maximum concurrent active sessions before oldest-session eviction.
pub const MAX_SESSIONS: usize = 64;
/// Maximum outstanding WebSocket tickets before oldest-ticket eviction.
pub const MAX_WS_TICKETS: usize = 64;
/// Session cookie name.
pub const SESSION_COOKIE_NAME: &str = "pushup_session";

#[derive(Clone)]
struct SessionEntry {
    csrf_token: String,
    created_at: Instant,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct AuthState {
    pub ui_port: u16,
    pub bearer_token: String,
    bind_host: Option<String>,
    bootstrap_codes: Arc<Mutex<HashMap<String, Instant>>>,
    sessions: Arc<Mutex<HashMap<String, SessionEntry>>>, // session_id -> SessionEntry
    ws_tickets: Arc<Mutex<HashMap<String, Instant>>>,
}

impl AuthState {
    /// Generates and persists a `0600` Bearer token in `<data_dir>/auth.token` plus an initial bootstrap code.
    pub fn init(data_dir: &Path, ui_port: u16) -> std::io::Result<(Self, String)> {
        Self::init_inner(data_dir, ui_port, None)
    }

    /// Like [`AuthState::init`], but also allow the configured UI bind IP as a
    /// `Host`/`Origin` value (for `--ui-bind <lan-ip> --allow-remote`).
    pub fn init_with_bind(
        data_dir: &Path,
        ui_port: u16,
        bind: IpAddr,
    ) -> std::io::Result<(Self, String)> {
        let host = match bind {
            IpAddr::V4(v4) => format!("{v4}:{ui_port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{ui_port}"),
        };
        Self::init_inner(data_dir, ui_port, Some(host))
    }

    fn init_inner(
        data_dir: &Path,
        ui_port: u16,
        bind_host: Option<String>,
    ) -> std::io::Result<(Self, String)> {
        fs::create_dir_all(data_dir)?;
        let token_path = data_dir.join("auth.token");
        // Keep the token consistent across restarts: load a valid existing
        // token instead of rotating it on every start.
        let bearer_token = match fs::read_to_string(&token_path) {
            Ok(existing)
                if existing.trim().len() == 64
                    && existing.trim().bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600));
                }
                existing.trim().to_owned()
            }
            _ => {
                let fresh = random_hex(32)?;
                write_secret_file(&token_path, fresh.as_bytes())?;
                fresh
            }
        };

        let bootstrap = random_hex(32)?;
        let mut codes = HashMap::new();
        codes.insert(bootstrap.clone(), Instant::now() + BOOTSTRAP_TTL);

        Ok((
            Self {
                ui_port,
                bearer_token,
                bind_host,
                bootstrap_codes: Arc::new(Mutex::new(codes)),
                sessions: Arc::new(Mutex::new(HashMap::new())),
                ws_tickets: Arc::new(Mutex::new(HashMap::new())),
            },
            bootstrap,
        ))
    }

    /// Validates `Host` and `Origin` headers against the configured localhost port.
    pub fn validate_host_and_origin(&self, headers: &HeaderMap) -> bool {
        let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        if !self.is_allowed_host_port(host) {
            return false;
        }
        if headers.contains_key(header::ORIGIN) {
            let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
                return false;
            };
            let stripped = origin
                .strip_prefix("http://")
                .or_else(|| origin.strip_prefix("https://"))
                .unwrap_or("");
            if !self.is_allowed_host_port(stripped) {
                return false;
            }
        }
        true
    }

    fn is_allowed_host_port(&self, val: &str) -> bool {
        if self.bind_host.as_deref() == Some(val) {
            return true;
        }
        let p = self.ui_port;
        val == format!("127.0.0.1:{p}")
            || val == format!("localhost:{p}")
            || val == format!("[::1]:{p}")
    }

    /// Exchanges a valid one-time bootstrap code for `(session_id, csrf_token)`.
    pub async fn exchange_bootstrap(&self, code: &str) -> Option<(String, String)> {
        let mut codes = self.bootstrap_codes.lock().await;
        let exp = codes.remove(code)?;
        if Instant::now() > exp {
            return None;
        }
        let session_id = random_hex(32).ok()?;
        let csrf_token = random_hex(24).ok()?;
        let now = Instant::now();
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, entry| now <= entry.expires_at);
        while sessions.len() >= MAX_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, entry)| entry.created_at)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
        sessions.insert(
            session_id.clone(),
            SessionEntry {
                csrf_token: csrf_token.clone(),
                created_at: now,
                expires_at: now + SESSION_TTL,
            },
        );
        Some((session_id, csrf_token))
    }

    /// Issues a single-use 30-second WebSocket ticket.
    pub async fn issue_ws_ticket(&self) -> Option<String> {
        let ticket = random_hex(24).ok()?;
        let now = Instant::now();
        let mut tickets = self.ws_tickets.lock().await;
        tickets.retain(|_, exp| *exp >= now);
        while tickets.len() >= MAX_WS_TICKETS {
            let Some(oldest) = tickets
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            tickets.remove(&oldest);
        }
        tickets.insert(ticket.clone(), now + WS_TICKET_TTL);
        Some(ticket)
    }

    /// Consumes a single-use WebSocket ticket.
    pub async fn consume_ws_ticket(&self, ticket: &str) -> bool {
        let mut tickets = self.ws_tickets.lock().await;
        match tickets.remove(ticket) {
            Some(exp) => Instant::now() <= exp,
            None => false,
        }
    }

    /// Validates `Host`, `Origin`, `Sec-Fetch-Site`, and `pushup_session` cookie, returning the session CSRF token.
    pub async fn session_csrf(&self, headers: &HeaderMap) -> Result<String, StatusCode> {
        if !self.validate_host_and_origin(headers) {
            return Err(StatusCode::FORBIDDEN);
        }
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if sfs != "same-origin" && sfs != "none" {
                return Err(StatusCode::FORBIDDEN);
            }
        }

        let cookie_hdr = headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let session_id = cookie_hdr
            .split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| *k == SESSION_COOKIE_NAME)
            .map(|(_, v)| v)
            .ok_or(StatusCode::UNAUTHORIZED)?;

        let mut sessions = self.sessions.lock().await;
        match sessions.get(session_id) {
            Some(entry) if Instant::now() <= entry.expires_at => Ok(entry.csrf_token.clone()),
            Some(_) => {
                sessions.remove(session_id);
                Err(StatusCode::UNAUTHORIZED)
            }
            None => Err(StatusCode::UNAUTHORIZED),
        }
    }

    /// Authorizes an API request via Bearer token OR `pushup_session` cookie (+ `X-CSRF-Token` on mutations).
    pub async fn authorize(&self, method: &Method, headers: &HeaderMap) -> Result<(), StatusCode> {
        if !self.validate_host_and_origin(headers) {
            return Err(StatusCode::FORBIDDEN);
        }

        if let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let tok = auth
                .get(..7)
                .filter(|p| p.eq_ignore_ascii_case("Bearer "))
                .map(|_| &auth[7..]);
            if let Some(tok) = tok {
                if ct_eq(tok.as_bytes(), self.bearer_token.as_bytes()) {
                    return Ok(());
                }
            }
            return Err(StatusCode::UNAUTHORIZED);
        }

        let expected_csrf = self.session_csrf(headers).await?;

        let needs_csrf = matches!(
            *method,
            Method::POST | Method::PUT | Method::DELETE | Method::PATCH
        );
        if needs_csrf {
            let got = headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !ct_eq(got.as_bytes(), expected_csrf.as_bytes()) {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(())
    }
}

pub fn random_hex(num_bytes: usize) -> std::io::Result<String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn write_secret_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Tighten a pre-existing loose file BEFORE truncating/writing secrets.
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        f.flush()?;
        // `mode` applies only at creation; tighten pre-existing loose files too.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data)
    }
}

/// Minimal standard Base64 encoder/decoder for API JSON payloads.
pub fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    fn val(c: u8) -> Result<u32, &'static str> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 byte"),
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let n_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.chunks(4).enumerate() {
        // Padding is only legal as xx== or xxx= in the final chunk.
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 0 {
            let is_last = idx + 1 == n_chunks;
            let valid_shape = (pad == 2 && chunk[2] == b'=') || (pad == 1 && chunk[2] != b'=');
            if !is_last || !valid_shape {
                return Err("invalid base64 padding");
            }
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' { 0 } else { val(chunk[2])? };
        let d = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn auth_rejects_bad_host_origin_csrf_and_reused_ws_tickets() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, code) = AuthState::init(dir.path(), 8081).unwrap();

        let mut bad_host = HeaderMap::new();
        bad_host.insert(header::HOST, "evil.com:8081".parse().unwrap());
        assert!(!auth.validate_host_and_origin(&bad_host));

        let mut bad_origin = HeaderMap::new();
        bad_origin.insert(header::HOST, "127.0.0.1:8081".parse().unwrap());
        bad_origin.insert(header::ORIGIN, "http://evil.com".parse().unwrap());
        assert!(!auth.validate_host_and_origin(&bad_origin));

        // Bootstrap exchange
        let (sess, csrf) = auth.exchange_bootstrap(&code).await.unwrap();
        assert!(auth.exchange_bootstrap(&code).await.is_none()); // Single-use

        let mut post_hdrs = HeaderMap::new();
        post_hdrs.insert(header::HOST, "127.0.0.1:8081".parse().unwrap());
        post_hdrs.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE_NAME}={sess}").parse().unwrap(),
        );
        assert_eq!(
            auth.authorize(&Method::POST, &post_hdrs).await,
            Err(StatusCode::FORBIDDEN)
        );
        post_hdrs.insert("x-csrf-token", csrf.parse().unwrap());
        assert_eq!(auth.authorize(&Method::POST, &post_hdrs).await, Ok(()));

        // WS ticket single-use
        let ticket = auth.issue_ws_ticket().await.unwrap();
        assert!(auth.consume_ws_ticket(&ticket).await);
        assert!(!auth.consume_ws_ticket(&ticket).await);
    }

    #[test]
    fn auth_token_is_consistent_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let (auth1, _) = AuthState::init(dir.path(), 8081).unwrap();
        let (auth2, _) = AuthState::init(dir.path(), 8081).unwrap();
        assert_eq!(auth1.bearer_token, auth2.bearer_token);
        assert_eq!(auth1.bearer_token.len(), 64);
    }

    #[test]
    fn auth_allows_configured_lan_bind_host() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _) =
            AuthState::init_with_bind(dir.path(), 8081, "192.168.1.50".parse().unwrap()).unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::HOST, "192.168.1.50:8081".parse().unwrap());
        assert!(auth.validate_host_and_origin(&hdrs));
        hdrs.insert(header::HOST, "evil.com:8081".parse().unwrap());
        assert!(!auth.validate_host_and_origin(&hdrs));
        hdrs.insert(header::HOST, "127.0.0.1:8081".parse().unwrap());
        assert!(auth.validate_host_and_origin(&hdrs));
    }

    #[tokio::test]
    async fn auth_bearer_scheme_is_case_insensitive_and_nonutf8_origin_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _code) = AuthState::init(dir.path(), 8081).unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::HOST, "127.0.0.1:8081".parse().unwrap());
        hdrs.insert(
            header::AUTHORIZATION,
            format!("bearer {}", auth.bearer_token).parse().unwrap(),
        );
        assert_eq!(auth.authorize(&Method::GET, &hdrs).await, Ok(()));

        let mut bad_origin = HeaderMap::new();
        bad_origin.insert(header::HOST, "127.0.0.1:8081".parse().unwrap());
        bad_origin.insert(
            header::ORIGIN,
            axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert!(
            !auth.validate_host_and_origin(&bad_origin),
            "non-UTF8 Origin must not be treated as absent"
        );
    }

    #[tokio::test]
    async fn auth_expires_sessions_and_caps_count() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = AuthState::init(dir.path(), 8081).unwrap();

        // Insert an already-expired session and verify authorize rejects & removes it.
        {
            let mut sessions = auth.sessions.lock().await;
            sessions.insert(
                "expired_sess".to_string(),
                SessionEntry {
                    csrf_token: "csrf".to_string(),
                    created_at: Instant::now() - Duration::from_secs(100),
                    expires_at: Instant::now() - Duration::from_secs(1),
                },
            );
        }
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::HOST, "127.0.0.1:8081".parse().unwrap());
        hdrs.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE_NAME}=expired_sess")
                .parse()
                .unwrap(),
        );
        assert_eq!(
            auth.authorize(&Method::GET, &hdrs).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        assert!(auth.sessions.lock().await.is_empty());

        // Verify MAX_SESSIONS FIFO eviction via exchange_bootstrap.
        for i in 0..(MAX_SESSIONS + 5) {
            let code = format!("code_{i}");
            auth.bootstrap_codes
                .lock()
                .await
                .insert(code.clone(), Instant::now() + BOOTSTRAP_TTL);
            assert!(auth.exchange_bootstrap(&code).await.is_some());
        }
        assert_eq!(auth.sessions.lock().await.len(), MAX_SESSIONS);
    }
}
