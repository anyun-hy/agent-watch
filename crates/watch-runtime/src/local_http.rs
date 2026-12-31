//! Read-only Mihomo HTTP transport. Fixed GET paths, literal loopback, no proxy or redirects.
use crate::storage::strict_json;
use agent_watch_core::{
    tag_config::{self, ControllerFastSnapshot, Credentials, API_PATHS},
    vpn::ObservationConsistency,
};
use serde_json::{json, Value};
use std::{
    fmt,
    io::{self, Read},
    time::{Duration, Instant},
};

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_HEADERS: usize = 32 * 1024;
/// Effective network configuration only; counters and sample times are excluded.
pub fn diagnostic_network_config(configs: &Value, proxies: &Value, rules: &Value) -> Value {
    if !configs["tun"].is_object() || rules["state"] != "available" { return Value::Null; }
    let selections: std::collections::BTreeMap<_, _> = proxies["proxies"].as_object()
        .into_iter().flatten().filter_map(|(name, value)|
            value["now"].as_str().map(|selected| (name, selected))).collect();
    let mut config = serde_json::Map::new();
    for key in ["mode", "tun", "dns", "ipv6", "interface-name", "routing-mark", "port", "mixed-port", "socks-port"] {
        config.insert(key.into(), configs[key].clone());
    }
    crate::config_store::policy_digest(&json!({"config":config,"selections":selections,"rules":rules["entries"]}))
        .map(Value::String).unwrap_or(Value::Null)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Path,
    Timeout,
    Transport,
    Protocol,
    TooLarge,
    Json,
    Status(u16),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Path => "控制接口路径未获允许",
            Self::Timeout => "本机控制接口超时",
            Self::Transport => "本机控制接口传输失败",
            Self::Protocol => "本机控制接口HTTP格式无效",
            Self::TooLarge => "本机控制接口响应过大",
            Self::Json => "本机控制接口JSON格式无效",
            Self::Status(_) => "本机控制接口返回非成功状态",
        })
    }
}
fn map_error(error: &ureq::Error) -> Error {
    match error {
        ureq::Error::Timeout(_) => Error::Timeout,
        ureq::Error::LargeResponseHeader(..) | ureq::Error::BodyExceedsLimit(_) => Error::TooLarge,
        ureq::Error::Protocol(_) | ureq::Error::Http(_) => Error::Protocol,
        ureq::Error::Io(error) => map_io(error),
        _ => Error::Transport,
    }
}
fn map_io(error: &io::Error) -> Error {
    if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        return Error::Timeout;
    }
    if let Some(inner) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<ureq::Error>())
    {
        return map_error(inner);
    }
    Error::Transport
}
#[cfg(unix)]
fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut decoded = Vec::new();
    let mut cursor = 0;
    while cursor < raw.len() {
        let remaining = &raw[cursor..];
        let Some(newline_pos) = remaining.windows(2).position(|w| w == b"\r\n") else {
            return Err(Error::Protocol);
        };
        let size_line = std::str::from_utf8(&remaining[..newline_pos]).map_err(|_| Error::Protocol)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| Error::Protocol)?;
        cursor += newline_pos + 2;

        if chunk_size == 0 {
            break;
        }

        if cursor + chunk_size > raw.len() {
            return Err(Error::Protocol);
        }

        decoded.extend_from_slice(&raw[cursor..cursor + chunk_size]);
        cursor += chunk_size;

        if cursor + 2 <= raw.len() && &raw[cursor..cursor + 2] == b"\r\n" {
            cursor += 2;
        }
    }
    Ok(decoded)
}

fn get_unix(
    socket_path: &std::path::Path,
    path: &str,
    auth: Option<&str>,
    timeout: Duration,
) -> Result<Value, Error> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path).map_err(|_| Error::Transport)?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();

    let mut request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n");
    if let Some(token) = auth {
        request.push_str(&format!("Authorization: {token}\r\n"));
    }
    request.push_str("\r\n");

    stream.write_all(request.as_bytes()).map_err(|_| Error::Transport)?;

    let mut response_bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                response_bytes.extend_from_slice(&chunk[..n]);
                if response_bytes.len() > MAX_BODY + MAX_HEADERS {
                    return Err(Error::TooLarge);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => {
                return Err(Error::Timeout);
            }
            Err(_) => return Err(Error::Transport),
        }
    }

    let double_crlf = b"\r\n\r\n";
    let header_end = response_bytes
        .windows(4)
        .position(|w| w == double_crlf)
        .ok_or(Error::Protocol)?;

    let header_str = std::str::from_utf8(&response_bytes[..header_end]).map_err(|_| Error::Protocol)?;
    let mut lines = header_str.lines();
    let status_line = lines.next().ok_or(Error::Protocol)?;
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next().ok_or(Error::Protocol)?;
    let status_code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Protocol)?;

    if !(200..300).contains(&status_code) {
        return Err(Error::Status(status_code));
    }

    let is_chunked = header_str.lines().any(|line| {
        let mut parts = line.splitn(2, ':');
        if let (Some(name), Some(val)) = (parts.next(), parts.next()) {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.trim().eq_ignore_ascii_case("chunked")
        } else {
            false
        }
    });

    let raw_body = &response_bytes[header_end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    serde_json::from_slice(&body_bytes).map_err(|_| Error::Json)
}

#[cfg(unix)]
fn delete_unix(
    socket_path: &std::path::Path,
    path: &str,
    auth: Option<&str>,
    timeout: Duration,
) -> Result<(), Error> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path).map_err(|_| Error::Transport)?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();

    let mut request =
        format!("DELETE {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(token) = auth {
        request.push_str(&format!("Authorization: {token}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|_| Error::Transport)?;

    let mut response_bytes = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                response_bytes.extend_from_slice(&chunk[..n]);
                if response_bytes.len() > MAX_HEADERS {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return Err(Error::Timeout);
            }
            Err(_) => return Err(Error::Transport),
        }
    }
    let header_end = response_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(response_bytes.len());
    let header_str =
        std::str::from_utf8(&response_bytes[..header_end]).map_err(|_| Error::Protocol)?;
    let status_line = header_str.lines().next().ok_or(Error::Protocol)?;
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next().ok_or(Error::Protocol)?;
    let status_code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Protocol)?;
    if (200..300).contains(&status_code) || status_code == 404 {
        Ok(())
    } else {
        Err(Error::Status(status_code))
    }
}

fn build_local_agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .max_response_header_size(MAX_HEADERS)
        .build()
        .into()
}

fn shared_keep_alive_agent(timeout: Duration) -> ureq::Agent {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, OnceLock};
    static POOL: OnceLock<Mutex<BTreeMap<u64, ureq::Agent>>> = OnceLock::new();
    let key = timeout.as_millis().min(u64::MAX as u128) as u64;
    let pool = POOL.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = pool.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(agent) = guard.get(&key) {
        return agent.clone();
    }
    if guard.len() >= 16 {
        guard.clear();
    }
    let agent = build_local_agent(timeout);
    guard.insert(key, agent.clone());
    agent
}

pub struct Client {
    credentials: Credentials,
    timeout: Duration,
    keep_alive: bool,
    default_agent: std::sync::OnceLock<ureq::Agent>,
}
impl Client {
    pub fn new(credentials: Credentials) -> Self {
        Self {
            credentials,
            timeout: Duration::from_millis(1500),
            keep_alive: false,
            default_agent: std::sync::OnceLock::new(),
        }
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.clamp(Duration::from_millis(1), Duration::from_millis(1500));
        self.default_agent = std::sync::OnceLock::new();
        self
    }
    pub fn with_keep_alive(mut self, keep_alive: bool) -> Self {
        self.keep_alive = keep_alive;
        self
    }
    pub fn base(&self) -> String {
        self.credentials.base()
    }
    pub fn uses_unix_socket(&self) -> bool {
        self.credentials.unix_socket().is_some()
    }
    pub fn get(&self, path: &str) -> Result<Value, Error> {
        self.get_before(path, Instant::now() + self.timeout)
    }

    /// Surgically closes a single active tunnel connection (`DELETE /connections/{id}`)
    /// without disrupting any non-AI sockets sharing the same TUN or proxy listener.
    pub fn delete_connection(&self, connection_id: &str) -> Result<(), Error> {
        let clean = connection_id.trim();
        if clean.is_empty()
            || clean.len() > 128
            || !clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::Path);
        }
        let path = format!("/connections/{clean}");
        #[cfg(unix)]
        if let Some(sock_path) = self.credentials.unix_socket() {
            let mut candidates: Vec<std::path::PathBuf> = vec![sock_path.to_path_buf()];
            let uid = agent_watch_system::effective_uid();
            let default_sock =
                std::path::PathBuf::from(format!("/var/run/tag-service/users/{uid}/tag-mihomo.sock"));
            if !candidates.contains(&default_sock) && default_sock.exists() {
                candidates.push(default_sock);
            }
            for sock in &candidates {
                if sock.exists() {
                    match delete_unix(
                        sock,
                        &path,
                        self.credentials.authorization().as_deref(),
                        self.timeout,
                    ) {
                        Ok(()) => return Ok(()),
                        Err(Error::Status(s)) => {
                            if candidates.len() <= 1 || sock == candidates.last().unwrap() {
                                return Err(Error::Status(s));
                            }
                        }
                        Err(Error::Timeout) => return Err(Error::Timeout),
                        Err(_) => continue,
                    }
                }
            }
        }
        let agent = build_local_agent(self.timeout);
        let mut request = agent
            .delete(format!("{}{path}", self.base()))
            .header("Connection", "close");
        if let Some(authorization) = self.credentials.authorization() {
            request = request.header("Authorization", authorization);
        }
        let response = request.call().map_err(|e| map_error(&e))?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(Error::Status(status))
        }
    }
    fn get_before(&self, path: &str, deadline: Instant) -> Result<Value, Error> {
        if !API_PATHS.contains(&path) {
            return Err(Error::Path);
        }
        let started = Instant::now();
        let timeout = self.timeout.min(deadline.saturating_duration_since(started));
        if timeout.is_zero() {
            return Err(Error::Timeout);
        }
        #[cfg(unix)]
        if let Some(sock_path) = self.credentials.unix_socket() {
            let mut candidates: Vec<std::path::PathBuf> = vec![sock_path.to_path_buf()];
            let uid = agent_watch_system::effective_uid();
            let default_sock = std::path::PathBuf::from(format!("/var/run/tag-service/users/{uid}/tag-mihomo.sock"));
            if !candidates.contains(&default_sock) && default_sock.exists() {
                candidates.push(default_sock);
            }

            for sock in &candidates {
                if sock.exists() {
                    match get_unix(sock, path, self.credentials.authorization().as_deref(), timeout) {
                        Ok(val) => return Ok(val),
                        Err(Error::Status(s)) => {
                            if candidates.len() <= 1 || sock == candidates.last().unwrap() {
                                return Err(Error::Status(s));
                            }
                        }
                        Err(Error::Path) => return Err(Error::Path),
                        Err(Error::TooLarge) => return Err(Error::TooLarge),
                        Err(Error::Json) => return Err(Error::Json),
                        Err(Error::Timeout) => return Err(Error::Timeout),
                        Err(_) => {
                            // Transport/connect error: fall through to next candidate socket
                            continue;
                        }
                    }
                }
            }
        }
        let agent: ureq::Agent = if self.keep_alive {
            // Bucket sub-second deadlines to 50ms steps only when tighter than self.timeout
            // so routine steady-state polls reuse one persistent keep-alive connection pool.
            let effective = if timeout >= self.timeout {
                self.timeout
            } else {
                let ms = (timeout.as_millis() as u64).max(1);
                Duration::from_millis(((ms + 49) / 50) * 50)
            };
            shared_keep_alive_agent(effective)
        } else if timeout == self.timeout {
            self.default_agent
                .get_or_init(|| build_local_agent(self.timeout))
                .clone()
        } else {
            build_local_agent(timeout)
        };
        let mut request = agent
            .get(format!("{}{path}", self.base()))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity");
        if !self.keep_alive {
            request = request.header("Connection", "close");
        }
        if let Some(authorization) = self.credentials.authorization() {
            request = request.header("Authorization", authorization);
        }
        let mut response = request.call().map_err(|e| map_error(&e))?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::Status(status));
        }
        let headers = response.headers();
        let lengths: Vec<_> = headers.get_all("content-length").iter().collect();
        if lengths.len() > 1 || (!lengths.is_empty() && headers.contains_key("transfer-encoding")) {
            return Err(Error::Protocol);
        }
        if headers
            .get("content-encoding")
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(Error::Protocol);
        }
        if let Some(length) = lengths.first() {
            let length = length.to_str().map_err(|_| Error::Protocol)?;
            if length.is_empty() || !length.bytes().all(|v| v.is_ascii_digit()) {
                return Err(Error::Protocol);
            }
            if length.parse::<u64>().map_err(|_| Error::TooLarge)? > MAX_BODY as u64 {
                return Err(Error::TooLarge);
            }
        }
        let mut bytes = Vec::new();
        response
            .body_mut()
            .with_config()
            .limit(MAX_BODY as u64 + 1)
            .reader()
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| map_io(&e))?;
        if bytes.len() > MAX_BODY {
            return Err(Error::TooLarge);
        }
        let value = strict_json(&bytes).map_err(|_| Error::Json)?;
        if !value.is_object() {
            return Err(Error::Json);
        }
        if started.elapsed() > timeout || Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        Ok(value)
    }
    pub fn snapshot(&self, group: &str) -> (Value, Vec<Value>) {
        let unavailable = || {
            (
                json!({"state":"unavailable","reason":"本机控制接口配置、鉴权、响应或访问不可用", "rules":{"state":"unavailable","reason":"控制接口未验证","entries":[]}}),
                Vec::new(),
            )
        };
        let required = (|| {
            Ok::<_, Error>((
                self.get("/configs")?,
                self.get("/proxies")?,
                self.get("/connections")?,
            ))
        })();
        let (configs, proxies, connections) = match required {
            Ok(v) => v,
            Err(Error::Status(code)) => {
                let (mut report, records) = unavailable();
                report["reason"] = json!(format!("控制接口 HTTP {code}"));
                return (report, records);
            }
            Err(_) => return unavailable(),
        };
        let rules=match self.get("/rules"){
            Ok(value)=>tag_config::published_rules(&value).unwrap_or_else(|_|json!({"state":"unavailable","reason":"控制接口规则表不可用或格式不完整","entries":[]})),
            Err(Error::Status(code))=>json!({"state":"unavailable","reason":format!("控制接口规则表 HTTP {code}"),"entries":[]}),
            Err(_)=>json!({"state":"unavailable","reason":"控制接口规则表不可用或格式不完整","entries":[]})
        };
        tag_config::api_snapshot(&self.base(), group, &configs, &proxies, &connections, rules)
            .map(|(mut api, rows)| {
                api["network_config"] = diagnostic_network_config(&configs, &proxies, &api["rules"]);
                let active_ports = tag_config::active_proxy_ports(&configs);
                if !active_ports.is_empty() {
                    api["active_ports"] = json!(active_ports);
                }
                (api, rows)
            })
            .unwrap_or_else(|_| unavailable())
    }

    /// Fast read-only controller state observation for `VpnObserver`.
    /// Never requests `/connections` on the fast path, and verifies boundary
    /// consistency across `/configs` and `/proxies` (plus optional `/rules`).
    pub fn observe_fast_vpn_state(
        &self,
        group: &str,
        expected_host: &str,
        expected_port: Option<u16>,
        include_rules: bool,
    ) -> Result<(ControllerFastSnapshot, ObservationConsistency), Error> {
        self.observe_fast_vpn_state_before(
            group, expected_host, expected_port, include_rules,
            Instant::now() + self.timeout * 5,
        )
    }

    /// All controller requests, including the closing consistency read, share
    /// one deadline. A partial snapshot never substitutes for that last read.
    pub fn observe_fast_vpn_state_before(
        &self,
        group: &str,
        expected_host: &str,
        expected_port: Option<u16>,
        include_rules: bool,
        deadline: Instant,
    ) -> Result<(ControllerFastSnapshot, ObservationConsistency), Error> {
        let configs_before = self.get_before("/configs", deadline)?;
        let proxies_before = self.get_before("/proxies", deadline)?;
        let rules_payload = if include_rules {
            Some(self.get_before("/rules", deadline)?)
        } else {
            None
        };
        let snap_before = tag_config::fast_controller_snapshot(
            &self.base(),
            group,
            expected_host,
            expected_port,
            &configs_before,
            &proxies_before,
            rules_payload.as_ref(),
        )
        .map_err(|_| Error::Protocol)?;

        if let Some(ref rev_before) = snap_before.revision {
            let configs_after = self.get_before("/configs", deadline)?;
            let rev_after = configs_after.get("revision").and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            });
            if rev_after.as_deref() == Some(rev_before.as_str()) {
                return Ok((snap_before, ObservationConsistency::RevisionVerified));
            }
            return Ok((
                snap_before,
                ObservationConsistency::InconsistentSnapshot(
                    "controller_revision_changed_during_sample".into(),
                ),
            ));
        }

        // Two-phase boundary verification when controller does not expose a monotonic revision
        let configs_after = self.get_before("/configs", deadline)?;
        let proxies_after = self.get_before("/proxies", deadline)?;
        let snap_after = tag_config::fast_controller_snapshot(
            &self.base(),
            group,
            expected_host,
            expected_port,
            &configs_after,
            &proxies_after,
            rules_payload.as_ref(),
        )
        .map_err(|_| Error::Protocol)?;

        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }

        let consistent = snap_before.running_mode == snap_after.running_mode
            && snap_before.upstream_endpoint == snap_after.upstream_endpoint
            && snap_before.upstream_protocol == snap_after.upstream_protocol
            && snap_before.tun_enabled == snap_after.tun_enabled
            && snap_before.selected_group == snap_after.selected_group
            && snap_before.selected_node == snap_after.selected_node
            && snap_before.proxy_chain == snap_after.proxy_chain;
        if consistent {
            Ok((snap_before, ObservationConsistency::BoundaryVerified))
        } else {
            Ok((
                snap_after,
                ObservationConsistency::InconsistentSnapshot(
                    "controller_state_mutated_during_boundary_read".into(),
                ),
            ))
        }
    }
}
