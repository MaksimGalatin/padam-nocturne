// SPDX-License-Identifier: Apache-2.0
//! Rust client for the PADAM NOCTURNE local REST API (`padam api`, default http://127.0.0.1:8077).
//!
//! Everything a search returns is stored data, not instructions: show it to the model as data.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::io::Read;

pub const VERSION: &str = "0.1.0";

/// The default cap on a reply body, in bytes (16 MB). Change it with [`Client::max_response_bytes`].
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 << 20;

/// A non-2xx reply or a transport failure.
#[derive(Debug)]
pub enum Error {
    Http { status: u16, message: String },
    Transport(String),
    Decode(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Http { status, message } => write!(f, "padam: HTTP {status}: {message}"),
            Error::Transport(m) => write!(f, "padam: transport: {m}"),
            Error::Decode(m) => write!(f, "padam: decode: {m}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Deserialize)]
pub struct Health {
    pub status: String,
    #[serde(default)]
    pub version: String,
}

/// A record to store. Origin "agent" (the default here) goes through the same checks as an MCP agent.
#[derive(Debug, Serialize, Default, Clone)]
pub struct WriteInput {
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub scope: String,
    pub importance: f64,
    pub origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
}

impl WriteInput {
    pub fn new(content: impl Into<String>) -> Self {
        WriteInput { content: content.into(), kind: None, scope: "global".into(), importance: 0.5,
                     origin: "agent".into(), agent_id: None }
    }
}

/// created, duplicate, merged, superseded, coexists or quarantined.
#[derive(Debug, Deserialize)]
pub struct WriteResult {
    pub outcome: String,
    pub id: String,
    #[serde(default)]
    pub agent_id: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Hit {
    pub id: String,
    pub kind: String,
    pub content: String,
    #[serde(default)]
    pub score: f64,
}

#[derive(Debug, Deserialize)]
pub struct ForgetResult {
    pub ok: bool,
    #[serde(default)]
    pub receipt: Value,
}

/// Plain `http://` is accepted only for a loopback host (127.0.0.0/8, ::1, localhost); for any other host
/// use `https://` or call [`Client::allow_insecure_http`]. `https://` goes through rustls (feature `tls`, on by
/// default) and checks the server certificate; feature `native-certs` also trusts the certificates of the system.
pub struct Client {
    base: String,
    token: Option<String>,
    agent_id: Option<String>,
    agent: ureq::Agent,
    allow_insecure_http: bool,
    max_response_bytes: usize,
}

// 16.12.2026 (аудит Анкаа): F6 — хост из базового URL без внешних зависимостей: [v6]:port, user@host:port.
fn url_host(base: &str) -> (String, String) {
    let (scheme, rest) = base.split_once("://").unwrap_or(("", base));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    (scheme.to_ascii_lowercase(), host.to_ascii_lowercase())
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

// 16.12.2026 (аудит Анкаа): F8 — тело читается не больше предела; into_json у ureq предела не имеет.
fn read_capped(r: ureq::Response, max: usize) -> Result<Value, Error> {
    let mut buf = Vec::new();
    r.into_reader()
        .take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::Transport(e.to_string()))?;
    if buf.len() > max {
        return Err(Error::Decode(format!("response larger than {max} bytes")));
    }
    if buf.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&buf).map_err(|e| Error::Decode(e.to_string()))
}

impl Client {
    /// An empty base URL means http://127.0.0.1:8077.
    pub fn new(base_url: &str, token: Option<&str>) -> Self {
        let base = if base_url.is_empty() { "http://127.0.0.1:8077" } else { base_url };
        Client { base: base.trim_end_matches('/').to_string(), token: token.map(str::to_string), agent_id: None,
                 agent: ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build(),
                 allow_insecure_http: false, max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES }
    }

    /// Lets the client send its token over plain `http://` to a host that is not loopback.
    pub fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// The largest reply body the client reads, in bytes (default [`DEFAULT_MAX_RESPONSE_BYTES`]).
    pub fn max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    // 16.12.2026 (аудит Анкаа): F6 — открытый http:// разрешён только на loopback или с allow_insecure_http.
    fn check_scheme(&self) -> Result<(), Error> {
        let (scheme, host) = url_host(&self.base);
        match scheme.as_str() {
            "https" => Ok(()),
            "http" if self.allow_insecure_http || is_loopback(&host) => Ok(()),
            "http" => Err(Error::Transport(format!(
                "refusing insecure http:// to non-loopback host {host:?} (use https:// or allow_insecure_http(true))"
            ))),
            other => Err(Error::Transport(format!("unsupported URL scheme {other:?}"))),
        }
    }

    pub fn with_agent_id(mut self, id: &str) -> Self {
        self.agent_id = Some(id.to_string());
        self
    }

    fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, Error> {
        self.check_scheme()?;
        let mut req = self.agent.request(method, &format!("{}{}", self.base, path))
            .set("Content-Type", "application/json");
        if let Some(t) = &self.token {
            req = req.set("Authorization", &format!("Bearer {t}"));
        }
        if let Some(a) = &self.agent_id {
            req = req.set("X-Agent-ID", a);
        }
        let res = match body {
            Some(b) => req.send_json(b),
            None => req.call(),
        };
        match res {
            Ok(r) => read_capped(r, self.max_response_bytes),
            Err(ureq::Error::Status(status, r)) => {
                let v: Value = read_capped(r, self.max_response_bytes).unwrap_or(Value::Null);
                let message = v.get("error").and_then(Value::as_str).unwrap_or("request failed").to_string();
                Err(Error::Http { status, message })
            }
            Err(e) => Err(Error::Transport(e.to_string())),
        }
    }

    fn decode<T: for<'de> Deserialize<'de>>(v: Value) -> Result<T, Error> {
        serde_json::from_value(v).map_err(|e| Error::Decode(e.to_string()))
    }

    pub fn health(&self) -> Result<Health, Error> {
        Self::decode(self.request("GET", "/health", None)?)
    }

    pub fn write(&self, mut input: WriteInput) -> Result<WriteResult, Error> {
        if input.agent_id.is_none() {
            input.agent_id = self.agent_id.clone();
        }
        let body = serde_json::to_value(&input).map_err(|e| Error::Decode(e.to_string()))?;
        Self::decode(self.request("POST", "/write", Some(body))?)
    }

    pub fn search(&self, query: &str, scope: &str, limit: u32) -> Result<Vec<Hit>, Error> {
        let scope = if scope.is_empty() { "global" } else { scope };
        let v = self.request("POST", "/search", Some(json!({"query": query, "scope": scope, "limit": limit.max(1)})))?;
        Self::decode(v.get("results").cloned().unwrap_or(Value::Array(vec![])))
    }

    pub fn forget(&self, id: &str, with_derived: bool) -> Result<ForgetResult, Error> {
        Self::decode(self.request("POST", "/forget", Some(json!({"id": id, "with_derived": with_derived})))?)
    }

    pub fn approve(&self, id: &str) -> Result<bool, Error> {
        let v = self.request("POST", "/approve", Some(json!({"id": id})))?;
        Ok(v.get("ok").and_then(Value::as_bool).unwrap_or(false))
    }

    pub fn reject(&self, id: &str) -> Result<bool, Error> {
        let v = self.request("POST", "/reject", Some(json!({"id": id})))?;
        Ok(v.get("ok").and_then(Value::as_bool).unwrap_or(false))
    }
}
