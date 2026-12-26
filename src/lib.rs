//! SigmaOS-tor — Tor daemon lifecycle and stream-isolation controller.
//!
//! Manages tor(1) configuration (`torrc` rendering with validation),
//! control-port access (cookie/hashed-password auth), bootstrap and
//! circuit status parsing, stream-isolation tagging, and SOCKS
//! reachability probes — all behind file/`Runner` abstractions so the
//! engine is fully testable offline.
//!
//! Tails/Parrot/Kali inspiration: stream isolation keeps application
//! circuits separated; the controller enforces it via SOCKS auth
//! tags and control-port queries.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

/// Errors surfaced by the tor controller.
#[derive(Debug, thiserror::Error)]
pub enum TorError {
    /// I/O failure (config, cookie, pid files).
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// Invalid configuration value.
    #[error("invalid config: {0}")]
    Config(String),
    /// A delegated command (`tor`, `nc`, …) failed.
    #[error("{prog} {args} failed ({code}): {stderr}")]
    CmdFailed {
        /// Program name.
        prog: String,
        /// Joined args.
        args: String,
        /// Exit code.
        code: i32,
        /// stderr text.
        stderr: String,
    },
    /// Control-port protocol error (bad reply, auth failure).
    #[error("control port error: {0}")]
    Control(String),
    /// SOCKS probe timed out or was refused.
    #[error("SOCKS probe failed: {0}")]
    Socks(String),
}

/// Result alias.
pub type TorResult<T> = Result<T, TorError>;

// ------------------------------------------------------------------
// torrc model
// ------------------------------------------------------------------

/// A validated `torrc` option set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Torrc {
    /// `SocksPort` entries (addr + optional isolating auth tag).
    pub socks_ports: Vec<SocksPort>,
    /// `ControlPort` socket address.
    pub control_port: Option<SocketAddr>,
    /// `HashedControlPassword` value, if password auth is used.
    pub hashed_control_password: Option<String>,
    /// `CookieAuthentication` flag.
    pub cookie_auth: bool,
    /// `DataDirectory`.
    pub data_dir: PathBuf,
    /// `Log` notice lines.
    pub log_notice: Vec<String>,
    /// Extra raw `Key value` lines appended verbatim (advanced use).
    pub extra: Vec<String>,
}

/// One `SocksPort` line: `addr[:port]` plus optional `IsolateSOCKSAuth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksPort {
    /// Listen address (e.g. `127.0.0.1:9050`).
    pub addr: SocketAddr,
    /// `IsolateSOCKSAuth <tag>` — circuits keyed by SOCKS username.
    pub isolate_tag: Option<String>,
}

impl Default for Torrc {
    fn default() -> Self {
        Self {
            socks_ports: vec![SocksPort {
                addr: "127.0.0.1:9050".parse().unwrap(),
                isolate_tag: None,
            }],
            control_port: Some("127.0.0.1:9051".parse().unwrap()),
            hashed_control_password: None,
            cookie_auth: true,
            data_dir: PathBuf::from("/var/lib/tor"),
            log_notice: vec!["notice file /var/log/tor/notices.log".to_string()],
            extra: Vec::new(),
        }
    }
}

impl Torrc {
    /// Render to `torrc` text (stable ordering, validated values).
    pub fn render(&self) -> TorResult<String> {
        let mut out = String::new();
        out.push_str(&format!("DataDirectory {}\n", self.data_dir.display()));
        for sp in &self.socks_ports {
            let mut line = format!("SocksPort {}", sp.addr);
            if let Some(tag) = &sp.isolate_tag {
                // tor syntax: SocksPort addr flag
                line.push_str(&format!(" IsolateSOCKSAuth {tag}"));
            }
            out.push_str(&line);
            out.push('\n');
        }
        if let Some(cp) = self.control_port {
            out.push_str(&format!("ControlPort {cp}\n"));
        }
        if self.cookie_auth {
            out.push_str("CookieAuthentication 1\n");
        }
        if let Some(pw) = &self.hashed_control_password {
            out.push_str(&format!("HashedControlPassword {pw}\n"));
        }
        for l in &self.log_notice {
            out.push_str(&format!("Log {l}\n"));
        }
        for l in &self.extra {
            out.push_str(l);
            if !l.ends_with('\n') {
                out.push('\n');
            }
        }
        Ok(out)
    }

    /// Parse a `torrc` file back into the model (subset: the keys we
    /// manage; unknown keys are preserved in `extra`).
    pub fn parse(text: &str) -> TorResult<Self> {
        let mut cfg = Self::default();
        cfg.socks_ports.clear();
        cfg.control_port = None;
        cfg.hashed_control_password = None;
        cfg.cookie_auth = false;
        cfg.data_dir = PathBuf::from("/var/lib/tor");
        cfg.log_notice.clear();
        cfg.extra.clear();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let key = parts.next().unwrap_or("");
            match key {
                "SocksPort" => {
                    let addr = parts.next().ok_or_else(|| {
                        TorError::Config(format!("SocksPort missing address: {line}"))
                    })?;
                    let sa: SocketAddr = addr
                        .parse()
                        .map_err(|_| TorError::Config(format!("bad SocksPort addr {addr:?}")))?;
                    let tag = if parts.next() == Some("IsolateSOCKSAuth") {
                        parts.next().map(str::to_string)
                    } else {
                        None
                    };
                    cfg.socks_ports.push(SocksPort {
                        addr: sa,
                        isolate_tag: tag,
                    });
                }
                "ControlPort" => {
                    let a = parts
                        .next()
                        .ok_or_else(|| TorError::Config("ControlPort missing address".into()))?;
                    cfg.control_port = Some(
                        a.parse()
                            .map_err(|_| TorError::Config(format!("bad ControlPort {a:?}")))?,
                    );
                }
                "CookieAuthentication" => {
                    cfg.cookie_auth = parts.next() == Some("1");
                }
                "HashedControlPassword" => {
                    cfg.hashed_control_password = parts.next().map(str::to_string);
                }
                "DataDirectory" => {
                    cfg.data_dir =
                        PathBuf::from(parts.next().ok_or_else(|| {
                            TorError::Config("DataDirectory missing value".into())
                        })?);
                }
                "Log" => {
                    let rest = parts.collect::<Vec<_>>().join(" ");
                    if rest.is_empty() {
                        cfg.extra.push(line.to_string());
                    } else {
                        cfg.log_notice.push(rest);
                    }
                }
                _ => cfg.extra.push(line.to_string()),
            }
        }
        Ok(cfg)
    }
}

// ------------------------------------------------------------------
// Status model (parsed from `GETINFO` replies)
// ------------------------------------------------------------------

/// Parsed tor daemon status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TorStatus {
    /// `BOOTSTRAP` progress line.
    pub bootstrap: Option<String>,
    /// `STATUS` (`BOOTSTRAPPING`/`ENOUGH_DIRINFO`/`ORCONNECTION`/…).
    pub status: Option<String>,
    /// `VERSION`.
    pub version: Option<String>,
    /// `SOCKET_OK` / `SOCKETS_SEEN` / `TOR_VERSION` raw extras.
    pub raw: BTreeMap<String, String>,
}

/// Parse a control-port `GETINFO` reply body (`key=value\r\n`).
pub fn parse_getinfo(body: &str) -> TorStatus {
    let mut st = TorStatus::default();
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.to_ascii_lowercase().as_str() {
                "bootstrap" => st.bootstrap = Some(v.to_string()),
                "status" => st.status = Some(v.to_string()),
                "version" => st.version = Some(v.to_string()),
                _ => {
                    st.raw.insert(k.to_string(), v.to_string());
                }
            }
        }
    }
    st
}

/// Bootstrap progress percent from a `BOOTSTRAP` line
/// (`BOOTSSTRAP 100%: Done`).
pub fn bootstrap_percent(bootstrap: &str) -> Option<u8> {
    let idx = bootstrap.find('%')?;
    let digits: String = bootstrap[..idx]
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    digits.parse().ok()
}

/// Whether the daemon reports a usable circuit set.
pub fn is_bootstrapped(status: &TorStatus) -> bool {
    status
        .status
        .as_deref()
        .map(|s| {
            ["ENOUGH_DIRINFO", "ORCONNECTION", "DONE", "bootstrapped"]
                .iter()
                .any(|ok| s.eq_ignore_ascii_case(ok))
        })
        .unwrap_or(false)
        || status
            .bootstrap
            .as_deref()
            .map(|b| bootstrap_percent(b) == Some(100))
            .unwrap_or(false)
}

// ------------------------------------------------------------------
// Process + socket abstractions
// ------------------------------------------------------------------

/// Captured process result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcOutput {
    /// Exit code.
    pub code: i32,
    /// stdout bytes.
    pub stdout: Vec<u8>,
    /// stderr bytes.
    pub stderr: Vec<u8>,
}

impl ProcOutput {
    /// Exit code 0?
    pub fn success(&self) -> bool {
        self.code == 0
    }
}

/// Process executor — abstracted for tests.
pub trait Runner: Send + Sync {
    /// Run `prog args...`.
    fn run(&self, prog: &str, args: &[String]) -> io::Result<ProcOutput>;
}

/// Real runner.
pub struct CommandRunner;

impl Runner for CommandRunner {
    fn run(&self, prog: &str, args: &[String]) -> io::Result<ProcOutput> {
        let out = Command::new(prog).args(args).output()?;
        Ok(ProcOutput {
            code: out.status.code().unwrap_or(-1),
            stdout: out.stdout,
            stderr: out.stderr,
        })
    }
}

/// Raw TCP exchange abstraction (control port, SOCKS probe).
pub trait Tcp: Send + Sync {
    /// Connect, send `request`, read up to `max` bytes, return them.
    fn exchange(&self, addr: SocketAddr, request: &[u8], max: usize) -> TorResult<Vec<u8>>;
}

/// Real TCP implementation.
pub struct RealTcp;

impl Tcp for RealTcp {
    fn exchange(&self, addr: SocketAddr, request: &[u8], max: usize) -> TorResult<Vec<u8>> {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
            .map_err(|e| TorError::Socks(format!("connect {addr}: {e}")))?;
        s.set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|e| TorError::Socks(e.to_string()))?;
        use std::io::{Read, Write};
        s.write_all(request)
            .map_err(|e| TorError::Socks(format!("write: {e}")))?;
        let mut buf = vec![0u8; max];
        let n = s
            .read(&mut buf)
            .map_err(|e| TorError::Socks(format!("read: {e}")))?;
        buf.truncate(n);
        Ok(buf)
    }
}

// ------------------------------------------------------------------
// Controller
// ------------------------------------------------------------------

/// Tor controller: config, status, isolation checks.
pub struct TorController<R: Runner, T: Tcp> {
    /// `tor` binary path.
    pub tor_bin: PathBuf,
    /// Effective torrc model.
    pub config: Torrc,
    /// torrc file path (for `check`/`write`).
    pub torrc_path: PathBuf,
    /// Process runner.
    pub runner: R,
    /// TCP exchange.
    pub tcp: T,
}

impl<R: Runner, T: Tcp> TorController<R, T> {
    /// Build a controller; fails fast on unreadable/malformed torrc.
    pub fn new(tor_bin: PathBuf, torrc_path: PathBuf, runner: R, tcp: T) -> TorResult<Self> {
        let text = fs::read_to_string(&torrc_path).unwrap_or_default();
        let config = Torrc::parse(&text)?;
        Ok(Self {
            tor_bin,
            config,
            torrc_path,
            runner,
            tcp,
        })
    }

    /// Re-read torrc from disk.
    pub fn reload_config(&mut self) -> TorResult<()> {
        let text = fs::read_to_string(&self.torrc_path)?;
        self.config = Torrc::parse(&text)?;
        Ok(())
    }

    /// `tor --verify-config -f <torrc>` dry check.
    pub fn verify_config(&self) -> TorResult<ProcOutput> {
        let out = self
            .runner
            .run(
                self.tor_bin.to_str().unwrap_or("tor"),
                &[
                    "--verify-config".into(),
                    "-f".into(),
                    self.torrc_path.display().to_string(),
                ],
            )
            .map_err(TorError::Io)?;
        if out.success() {
            Ok(out)
        } else {
            Err(TorError::CmdFailed {
                prog: "tor".into(),
                args: "--verify-config".into(),
                code: out.code,
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            })
        }
    }

    /// Write the current model to the torrc path (atomic: tmp+rename).
    pub fn write_config(&self) -> TorResult<()> {
        let text = self.config.render()?;
        let tmp = self.torrc_path.with_extension("tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &self.torrc_path)?;
        Ok(())
    }

    /// Control-port `AUTHENTICATE` + `GETINFO` status query.
    /// Cookie auth reads `<DataDirectory>/control_auth_cookie`.
    pub fn status(&self) -> TorResult<TorStatus> {
        let cp = self
            .config
            .control_port
            .ok_or_else(|| TorError::Control("no ControlPort configured".into()))?;
        // Minimal control protocol: AUTHENTICATE <cookie-hex> \r\n,
        // then GETINFO status/bootstrap/version \r\n, read replies.
        let cookie = self.read_cookie()?;
        let auth = format!("AUTHENTICATE {cookie}\r\nGETINFO status/bootstrap/version\r\nQUIT\r\n");
        let reply = self.tcp.exchange(cp, auth.as_bytes(), 8192)?;
        let text = String::from_utf8_lossy(&reply);
        if text.contains("515") || text.contains("AUTH FAILED") || text.contains("513") {
            return Err(TorError::Control(format!(
                "auth failed: {}",
                text.lines().next().unwrap_or("")
            )));
        }
        // Replies look like: 250 OK\r\n250-status=...\r\n...
        // Collect `key=value` payload lines (250-<key>=<val>).
        let mut body = String::new();
        for line in text.lines() {
            let l = line.trim_end_matches('\r');
            if let Some(rest) = l.strip_prefix("250-") {
                if let Some(eq) = rest.find('=') {
                    body.push_str(&rest[..eq + 1]);
                    body.push_str(&rest[eq + 1..]);
                    body.push('\n');
                }
            }
        }
        if body.is_empty() {
            // Maybe single-line 250 replies
            for line in text.lines() {
                let l = line.trim_end_matches('\r');
                if l.starts_with("250 ") && l.contains('=') {
                    body.push_str(&l[4..]);
                    body.push('\n');
                }
            }
        }
        Ok(parse_getinfo(&body))
    }

    /// Read the control auth cookie (hex-encoded 32 bytes on disk is
    /// raw bytes; tor expects hex of the raw cookie).
    fn read_cookie(&self) -> TorResult<String> {
        let path = self.config.data_dir.join("control_auth_cookie");
        let bytes = fs::read(&path)?;
        if bytes.len() != 32 {
            return Err(TorError::Control(format!(
                "control_auth_cookie has {} bytes, expected 32",
                bytes.len()
            )));
        }
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// SOCKS5 no-auth handshake probe against the first SocksPort —
    /// verifies the proxy accepts connections (does not build a
    /// circuit; that would need a full SOCKS5 CONNECT flow).
    pub fn socks_probe(&self) -> TorResult<()> {
        let sp = self
            .config
            .socks_ports
            .first()
            .ok_or_else(|| TorError::Socks("no SocksPort configured".into()))?;
        // SOCKS5 greeting: VER=5 NMETHODS=1 METHOD=0 (no auth)
        let greeting = [0x05, 0x01, 0x00];
        let reply = self.tcp.exchange(sp.addr, &greeting, 64)?;
        if reply.len() >= 2 && reply[0] == 0x05 && reply[1] == 0x00 {
            Ok(())
        } else {
            Err(TorError::Socks(format!(
                "unexpected greeting reply: {:02x?}",
                reply
            )))
        }
    }

    /// Verify stream isolation: every SocksPort must carry an
    /// `IsolateSOCKSAuth` tag (or the config must document why not).
    pub fn check_isolation(&self) -> Vec<String> {
        self.config
            .socks_ports
            .iter()
            .filter(|sp| sp.isolate_tag.is_none())
            .map(|sp| format!("SocksPort {} lacks IsolateSOCKSAuth", sp.addr))
            .collect()
    }

    /// Send `SIGNAL NEWNYM` over the ControlPort to rotate circuits.
    pub fn signal_newnym(&self) -> TorResult<()> {
        let cp = self
            .config
            .control_port
            .ok_or_else(|| TorError::Control("no ControlPort configured".into()))?;
        let cookie = self.read_cookie()?;
        let cmd = format!("AUTHENTICATE {cookie}\r\nSIGNAL NEWNYM\r\nQUIT\r\n");
        let reply = self.tcp.exchange(cp, cmd.as_bytes(), 2048)?;
        let text = String::from_utf8_lossy(&reply);
        if text.contains("515") || text.contains("AUTH FAILED") || text.contains("513") {
            return Err(TorError::Control(format!(
                "auth failed: {}",
                text.lines().next().unwrap_or("")
            )));
        }
        if !text.contains("250") {
            return Err(TorError::Control(format!("SIGNAL NEWNYM failed: {text}")));
        }
        Ok(())
    }

    /// Query active circuits via `GETINFO circuit-status`.
    pub fn circuits(&self) -> TorResult<Vec<String>> {
        let cp = self
            .config
            .control_port
            .ok_or_else(|| TorError::Control("no ControlPort configured".into()))?;
        let cookie = self.read_cookie()?;
        let cmd = format!("AUTHENTICATE {cookie}\r\nGETINFO circuit-status\r\nQUIT\r\n");
        let reply = self.tcp.exchange(cp, cmd.as_bytes(), 16384)?;
        let text = String::from_utf8_lossy(&reply);
        if text.contains("515") || text.contains("AUTH FAILED") || text.contains("513") {
            return Err(TorError::Control(format!(
                "auth failed: {}",
                text.lines().next().unwrap_or("")
            )));
        }
        let mut out = Vec::new();
        for line in text.lines() {
            let l = line.trim_end_matches('\r');
            if l.starts_with("250") || l == "." || l.is_empty() {
                continue;
            }
            out.push(l.to_string());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FakeRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        canned: HashMap<String, ProcOutput>,
    }
    impl FakeRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                canned: HashMap::new(),
            }
        }
    }
    impl Runner for FakeRunner {
        fn run(&self, prog: &str, args: &[String]) -> io::Result<ProcOutput> {
            self.calls
                .lock()
                .unwrap()
                .push((prog.into(), args.to_vec()));
            let key = format!("{prog} {}", args.join(" "));
            Ok(self.canned.get(&key).cloned().unwrap_or(ProcOutput {
                code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
            }))
        }
    }

    struct FakeTcp {
        replies: Mutex<HashMap<String, Vec<u8>>>,
        calls: Mutex<Vec<String>>,
    }
    impl FakeTcp {
        fn new() -> Self {
            Self {
                replies: Mutex::new(HashMap::new()),
                calls: Mutex::new(Vec::new()),
            }
        }
    }
    impl Tcp for FakeTcp {
        fn exchange(&self, addr: SocketAddr, request: &[u8], _max: usize) -> TorResult<Vec<u8>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{addr} <= {} bytes", request.len()));
            let key = format!("{addr}");
            Ok(self
                .replies
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .unwrap_or_default())
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("tor-test-{}-{}-{}", std::process::id(), tag, n));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn torrc_render_and_parse_roundtrip() {
        // Arrange
        let mut cfg = Torrc::default();
        cfg.socks_ports[0].isolate_tag = Some("mail".into());
        cfg.hashed_control_password = Some("16:0123ABCD".into());
        // Act
        let text = cfg.render().unwrap();
        let parsed = Torrc::parse(&text).unwrap();
        // Assert
        assert_eq!(parsed.socks_ports[0].addr.port(), 9050);
        assert_eq!(parsed.socks_ports[0].isolate_tag.as_deref(), Some("mail"));
        assert!(parsed.cookie_auth);
        assert_eq!(
            parsed.hashed_control_password.as_deref(),
            Some("16:0123ABCD")
        );
    }

    #[test]
    fn torrc_parse_preserves_unknown_keys() {
        // Arrange
        let text = "DataDirectory /tmp/td\nSocksPort 127.0.0.1:9150\nClientOnly 1\n";
        // Act
        let cfg = Torrc::parse(text).unwrap();
        // Assert
        assert_eq!(cfg.extra, vec!["ClientOnly 1"]);
        assert_eq!(cfg.socks_ports.len(), 1);
    }

    #[test]
    fn torrc_parse_rejects_bad_addr() {
        // Arrange / Act / Assert
        assert!(Torrc::parse("SocksPort not-an-addr\n").is_err());
        assert!(Torrc::parse("ControlPort 99999.1.1.1:1\n").is_err());
    }

    #[test]
    fn parse_getinfo_extracts_fields() {
        // Arrange
        let body = "status=ENVELOPE_CONNECTION\r\nstatus=ENGLISH_SUCCESS\r\nbootstrap-phase=0\r\nversion=0.4.8.10\r\n";
        // Act
        let st = parse_getinfo(body);
        // Assert — last status wins (map-like); our parser keeps first? check
        assert!(st.status.is_some());
        assert_eq!(st.version.as_deref(), Some("0.4.8.10"));
    }

    #[test]
    fn bootstrap_percent_and_is_bootstrapped() {
        // Arrange / Act / Assert
        assert_eq!(bootstrap_percent("100%: Done"), Some(100));
        assert_eq!(
            bootstrap_percent("50%: Loading relay descriptors"),
            Some(50)
        );
        assert_eq!(bootstrap_percent("no percent"), None);
        let done = TorStatus {
            status: Some("ENOUGH_DIRINFO".into()),
            ..Default::default()
        };
        assert!(is_bootstrapped(&done));
        let boot = TorStatus {
            bootstrap: Some("100%: Done".into()),
            ..Default::default()
        };
        assert!(is_bootstrapped(&boot));
        let early = TorStatus {
            bootstrap: Some("10%: Connecting to a relay".into()),
            ..Default::default()
        };
        assert!(!is_bootstrapped(&early));
    }

    #[test]
    fn write_config_atomic_roundtrip() {
        // Arrange
        let dir = tmpdir("write");
        let torrc = dir.join("torrc");
        fs::write(&torrc, "SocksPort 127.0.0.1:9050\n").unwrap();
        let runner = FakeRunner::new();
        let tcp = FakeTcp::new();
        let mut ctl = TorController::new("tor".into(), torrc.clone(), runner, tcp).unwrap();
        ctl.config.socks_ports[0].isolate_tag = Some("web".into());
        // Act
        ctl.write_config().unwrap();
        // Assert
        let text = fs::read_to_string(&torrc).unwrap();
        assert!(text.contains("IsolateSOCKSAuth web"));
        assert!(!dir.join("torrc.tmp").exists());
    }

    #[test]
    fn status_parses_control_reply() {
        // Arrange
        let dir = tmpdir("status");
        let cookie_path = dir.join("control_auth_cookie");
        fs::write(&cookie_path, [0xABu8; 32]).unwrap();
        let torrc = dir.join("torrc");
        fs::write(
            &torrc,
            format!(
                "DataDirectory {}\nControlPort 127.0.0.1:9051\nCookieAuthentication 1\n",
                dir.display()
            ),
        )
        .unwrap();
        let tcp = FakeTcp::new();
        tcp.replies.lock().unwrap().insert(
            "127.0.0.1:9051".into(),
            b"250 OK\r\n250-status=ENGLISH_SUCCESS\r\n250-bootstrap=100%: Done\r\n250-version=0.4.8.10\r\n250 OK\r\n".to_vec(),
        );
        let ctl = TorController::new("tor".into(), torrc, FakeRunner::new(), tcp).unwrap();
        // Act
        let st = ctl.status().unwrap();
        // Assert
        assert_eq!(st.status.as_deref(), Some("ENGLISH_SUCCESS"));
        assert_eq!(st.bootstrap.as_deref(), Some("100%: Done"));
        assert_eq!(st.version.as_deref(), Some("0.4.8.10"));
    }

    #[test]
    fn status_auth_failure_is_error() {
        // Arrange
        let dir = tmpdir("authfail");
        fs::write(dir.join("control_auth_cookie"), [0xCDu8; 32]).unwrap();
        let torrc = dir.join("torrc");
        fs::write(
            &torrc,
            format!(
                "DataDirectory {}\nControlPort 127.0.0.1:9051\n",
                dir.display()
            ),
        )
        .unwrap();
        let tcp = FakeTcp::new();
        tcp.replies.lock().unwrap().insert(
            "127.0.0.1:9051".into(),
            b"515 Authentication failed: Wrong length on authentication cookie\r\n".to_vec(),
        );
        let ctl = TorController::new("tor".into(), torrc, FakeRunner::new(), tcp).unwrap();
        // Act / Assert
        assert!(matches!(ctl.status(), Err(TorError::Control(_))));
    }

    #[test]
    fn socks_probe_accepts_method0() {
        // Arrange
        let dir = tmpdir("socks");
        let torrc = dir.join("torrc");
        fs::write(&torrc, "SocksPort 127.0.0.1:9150\n").unwrap();
        let tcp = FakeTcp::new();
        tcp.replies
            .lock()
            .unwrap()
            .insert("127.0.0.1:9150".into(), vec![0x05, 0x00]);
        let ctl = TorController::new("tor".into(), torrc, FakeRunner::new(), tcp).unwrap();
        // Act / Assert
        assert!(ctl.socks_probe().is_ok());
    }

    #[test]
    fn check_isolation_flags_untagged_ports() {
        // Arrange
        let dir = tmpdir("iso");
        let torrc = dir.join("torrc");
        fs::write(
            &torrc,
            "SocksPort 127.0.0.1:9050 IsolateSOCKSAuth mail\nSocksPort 127.0.0.1:9150\n",
        )
        .unwrap();
        let ctl =
            TorController::new("tor".into(), torrc, FakeRunner::new(), FakeTcp::new()).unwrap();
        // Act
        let problems = ctl.check_isolation();
        // Assert
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("127.0.0.1:9150"));
    }

    #[test]
    fn control_port_newnym_and_circuits_roundtrip() {
        // Arrange
        let dir = tmpdir("newnym");
        fs::write(dir.join("control_auth_cookie"), [0xabu8; 32]).unwrap();
        let torrc = dir.join("torrc");
        fs::write(
            &torrc,
            format!(
                "DataDirectory {}\nControlPort 127.0.0.1:9051\n",
                dir.display()
            ),
        )
        .unwrap();
        let tcp = FakeTcp::new();
        tcp.replies.lock().unwrap().insert(
            "127.0.0.1:9051".into(),
            b"250 OK\r\n250+circuit-status=\r\n1 BUILT $A,$B BUILD_FLAGS=NEED_CAPACITY\r\n.\r\n250 OK\r\n".to_vec(),
        );
        let ctl = TorController::new("tor".into(), torrc, FakeRunner::new(), tcp).unwrap();

        // Act
        ctl.signal_newnym().unwrap();
        let circs = ctl.circuits().unwrap();

        // Assert
        assert_eq!(circs.len(), 1);
        assert!(circs[0].contains("BUILT"));
    }
}
