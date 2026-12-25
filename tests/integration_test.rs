//! Integration tests for sigmaos-tor (CLI level).

use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sigmaos-tor"))
}

fn fixture_torrc(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("tor-it-{}-{}-{}", std::process::id(), tag, n));
    std::fs::create_dir_all(&dir).unwrap();
    let torrc = dir.join("torrc");
    std::fs::write(
        &torrc,
        "SocksPort 127.0.0.1:9050 IsolateSOCKSAuth mail\n\
         ControlPort 127.0.0.1:9051\n\
         CookieAuthentication 1\n\
         DataDirectory /tmp/tor-data\n",
    )
    .unwrap();
    torrc
}

#[test]
fn help_version_exit_zero() {
    // Arrange / Act / Assert
    assert!(bin().arg("--help").output().unwrap().status.success());
    let ver = bin().arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("0.1.0"));
}

#[test]
fn write_renders_torrc_atomically() {
    // Arrange
    let torrc = fixture_torrc("write");
    // Act
    let out = bin()
        .args(["--torrc", torrc.to_str().unwrap(), "write"])
        .output()
        .unwrap();
    // Assert
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&torrc).unwrap();
    assert!(text.contains("SocksPort 127.0.0.1:9050 IsolateSOCKSAuth mail"));
    assert!(text.contains("CookieAuthentication 1"));
    assert!(!torrc.with_extension("tmp").exists());
}

#[test]
fn isolation_ok_and_gap_exit_codes() {
    // Arrange
    let good = fixture_torrc("iso-ok");
    // Act
    let out = bin()
        .args(["--torrc", good.to_str().unwrap(), "isolation"])
        .output()
        .unwrap();
    // Assert
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("IsolateSOCKSAuth"));

    // Arrange: untagged port
    let dir = std::env::temp_dir().join(format!("tor-it-gap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("torrc");
    std::fs::write(&bad, "SocksPort 127.0.0.1:9050\n").unwrap();
    // Act
    let out = bin()
        .args(["--torrc", bad.to_str().unwrap(), "isolation"])
        .output()
        .unwrap();
    // Assert
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("IsolateSOCKSAuth"));
}

#[test]
fn malformed_torrc_fails_fast() {
    // Arrange
    let dir = std::env::temp_dir().join(format!("tor-it-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("torrc");
    std::fs::write(&bad, "SocksPort not-an-address\n").unwrap();
    // Act
    let out = bin()
        .args(["--torrc", bad.to_str().unwrap(), "isolation"])
        .output()
        .unwrap();
    // Assert
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid config"));
}

#[test]
fn missing_torrc_fails_on_reload() {
    // Arrange — isolation reloads the file, so a missing torrc errors.
    let missing = PathBuf::from("/nonexistent/torrc");
    // Act
    let out = bin()
        .args(["--torrc", missing.to_str().unwrap(), "isolation"])
        .output()
        .unwrap();
    // Assert
    assert!(!out.status.success());
}
