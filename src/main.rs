#![forbid(unsafe_code)]

//! sigmaos-tor — Tor daemon lifecycle and stream-isolation controller.
//!
//! `check` (tor --verify-config), `write` (render torrc atomically),
//! `status` (control-port GETINFO), `isolation` (audit IsolateSOCKSAuth
//! tags), `socks-check` (SOCKS5 greeting probe).

use sigmaos_tor_lib::{is_bootstrapped, CommandRunner, RealTcp, TorController, TorError};
use std::path::PathBuf;
use std::process::ExitCode;

const PROG: &str = "sigmaos-tor";
const VERSION: &str = "0.1.0";

fn usage() -> &'static str {
    "Usage: sigmaos-tor [<option>…] <command>\n\
     \n\
     Commands:\n\
     \x20 check               verify torrc via `tor --verify-config`\n\
     \x20 write               render the managed torrc model to disk\n\
     \x20 status              query control port (GETINFO status/bootstrap/version)\n\
     \x20 newnym              request fresh Tor circuits (SIGNAL NEWNYM)\n\
     \x20 circuits            list active Tor circuits (GETINFO circuit-status)\n\
     \x20 isolation           audit SocksPort IsolateSOCKSAuth coverage\n\
     \x20 socks-check         probe the first SocksPort (SOCKS5 greeting)\n\
     \n\
     Options:\n\
     \x20     --torrc <path>    torrc file (default /etc/tor/torrc)\n\
     \x20     --tor-bin <path>  tor binary (default tor)\n\
     \x20     --json            machine-readable output\n\
     \x20     --help            show this help\n\
     \x20     --version         show the version\n"
}

fn usage_error(msg: &str) -> i32 {
    eprintln!("{PROG}: error: {msg}");
    eprintln!();
    eprint!("{}", usage());
    2
}

struct Cli {
    command: String,
    torrc: PathBuf,
    tor_bin: PathBuf,
    json: bool,
}

fn parse_args() -> Result<Cli, i32> {
    let mut cli = Cli {
        command: String::new(),
        torrc: PathBuf::from("/etc/tor/torrc"),
        tor_bin: PathBuf::from("tor"),
        json: false,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print!("{}", usage());
                return Err(0);
            }
            "--version" => {
                println!("{PROG} (SigmaOS) {VERSION}");
                return Err(0);
            }
            "--json" => cli.json = true,
            "--torrc" => {
                i += 1;
                cli.torrc = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| usage_error("--torrc takes a path"))?,
                );
            }
            "--tor-bin" => {
                i += 1;
                cli.tor_bin = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| usage_error("--tor-bin takes a path"))?,
                );
            }
            other if other.starts_with('-') => {
                return Err(usage_error(&format!("unknown option {other}")));
            }
            other => {
                if cli.command.is_empty() {
                    cli.command = other.to_string();
                } else {
                    return Err(usage_error(&format!("unexpected argument {other:?}")));
                }
            }
        }
        i += 1;
    }
    if cli.command.is_empty() {
        return Err(usage_error("missing command"));
    }
    Ok(cli)
}

fn build(cli: &Cli) -> Result<TorController<CommandRunner, RealTcp>, TorError> {
    TorController::new(
        cli.tor_bin.clone(),
        cli.torrc.clone(),
        CommandRunner,
        RealTcp,
    )
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn run(cli: Cli) -> Result<(), TorError> {
    let mut ctl = build(&cli)?;
    match cli.command.as_str() {
        "check" => {
            let out = ctl.verify_config()?;
            print!("{}", String::from_utf8_lossy(&out.stdout));
            eprint!("{}", String::from_utf8_lossy(&out.stderr));
            if cli.json {
                println!("{{\"ok\":true}}");
            } else {
                println!("{PROG}: torrc OK");
            }
        }
        "write" => {
            ctl.reload_config()?;
            ctl.write_config()?;
            if cli.json {
                println!(
                    "{{\"written\":\"{}\"}}",
                    json_escape(&cli.torrc.display().to_string())
                );
            } else {
                println!("{PROG}: wrote {}", cli.torrc.display());
            }
        }
        "status" => {
            let st = ctl.status()?;
            let booted = is_bootstrapped(&st);
            if cli.json {
                let j = |o: &Option<String>| {
                    o.as_ref()
                        .map(|s| format!("\"{}\"", json_escape(s)))
                        .unwrap_or_else(|| "null".into())
                };
                println!(
                    "{{\"status\":{},\"bootstrap\":{},\"version\":{},\"bootstrapped\":{}}}",
                    j(&st.status),
                    j(&st.bootstrap),
                    j(&st.version),
                    booted
                );
            } else {
                println!("status:      {}", st.status.as_deref().unwrap_or("?"));
                println!("bootstrap:   {}", st.bootstrap.as_deref().unwrap_or("?"));
                println!("version:     {}", st.version.as_deref().unwrap_or("?"));
                println!("bootstrapped: {booted}");
            }
        }
        "isolation" => {
            ctl.reload_config()?;
            let problems = ctl.check_isolation();
            if cli.json {
                let items: Vec<String> = problems
                    .iter()
                    .map(|p| format!("\"{}\"", json_escape(p)))
                    .collect();
                println!("{{\"problems\":[{}]}}", items.join(","));
            } else if problems.is_empty() {
                println!("{PROG}: all SocksPorts have IsolateSOCKSAuth");
            } else {
                for p in &problems {
                    println!("{PROG}: {p}");
                }
            }
            if !problems.is_empty() {
                return Err(TorError::Config(format!(
                    "{} isolation gap(s)",
                    problems.len()
                )));
            }
        }
        "socks-check" => {
            ctl.socks_probe()?;
            if cli.json {
                println!("{{\"socks\":\"ok\"}}");
            } else {
                println!("{PROG}: SOCKS5 greeting accepted");
            }
        }
        "newnym" => {
            ctl.signal_newnym()?;
            if cli.json {
                println!("{{\"newnym\":true}}");
            } else {
                println!("{PROG}: SIGNAL NEWNYM accepted");
            }
        }
        "circuits" => {
            let circs = ctl.circuits()?;
            if cli.json {
                let items: Vec<String> = circs
                    .iter()
                    .map(|c| format!("\"{}\"", json_escape(c)))
                    .collect();
                println!("{{\"circuits\":[{}]}}", items.join(","));
            } else {
                for c in &circs {
                    println!("{c}");
                }
            }
        }
        other => {
            eprintln!("{PROG}: error: unknown command {other:?}");
            return Err(TorError::Config(format!("unknown command {other}")));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(c) => c,
        Err(code) => return ExitCode::from(code as u8),
    };
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{PROG}: error: {e}");
            ExitCode::from(1)
        }
    }
}
