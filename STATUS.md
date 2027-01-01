# SigmaOS-tor — Status, Connections & AI Agent Rules

> **Last Inspected:** 2026-12-25 · **License:** `GPL-3.0-or-later` · **Maturity:** `Beta`

## 1. Current Working Status

- **Description:** Tor daemon lifecycle and stream-isolation controller — torrc management, control-port auth, circuit/stream status, bootstrap monitoring, SOCKS reachability checks
- **Category / Domain:** `system` (Init System & Service Supervision)
- **Primary Language:** `Rust` · **Source Files:** 2 (916 non-empty LOC) · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes
- **Implemented:** `src/lib.rs` (`Torrc` model with `SocksPort`/`IsolateSOCKSAuth` tags, `ControlPort` cookie + hashed-password auth, `DataDirectory`, render/parse round-trip; `TorStatus`/`parse_getinfo`/`bootstrap_percent`/`is_bootstrapped`; `Runner`/`ProcOutput`/`CommandRunner` + `FakeRunner`/`FakeTcp` abstractions; `TorController` — `verify_config` via `tor --verify-config`, `status`, atomic `write_config` tmp+rename, `check_isolation`, `socks_probe`) + `src/main.rs` CLI (`sigmaos-tor check|write|status|isolation|socks-check`; `--torrc`, `--tor-bin`, `--json`).
- **Safety defaults:** `check`/`isolation`/`socks-check` are read-only; `write` rewrites torrc atomically; malformed torrc fails fast; non-interactive-safe.

## 2. Connections

- **Provides:** `tor`, `sigmaos-tor`, `stream-isolation`
- **Depends On:** `tor` binary at runtime (control via `--tor-bin`, default `tor`); no SigmaOS component deps declared

## 3. AI Agent Rules & Competitor Parity

- Read `.agents/skills/sigmaos-tor-maintenance/SKILL.md` before making changes.
- **Comparable Open-Source OS Benchmarks:** Debian `tor`/`torsocks` packaging and AppArmor profiles, Tails stream-isolation-by-default posture, systemd `tor.service` hardening directives, Whonix gateway separation model.
- Follow SigmaOS engineering standards: no stubs, SigmaOS identity only, single `main` branch, zero hardcoded secrets, AAA + FIRST tests.

## What's next

- Real tor ControlPort protocol client (AUTHENTICATE/GETINFO over socket), stream/circuit listing, onion-service helpers.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Beta`
- **Next milestone:** Real tor ControlPort protocol client (AUTHENTICATE/GETINFO over socket), stream/circuit listing, onion-service helpers
- **Test evidence:** 10 AAA lib tests + 5 CLI integration tests; fmt/clippy clean; torrc render/parse round-trip, control-port getinfo parsing, SOCKS isolation audit
- Declared next milestone: Real tor ControlPort protocol client (AUTHENTICATE/GETINFO over socket), stream/circuit listing, onion-service helpers
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
