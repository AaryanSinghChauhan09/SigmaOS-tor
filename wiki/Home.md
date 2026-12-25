# SigmaOS-tor

Tor daemon lifecycle and stream-isolation controller — torrc management, control-port auth, circuit/stream status, bootstrap monitoring, SOCKS reachability checks

## Overview

`SigmaOS-tor` is a SigmaOS component repository (tier 2, Beta maturity).
It follows the fleet-wide engineering principles: single responsibility,
fail-fast errors, secure defaults, AAA-tested code, and SigmaOS identity
only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.
