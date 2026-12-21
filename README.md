# immota-gate

Deterministic, zero-telemetry HTTP/HTTPS egress filtering proxy written in Rust.

## Features
- **Sub-microsecond `O(1)` domain & subdomain classification**
- **HTTP (`GET`/`POST`) & HTTPS (`CONNECT`) support** with branded 403 block pages
- **Air-gapped category lists** (`lists/*.txt`) + `policy.toml` rules
- **Zero-downtime live policy reload** via `SIGHUP`
- **Structured JSON telemetry logging**

## Quick Install (Linux / Debian)
```bash
cargo install --path . --root ~/.local
mkdir -p ~/.config/immota-gate/lists ~/.local/state/immota-gate
cp deploy/policy.example.toml ~/.config/immota-gate/policy.toml
cp lists/*.txt ~/.config/immota-gate/lists/
```
