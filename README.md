# immota-gate

Deterministic, zero-telemetry DNS sinkhole & HTTP/HTTPS egress proxy in Rust.

## Quickstart
```bash
cargo install --path . --root ~/.local
immota-gate init
immota-gate update
immota-gate dns --bind 127.0.0.1:53
```

## CLI Commands
```bash
immota-gate init                 # Seed SQLite DB & default lists
immota-gate list add <cat> <url> # Subscribe to a blocklist URL
immota-gate list ls              # Show subscribed list sources
immota-gate update               # Pull lists & hot-reload rules
immota-gate dns                  # Run DNS sinkhole resolver
immota-gate serve                # Run HTTP/HTTPS forward proxy
immota-gate check <domain>       # Test domain classification
immota-gate stats --watch        # Live JSON telemetry monitor
```
