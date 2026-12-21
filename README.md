# immota-gate

Deterministic, zero-telemetry HTTP/HTTPS egress proxy in Rust.

## Quickstart
```bash
cargo install --path . --root ~/.local
immota-gate init
immota-gate update
immota-gate serve
```

## CLI Commands
```bash
immota-gate init                 # Seed SQLite DB & default lists
immota-gate list add <cat> <url> # Subscribe to a blocklist URL
immota-gate list ls              # Show subscribed list sources
immota-gate update               # Pull lists & hot-reload rules
immota-gate check <domain>       # Test domain classification
immota-gate stats --watch        # Live JSON telemetry monitor
```

## Desktop Taskbar Controller (`immota-tray`)
Launch `immota-tray` to manage the proxy from your system tray:
- Toggle proxy start/stop (live green play / red stop icon)
- Toggle blocked categories on the fly
- Trigger remote blocklist updates (`immota-gate update`)
