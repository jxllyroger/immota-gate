# immota-gate

Deterministic, zero-telemetry HTTP/HTTPS egress proxy in Rust.

## Quickstart
```bash
cargo install --path . --root ~/.local
immota-gate init
immota-gate serve
```

## CLI Commands
```bash
immota-gate --help            # Show available commands
immota-gate init              # Generate config & starter list
immota-gate check reddit.com  # Test domain classification
immota-gate reload            # Hot-reload policy & lists
immota-gate status            # Check systemd service status
immota-gate stats             # Summarize logs (--watch for live)
```

## Configuration
Drop plain-text lists into `~/.config/immota-gate/lists/<cat>.txt`
and toggle categories in `~/.config/immota-gate/policy.toml`:
```toml
[server]
bind_addr = "127.0.0.1:8080"
lists_dir = "/home/user/.config/immota-gate/lists"

[policy]
blocked_categories = ["social", "ads", "telemetry"]
```

## Browser / Shell Usage
```bash
curl -x http://127.0.0.1:8080 -I https://rust-lang.org
chromium --proxy-server="http://127.0.0.1:8080" \
  --user-data-dir=/tmp/proxy-test
```
