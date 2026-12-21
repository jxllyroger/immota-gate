use chrono::Utc;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

#[derive(Deserialize)]
struct Config {
    server: ServerCfg,
    policy: PolicyCfg,
    #[serde(default)]
    domains: HashMap<String, String>,
}

#[derive(Deserialize)]
struct ServerCfg {
    bind_addr: String,
    lists_dir: Option<String>,
    log_file: Option<String>,
}

#[derive(Deserialize)]
struct PolicyCfg {
    blocked_categories: HashSet<String>,
}

struct Engine {
    rules: HashMap<String, String>,
    blocked: HashSet<String>,
}

enum ReqType {
    Connect(String),
    Http(String),
}

fn cfg_path() -> String {
    env::var("IMMOTA_GATE_CONFIG")
        .unwrap_or_else(|_| "policy.toml".to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = cfg_path();
    let raw = fs::read_to_string(&path)?;
    let cfg: Config = toml::from_str(&raw)?;
    let bind = cfg.server.bind_addr.clone();

    let logger = cfg.server.log_file.as_ref().map(|p| {
        if let Some(parent) = Path::new(p).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let f = OpenOptions::new().create(true).append(true).open(p);
        Arc::new(Mutex::new(f.expect("failed to open log file")))
    });

    let engine = Arc::new(RwLock::new(build_engine(&cfg)?));
    spawn_reloader(Arc::clone(&engine), path);

    let listener = TcpListener::bind(&bind).await?;
    println!("[SYS] immota-gate active on {} (HUP to reload)", bind);

    loop {
        let (mut client, peer) = listener.accept().await?;
        let eng = Arc::clone(&engine);
        let log = logger.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let Ok(n) = client.read(&mut buf).await else { return };
            if n == 0 { return; }

            let req = String::from_utf8_lossy(&buf[..n]);
            let Some(kind) = parse_req(&req) else { return };
            let host = match &kind {
                ReqType::Connect(h) | ReqType::Http(h) => h.clone(),
            };

            let blocked_cat = {
                let guard = eng.read().unwrap();
                check_fast(&host, &guard).map(String::from)
            };

            if let Some(cat) = blocked_cat {
                log_event(&log, "BLOCK", &peer.to_string(), &host, &cat);
                let resp = block_response(&kind, &host, &cat);
                let _ = client.write_all(resp.as_bytes()).await;
                return;
            }

            log_event(&log, "ALLOW", &peer.to_string(), &host, "pass");
            match kind {
                ReqType::Connect(_) => {
                    if let Ok(mut srv) = TcpStream::connect(&host).await {
                        let ok = b"HTTP/1.1 200 Connection Established\r\n\r\n";
                        let _ = client.write_all(ok).await;
                        let _ = copy_bidirectional(&mut client, &mut srv).await;
                    }
                }
                ReqType::Http(_) => {
                    if let Ok(mut srv) = TcpStream::connect(&host).await {
                        let _ = srv.write_all(&buf[..n]).await;
                        let _ = copy_bidirectional(&mut client, &mut srv).await;
                    }
                }
            }
        });
    }
}

fn block_response(kind: &ReqType, host: &str, cat: &str) -> String {
    if matches!(kind, ReqType::Connect(_)) {
        return "HTTP/1.1 403 Forbidden\r\n\r\n".to_string();
    }
    let body = format!(
        "<!doctype html><html><body style='background:#0b0d10;color:#e2e8f0;\
        font-family:monospace;padding:3rem;line-height:1.6'>\
        <div style='max-width:560px;border:1px solid #1e293b;padding:2rem'>\
        <div style='color:#ef4444;font-weight:bold'>[SEC] EGRESS BLOCKED</div>\
        <h2 style='margin:0.5rem 0'>IMMOTA-GATE // POLICY ENFORCEMENT</h2>\
        <p style='color:#94a3b8'>Target: <b>{}</b><br>\
        Classification: <b>[{}]</b><br>Status: <b>403 FORBIDDEN</b></p>\
        </div></body></html>",
        host, cat
    );
    format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

#[cfg(unix)]
fn spawn_reloader(engine: Arc<RwLock<Engine>>, path: String) {
    use tokio::signal::unix::{SignalKind, signal};
    tokio::spawn(async move {
        let mut hup = signal(SignalKind::hangup()).unwrap();
        while hup.recv().await.is_some() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(cfg) = toml::from_str::<Config>(&raw) {
                    if let Ok(new_eng) = build_engine(&cfg) {
                        let count = new_eng.rules.len();
                        *engine.write().unwrap() = new_eng;
                        println!("[SYS] Reloaded policy ({} rules)", count);
                    }
                }
            }
        }
    });
}

fn build_engine(cfg: &Config) -> io::Result<Engine> {
    let mut rules = HashMap::new();
    if let Some(dir) = &cfg.server.lists_dir {
        load_dir(Path::new(dir), &mut rules)?;
    }
    for (dom, cat) in &cfg.domains {
        rules.insert(dom.to_lowercase(), cat.clone());
    }
    Ok(Engine {
        rules,
        blocked: cfg.policy.blocked_categories.clone(),
    })
}

fn load_dir(dir: &Path, map: &mut HashMap<String, String>) -> io::Result<()> {
    if !dir.exists() { return Ok(()); }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("txt") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let cat = stem.to_string();
        let content = fs::read_to_string(&path)?;
        for line in content.lines() {
            let clean = line.split('#').next().unwrap_or("").trim();
            if !clean.is_empty() {
                map.insert(clean.to_lowercase(), cat.clone());
            }
        }
    }
    Ok(())
}

fn parse_req(req: &str) -> Option<ReqType> {
    let mut lines = req.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;

    if method == "CONNECT" {
        return Some(ReqType::Connect(target.to_string()));
    }
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let h = v.trim();
                let addr = if h.contains(':') {
                    h.to_string()
                } else {
                    format!("{}:80", h)
                };
                return Some(ReqType::Http(addr));
            }
        }
    }
    None
}

fn check_fast<'a>(host: &str, eng: &'a Engine) -> Option<&'a str> {
    let raw_dom = host.split(':').next().unwrap_or(host);
    let dom = raw_dom.to_lowercase();
    let mut slice = dom.as_str();

    loop {
        if let Some(cat) = eng.rules.get(slice) {
            if eng.blocked.contains(cat) {
                return Some(cat.as_str());
            }
            return None;
        }
        match slice.find('.') {
            Some(idx) => slice = &slice[idx + 1..],
            None => return None,
        }
    }
}

fn log_event(
    logger: &Option<Arc<Mutex<fs::File>>>,
    action: &str,
    peer: &str,
    host: &str,
    cat: &str,
) {
    let ts = Utc::now().to_rfc3339();
    println!("[{}] {} -> {} [{}]", action, peer, host, cat);
    if let Some(mtx) = logger {
        let line = format!(
            "{{\"ts\":\"{}\",\"act\":\"{}\",\"peer\":\"{}\",\"host\":\"{}\",\"cat\":\"{}\"}}\n",
            ts, action, peer, host, cat
        );
        if let Ok(mut f) = mtx.lock() {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

#[cfg(not(unix))]
fn spawn_reloader(_engine: Arc<RwLock<Engine>>, _path: String) {}
