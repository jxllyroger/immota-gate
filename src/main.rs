use chrono::Utc;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

#[derive(Parser)]
#[command(name = "immota-gate", version, about = "Immota Egress Proxy")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the egress proxy server (default)
    Serve,
    /// Generate default config and lists directory
    Init,
    /// Hot-reload policy.toml and category lists
    Reload,
    /// Test how a domain is classified by active rules
    Check { domain: String },
    /// Show background service status
    Status,
    /// Summarize JSON telemetry logs
    Stats {
        #[arg(short, long)]
        watch: bool,
    },
}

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

fn base_dir() -> PathBuf {
    if let Ok(h) = env::var("HOME") {
        return PathBuf::from(h).join(".config/immota-gate");
    }
    if let Ok(a) = env::var("APPDATA") {
        return PathBuf::from(a).join("immota-gate");
    }
    PathBuf::from(".")
}

fn cfg_path() -> PathBuf {
    if let Ok(p) = env::var("IMMOTA_GATE_CONFIG") {
        return PathBuf::from(p);
    }
    let xdg = base_dir().join("policy.toml");
    if xdg.exists() { return xdg; }
    PathBuf::from("policy.toml")
}

fn load_cfg(path: &Path) -> Result<Config, Box<dyn std::error::Error>> {
    if !path.exists() {
        eprintln!("[ERR] Config missing: {}", path.display());
        eprintln!("[TIP] Run `immota-gate init` first.");
        std::process::exit(1);
    }
    Ok(toml::from_str(&fs::read_to_string(path)?)?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let path = cfg_path();

    match cli.cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => run_server(path).await,
        Cmd::Init => run_init(),
        Cmd::Check { domain } => {
            let eng = build_engine(&load_cfg(&path)?)?;
            match check_fast(&domain, &eng) {
                Some(c) => println!("[BLK] {} -> [{}]", domain, c),
                None => println!("[OK ] {} -> allowed", domain),
            }
            Ok(())
        }
        Cmd::Reload => {
            let _ = Command::new("systemctl")
                .args(["--user", "reload", "immota-gate"])
                .status()?;
            println!("[SYS] Reload signal sent");
            Ok(())
        }
        Cmd::Stats { watch } => run_stats(&path, watch),
        Cmd::Status => {
            let _ = Command::new("systemctl")
                .args(["--user", "status", "immota-gate", "--no-pager"])
                .status()?;
            Ok(())
        }
    }
}

fn run_init() -> Result<(), Box<dyn std::error::Error>> {
    let base = base_dir();
    let lists = base.join("lists");
    let pol = base.join("policy.toml");
    fs::create_dir_all(&lists)?;

    if !pol.exists() {
        let dir = lists.display().to_string().replace('\\', "/");
        let body = format!(
            "[server]\nbind_addr = \"127.0.0.1:8080\"\n\
            lists_dir = \"{}\"\n\n\
            [policy]\nblocked_categories = [\"social\", \"ads\"]\n\n\
            [domains]\n\"example.com\" = \"ads\"\n",
            dir
        );
        fs::write(&pol, body)?;
        println!("[SYS] Created {}", pol.display());
    }
    let soc = lists.join("social.txt");
    if !soc.exists() {
        fs::write(&soc, "reddit.com\nx.com\ntiktok.com\n")?;
        println!("[SYS] Created {}", soc.display());
    }
    Ok(())
}

async fn run_server(path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = load_cfg(&path)?;
    let bind = cfg.server.bind_addr.clone();

    let logger = cfg.server.log_file.as_ref().map(|p| {
        if let Some(par) = Path::new(p).parent() {
            let _ = fs::create_dir_all(par);
        }
        let f = OpenOptions::new().create(true).append(true).open(p);
        Arc::new(Mutex::new(f.expect("log open failed")))
    });

    let engine = Arc::new(RwLock::new(build_engine(&cfg)?));
    spawn_reloader(Arc::clone(&engine), path);

    let listener = TcpListener::bind(&bind).await?;
    println!("[SYS] immota-gate active on {}", bind);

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

            let blocked = {
                let g = eng.read().unwrap();
                check_fast(&host, &g).map(String::from)
            };

            if let Some(cat) = blocked {
                log_ev(&log, "BLOCK", &peer.to_string(), &host, &cat);
                let resp = block_resp(&kind, &host, &cat);
                let _ = client.write_all(resp.as_bytes()).await;
                return;
            }

            log_ev(&log, "ALLOW", &peer.to_string(), &host, "pass");
            if let Ok(mut srv) = TcpStream::connect(&host).await {
                if matches!(kind, ReqType::Connect(_)) {
                    let ok = b"HTTP/1.1 200 Connection Established\r\n\r\n";
                    let _ = client.write_all(ok).await;
                } else {
                    let _ = srv.write_all(&buf[..n]).await;
                }
                let _ = copy_bidirectional(&mut client, &mut srv).await;
            }
        });
    }
}

fn block_resp(kind: &ReqType, host: &str, cat: &str) -> String {
    if matches!(kind, ReqType::Connect(_)) {
        return "HTTP/1.1 403 Forbidden\r\n\r\n".to_string();
    }
    let b = format!(
        "<!doctype html><html><body style='background:#0b0d10;\
        color:#e2e8f0;font-family:monospace;padding:3rem'>\
        <div style='max-width:540px;border:1px solid #1e293b;\
        padding:2rem'><div style='color:#ef4444'>\
        [SEC] EGRESS BLOCKED</div><h2>IMMOTA-GATE</h2>\
        <p>Target: <b>{}</b><br>Category: <b>[{}]</b></p>\
        </div></body></html>",
        host, cat
    );
    format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        b.len(), b
    )
}

#[cfg(unix)]
fn spawn_reloader(engine: Arc<RwLock<Engine>>, path: PathBuf) {
    use tokio::signal::unix::{SignalKind, signal};
    tokio::spawn(async move {
        let mut hup = signal(SignalKind::hangup()).unwrap();
        while hup.recv().await.is_some() {
            if let Ok(cfg) = load_cfg(&path) {
                if let Ok(new_e) = build_engine(&cfg) {
                    let c = new_e.rules.len();
                    *engine.write().unwrap() = new_e;
                    println!("[SYS] Reloaded ({} rules)", c);
                }
            }
        }
    });
}

#[cfg(not(unix))]
fn spawn_reloader(_e: Arc<RwLock<Engine>>, _p: PathBuf) {}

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
    for ent in fs::read_dir(dir)? {
        let p = ent?.path();
        if p.extension().and_then(|s| s.to_str()) != Some("txt") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let cat = stem.to_string();
        for line in fs::read_to_string(&p)?.lines() {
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
    let mut parts = lines.next()?.split_whitespace();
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
    let raw = host.split(':').next().unwrap_or(host);
    let dom = raw.to_lowercase();
    let mut slice = dom.as_str();
    loop {
        if let Some(cat) = eng.rules.get(slice) {
            if eng.blocked.contains(cat) { return Some(cat.as_str()); }
            return None;
        }
        match slice.find('.') {
            Some(i) => slice = &slice[i + 1..],
            None => return None,
        }
    }
}

fn log_ev(
    logger: &Option<Arc<Mutex<fs::File>>>,
    act: &str,
    peer: &str,
    host: &str,
    cat: &str,
) {
    let ts = Utc::now().to_rfc3339();
    println!("[{}] {} -> {} [{}]", act, peer, host, cat);
    if let Some(mtx) = logger {
        let j = format!(
            "{{\"ts\":\"{}\",\"act\":\"{}\",\"peer\":\"{}\",\
            \"host\":\"{}\",\"cat\":\"{}\"}}\n",
            ts, act, peer, host, cat
        );
        if let Ok(mut f) = mtx.lock() {
            let _ = f.write_all(j.as_bytes());
        }
    }
}

#[derive(Deserialize)]
struct LogRec {
    act: String,
    host: String,
    cat: String,
}

fn run_stats(
    path: &Path,
    watch: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        if watch {
            print!("\x1B[2J\x1B[1;1H");
        }
        print_stats(path)?;
        if !watch {
            break;
        }
        println!("\n[SYS] Watching live (Ctrl+C to exit)...");
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Ok(())
}

fn print_stats(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = load_cfg(path)?;
    let log_p = cfg.server.log_file
        .unwrap_or_else(|| "immota-gate.log".to_string());
    if !Path::new(&log_p).exists() {
        println!("[SYS] No telemetry log found at {}", log_p);
        return Ok(());
    }
    let (mut ok, mut blk) = (0usize, 0usize);
    let mut cats: HashMap<String, usize> = HashMap::new();
    let mut hosts: HashMap<String, usize> = HashMap::new();

    for line in fs::read_to_string(&log_p)?.lines() {
        if let Ok(r) = serde_json::from_str::<LogRec>(line) {
            if r.act == "BLOCK" {
                blk += 1;
                *cats.entry(r.cat).or_default() += 1;
                let h = r.host.split(':').next().unwrap_or(&r.host);
                *hosts.entry(h.to_string()).or_default() += 1;
            } else {
                ok += 1;
            }
        }
    }
    let tot = ok + blk;
    let pct = if tot > 0 { (blk * 100) / tot } else { 0 };
    println!("[SYS] IMMOTA-GATE TELEMETRY SUMMARY");
    println!("      Total: {} | Allowed: {} | Blocked: {} ({}%)",
        tot, ok, blk, pct);

    let mut c_vec: Vec<_> = cats.into_iter().collect();
    c_vec.sort_by(|a, b| b.1.cmp(&a.1));
    if !c_vec.is_empty() {
        println!("\n[SEC] Top Blocked Categories:");
        for (c, n) in c_vec.iter().take(5) {
            println!("      {:16} {}", c, n);
        }
    }

    let mut h_vec: Vec<_> = hosts.into_iter().collect();
    h_vec.sort_by(|a, b| b.1.cmp(&a.1));
    if !h_vec.is_empty() {
        println!("\n[SEC] Top Blocked Domains:");
        for (h, n) in h_vec.iter().take(5) {
            println!("      {:24} {}", h, n);
        }
    }
    Ok(())
}
