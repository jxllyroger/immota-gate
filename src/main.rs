#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
mod db;
mod dns;
mod sysdns;
mod ui;

use chrono::Utc;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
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
    /// Run the HTTP/HTTPS egress proxy (default)
    Serve,
    /// Run the DNS sinkhole resolver
    Dns {
        #[arg(short, long, default_value = "127.0.0.1:5353")]
        bind: String,
        #[arg(short, long)]
        upstream: Option<String>,
    },
    /// Initialize SQLite database with default blocklists
    Init,
    /// Download and update all subscribed blocklist URLs
    Update,
    /// Manage subscribed blocklist URLs
    List {
        #[command(subcommand)]
        action: ListCmd,
    },
    /// Hot-reload rules from SQLite database
    Reload,
    /// Test how a domain is classified
    Check { domain: String },
    /// Block a specific domain immediately
    Block { domain: String },
    /// Whitelist/unblock a specific domain immediately
    Allow { domain: String },
    /// Toggle OS system DNS routing (on / off)
    Sysdns { state: String },
    /// Show background service status
    Status,
    /// Open local Settings web UI
    Ui {
        #[arg(short, long, default_value = "127.0.0.1:8081")]
        bind: String,
    },
    /// Set or view fallback DNS restored on stop (e.g. 1.1.1.1 or auto)
    Fallback { dns: Option<String> },
    /// Summarize JSON telemetry logs
    Stats {
        #[arg(short, long)]
        watch: bool,
    },
}

#[derive(Subcommand)]
enum ListCmd {
    /// Add a remote blocklist URL to a category
    Add { category: String, url: String },
    /// List configured blocklist URLs
    Ls,
}

pub(crate) struct Engine {
    rules: HashMap<String, String>,
    blocked: HashSet<String>,
}

enum ReqType {
    Connect(String),
    Http(String),
}

fn bind_addr() -> String {
    std::env::var("IMMOTA_GATE_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
}

pub(crate) fn log_path() -> std::path::PathBuf {
    db::db_path().with_file_name("immota-gate.log")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let dbp = db::db_path();

    match cli.cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => run_server(&dbp).await,
        Cmd::Dns { bind, upstream } => {
            let up = upstream.unwrap_or_else(|| {
                immota_core::open_core_db(&immota_core::core_db_path())
                    .map(|c| immota_core::get_config(&c, "gate", "upstream", "1.1.1.1:53"))
                    .unwrap_or_else(|_| "1.1.1.1:53".to_string())
            });
            start_dns(&dbp, &bind, &up).await
        }
        Cmd::Init => {
            let conn = db::open_db(&dbp)?;
            db::seed_defaults(&conn)?;
            println!("[SYS] Initialized DB at {}", dbp.display());
            println!("[TIP] Run `immota-gate update` to pull lists.");
            Ok(())
        }
        Cmd::Update => run_update(&dbp),
        Cmd::List { action } => run_list(&dbp, action),
        Cmd::Block { domain } => {
            ui::apply_override(&dbp, "block", &domain);
            println!("[BLK] Added override for {}", domain);
            Ok(())
        }
        Cmd::Allow { domain } => {
            ui::apply_override(&dbp, "allow", &domain);
            println!("[OK ] Removed block for {}", domain);
            Ok(())
        }
        Cmd::Sysdns { state } => {
            let conn = db::open_db(&dbp)?;
            let en = matches!(state.to_lowercase().as_str(), "on" | "1" | "true" | "enable");
            sysdns::set_system_dns(&conn, en);
            println!("[SYS] System DNS {}", if en { "enabled" } else { "restored" });
            Ok(())
        }
        Cmd::Check { domain } => {
            let conn = db::open_db(&dbp)?;
            let (rules, blocked) = db::load_memory(&conn)?;
            let eng = Engine { rules, blocked };
            match check_fast(&domain, &eng) {
                Some(c) => println!("[BLK] {} -> [{}]", domain, c),
                None => println!("[OK ] {} -> allowed", domain),
            }
            Ok(())
        }
        Cmd::Reload => {
            trigger_reload();
            Ok(())
        }
        Cmd::Fallback { dns } => {
            let conn = db::open_db(&dbp)?;
            if let Some(val) = dns {
                sysdns::save_upstream(&conn, &val);
                println!("[SYS] Fallback DNS set to: {}", val);
            } else {
                println!("[SYS] Current fallback DNS: {}", sysdns::get_upstream(&conn));
            }
            Ok(())
        }
        Cmd::Ui { bind } => ui::run_ui(&bind, dbp).await,
        Cmd::Status => {
            #[cfg(unix)]
            let _ = Command::new("systemctl").args(["--user", "status", "immota-gate", "--no-pager"]).status()?;
            #[cfg(windows)]
            let _ = Command::new("schtasks").args(["/Query", "/TN", r"Immota\immota-dns", "/V", "/FO", "LIST"]).status()?;
            Ok(())
        }
        Cmd::Stats { watch } => run_stats(watch),
    }
}

pub(crate) fn trigger_reload() {
    #[cfg(unix)]
    {
        let _ = Command::new("systemctl").args(["--user", "reload", "immota-gate", "immota-dns"]).status();
        println!("[SYS] Reload signal sent");
    }
    #[cfg(windows)]
    {
        let _ = std::fs::write(db::db_path().with_file_name(".reload"), Utc::now().to_rfc3339());
        println!("[SYS] Reload marker updated");
    }
}

fn run_list(
    dbp: &Path,
    act: ListCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = db::open_db(dbp)?;
    match act {
        ListCmd::Add { category, url } => {
            db::add_source(&conn, &category, &url)?;
            println!("[SYS] Added [{}] -> {}", category, url);
        }
        ListCmd::Ls => {
            let mut st = conn.prepare(
                "SELECT category, url FROM list_sources ORDER BY category"
            )?;
            let rows = st.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for r in rows {
                let (c, u) = r?;
                println!("[{:12}] {}", c, u);
            }
        }
    }
    Ok(())
}

fn run_update(dbp: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut conn = db::open_db(dbp)?;
    db::seed_defaults(&conn)?;

    let sources: Vec<(String, String)> = {
        let mut st = conn.prepare(
            "SELECT category, url FROM list_sources"
        )?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.filter_map(Result::ok).collect()
    };

    let client = reqwest::blocking::Client::new();
    let mut parsed: Vec<(String, String)> = Vec::new();

    for (cat, url) in &sources {
        println!("[SYS] Fetching [{}] from {}...", cat, url);
        let Ok(resp) = client.get(url).send() else {
            eprintln!("[ERR] Failed to fetch {}", url);
            continue;
        };
        let Ok(text) = resp.text() else { continue };
        for line in text.lines() {
            let clean = line.split('#').next().unwrap_or("").trim();
            if clean.is_empty() { continue; }
            let dom = clean
                .strip_prefix("0.0.0.0 ")
                .or_else(|| clean.strip_prefix("127.0.0.1 "))
                .unwrap_or(clean)
                .trim()
                .to_lowercase();
            if !dom.is_empty() && dom != "localhost" {
                parsed.push((dom, cat.clone()));
            }
        }
    }

    let tx = conn.transaction()?;
    tx.execute("DELETE FROM domains WHERE category NOT IN ('manual', 'allow')", [])?;
    {
        let mut ins = tx.prepare(
            "INSERT OR IGNORE INTO domains (domain, category) \
             VALUES (?1, ?2)"
        )?;
        for (d, c) in &parsed {
            ins.execute(rusqlite::params![d, c])?;
        }
    }
    tx.commit()?;
    println!("[SYS] Committed {} rules to SQLite", parsed.len());
    trigger_reload();
    Ok(())
}

async fn run_server(dbp: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let conn = db::open_db(dbp)?;
    db::seed_defaults(&conn)?;
    let (rules, blocked) = db::load_memory(&conn)?;
    drop(conn);

    let lp = log_path();
    if let Some(par) = lp.parent() { let _ = fs::create_dir_all(par); }
    let f = OpenOptions::new().create(true).append(true).open(&lp)?;
    let logger = Some(Arc::new(Mutex::new(f)));

    let count = rules.len();
    let engine = Arc::new(RwLock::new(Engine { rules, blocked }));
    spawn_reloader(Arc::clone(&engine), dbp.to_path_buf());

    let bind = bind_addr();
    let listener = TcpListener::bind(&bind).await?;
    println!("[SYS] immota-gate active on {} ({} rules)", bind, count);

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
            if host.starts_with("127.0.0.1:8080") || host.starts_with("localhost:8080") { return; }

            let blocked_cat = {
                let g = eng.read().unwrap();
                check_fast(&host, &g).map(String::from)
            };

            if let Some(cat) = blocked_cat {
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
fn spawn_reloader(engine: Arc<RwLock<Engine>>, dbp: std::path::PathBuf) {
    use tokio::signal::unix::{SignalKind, signal};
    tokio::spawn(async move {
        let mut hup = signal(SignalKind::hangup()).unwrap();
        while hup.recv().await.is_some() {
            if let Ok(conn) = db::open_db(&dbp) {
                if let Ok((rules, blocked)) = db::load_memory(&conn) {
                    let c = rules.len();
                    *engine.write().unwrap() = Engine { rules, blocked };
                    println!("[SYS] Reloaded DB ({} rules)", c);
                }
            }
        }
    });
}

#[cfg(not(unix))]
fn spawn_reloader(engine: Arc<RwLock<Engine>>, dbp: std::path::PathBuf) {
    tokio::spawn(async move {
        let marker = dbp.with_file_name(".reload");
        let mut last = std::fs::metadata(&marker).and_then(|m| m.modified()).ok();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let cur = std::fs::metadata(&marker).and_then(|m| m.modified()).ok();
            if cur.is_some() && cur != last {
                last = cur;
                if let Ok(conn) = db::open_db(&dbp) {
                    if let Ok((rules, blocked)) = db::load_memory(&conn) {
                        let c = rules.len();
                        *engine.write().unwrap() = Engine { rules, blocked };
                        println!("[SYS] Reloaded DB ({} rules)", c);
                    }
                }
            }
        }
    });
}

fn parse_req(req: &str) -> Option<ReqType> {
    let mut lines = req.lines();
    let mut parts = lines.next()?.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if method == "CONNECT" {
        let addr = if target.contains(':') { target.to_string() } else { format!("{}:443", target) };
        return Some(ReqType::Connect(addr));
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

pub(crate) fn check_fast<'a>(host: &str, eng: &'a Engine) -> Option<&'a str> {
    let stripped = host.trim_start_matches("https://").trim_start_matches("http://");
    let raw = stripped.split('/').next().unwrap_or(stripped).split(':').next().unwrap_or(stripped);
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

pub(crate) fn log_ev(
    logger: &Option<Arc<Mutex<fs::File>>>,
    act: &str,
    peer: &str,
    host: &str,
    cat: &str,
) {
    let ts = Utc::now().to_rfc3339();
    println!("[{}] {} -> {} [{}]", act, peer, host, cat);
    if act == "BLOCK" {
        let dom = host.split(':').next().unwrap_or(host);
        if let Ok(conn) = immota_core::open_core_db(&immota_core::core_db_path()) {
            immota_core::log_security_event(&conn, "gate", "OUT", act, dom, cat);
        }
    }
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
struct LogRec { act: String, host: String, cat: String }

fn run_stats(watch: bool) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        if watch { print!("\x1B[2J\x1B[1;1H"); }
        print_stats()?;
        if !watch { break; }
        println!("\n[SYS] Watching live (Ctrl+C to exit)...");
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Ok(())
}

fn print_stats() -> Result<(), Box<dyn std::error::Error>> {
    let lp = log_path();
    if !lp.exists() {
        println!("[SYS] No log found at {}", lp.display());
        return Ok(());
    }
    let (mut ok, mut blk) = (0usize, 0usize);
    let mut cats: HashMap<String, usize> = HashMap::new();
    let mut hosts: HashMap<String, usize> = HashMap::new();

    for line in fs::read_to_string(&lp)?.lines() {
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
    let mut c_v: Vec<_> = cats.into_iter().collect();
    c_v.sort_by(|a, b| b.1.cmp(&a.1));
    if !c_v.is_empty() {
        println!("\n[SEC] Top Blocked Categories:");
        for (c, n) in c_v.iter().take(5) { println!("      {:16} {}", c, n); }
    }
    let mut h_v: Vec<_> = hosts.into_iter().collect();
    h_v.sort_by(|a, b| b.1.cmp(&a.1));
    if !h_v.is_empty() {
        println!("\n[SEC] Top Blocked Domains:");
        for (h, n) in h_v.iter().take(5) { println!("      {:24} {}", h, n); }
    }
    Ok(())
}

async fn start_dns(
    dbp: &Path,
    bind: &str,
    upstream: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = db::open_db(dbp)?;
    db::seed_defaults(&conn)?;
    let (rules, blocked) = db::load_memory(&conn)?;
    drop(conn);

    let lp = log_path();
    if let Some(par) = lp.parent() { let _ = fs::create_dir_all(par); }
    let f = OpenOptions::new().create(true).append(true).open(&lp)?;
    let logger = Some(Arc::new(Mutex::new(f)));

    let eng = Arc::new(RwLock::new(Engine { rules, blocked }));
    spawn_reloader(Arc::clone(&eng), dbp.to_path_buf());
    dns::run_dns(bind, upstream, eng, logger).await
}
