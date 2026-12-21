use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub fn db_path() -> PathBuf {
    if let Ok(p) = std::env::var("IMMOTA_GATE_DB") {
        return PathBuf::from(p);
    }
    #[cfg(target_os = "windows")]
    if let Ok(a) = std::env::var("APPDATA") {
        return PathBuf::from(a).join("immota-gate/immota.db");
    }
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".local/state/immota-gate/immota.db");
    }
    if let Ok(a) = std::env::var("APPDATA") {
        return PathBuf::from(a).join("immota-gate/immota.db");
    }
    PathBuf::from("immota.db")
}

pub fn open_db(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(par) = path.parent() {
        let _ = std::fs::create_dir_all(par);
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS categories (
            name TEXT PRIMARY KEY,
            blocked INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS list_sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            url TEXT NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS domains (
            domain TEXT PRIMARY KEY,
            category TEXT NOT NULL
        );",
    )?;
    Ok(conn)
}

pub fn seed_defaults(conn: &Connection) -> rusqlite::Result<()> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM list_sources", [], |r| r.get(0)
    )?;
    if count == 0 {
        let b = "https://raw.githubusercontent.com";
        let ads = format!(
            "{}/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt", b
        );
        let soc = format!(
            "{}/StevenBlack/hosts/master/alternates/social/hosts", b
        );
        add_source(conn, "ads", &ads)?;
        add_source(conn, "social", &soc)?;
        let tel = format!(
            "{}/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt", b
        );
        add_source(conn, "telemetry", &tel)?;
        conn.execute(
            "INSERT OR IGNORE INTO domains (domain, category) \
             VALUES ('example.com', 'telemetry')", []
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO categories (name, blocked) \
             VALUES ('telemetry', 1)", []
        )?;
    }
    Ok(())
}

pub fn add_source(
    conn: &Connection,
    cat: &str,
    url: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO categories (name, blocked) VALUES (?1, 1)",
        params![cat],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO list_sources (category, url) \
         VALUES (?1, ?2)",
        params![cat, url],
    )?;
    Ok(())
}

#[allow(dead_code)]
pub fn load_memory(
    conn: &Connection,
) -> rusqlite::Result<(HashMap<String, String>, HashSet<String>)> {
    let mut rules = HashMap::new();
    let mut blocked = HashSet::new();

    let mut stmt = conn.prepare(
        "SELECT name FROM categories WHERE blocked = 1"
    )?;
    for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
        blocked.insert(row?);
    }

    let mut d_stmt = conn.prepare("SELECT domain, category FROM domains")?;
    let rows = d_stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (d, c) = row?;
        rules.insert(d, c);
    }
    Ok((rules, blocked))
}
