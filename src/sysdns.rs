use rusqlite::{Connection, params};
use std::process::Command;

pub fn save_upstream(conn: &Connection, val: &str) {
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS kv (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        )",
        [],
    );
    let _ = conn.execute(
        "INSERT OR REPLACE INTO kv (k, v) VALUES ('orig_dns', ?1)",
        params![val],
    );
}

pub fn get_upstream(conn: &Connection) -> String {
    conn.query_row(
        "SELECT v FROM kv WHERE k = 'orig_dns'", [], |r| r.get(0)
    ).unwrap_or_else(|_| "auto".to_string())
}

#[allow(dead_code)]
pub fn set_system_dns(conn: &Connection, enable: bool) {
    #[cfg(target_os = "linux")]
    set_linux_dns(conn, enable);

    #[cfg(target_os = "windows")]
    set_windows_dns(conn, enable);
}

#[cfg(target_os = "linux")]
fn set_linux_dns(conn: &Connection, enable: bool) {
    let Ok(out) = Command::new("nmcli")
        .args(["-t", "-f", "NAME", "connection", "show", "--active"])
        .output() else { return };
    let name = String::from_utf8_lossy(&out.stdout)
        .lines().next().unwrap_or("").trim().to_string();
    if name.is_empty() { return; }

    if enable {
        let cur = Command::new("nmcli")
            .args(["-g", "ipv4.dns", "con", "show", &name])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();

        if !cur.is_empty() && !cur.contains("127.0.0.1") {
            save_upstream(conn, &cur);
        }
        let _ = Command::new("nmcli")
            .args(["con", "mod", &name, "ipv4.ignore-auto-dns", "yes"])
            .status();
        let _ = Command::new("nmcli")
            .args(["con", "mod", &name, "ipv4.dns", "127.0.0.1"])
            .status();
        let _ = Command::new("nmcli").args(["con", "up", &name]).status();
    } else {
        let saved = get_upstream(conn);
        if saved == "auto" || saved.is_empty() || saved.contains("127.0.0.1") {
            let _ = Command::new("nmcli")
                .args(["con", "mod", &name, "ipv4.dns", ""])
                .status();
            let _ = Command::new("nmcli")
                .args(["con", "mod", &name, "ipv4.ignore-auto-dns", "no"])
                .status();
        } else {
            let _ = Command::new("nmcli")
                .args(["con", "mod", &name, "ipv4.ignore-auto-dns", "yes"])
                .status();
            let _ = Command::new("nmcli")
                .args(["con", "mod", &name, "ipv4.dns", &saved])
                .status();
        }
        let _ = Command::new("nmcli").args(["con", "up", &name]).status();
    }
}

#[cfg(target_os = "windows")]
fn set_windows_dns(conn: &Connection, enable: bool) {
    let iface = "Ethernet";
    if enable {
        let _ = Command::new("netsh")
            .args(["interface", "ip", "set", "dns", iface, "static", "127.0.0.1"])
            .status();
    } else {
        let saved = get_upstream(conn);
        if saved == "auto" || saved.is_empty() || saved.contains("127.0.0.1") {
            let _ = Command::new("netsh")
                .args(["interface", "ip", "set", "dns", iface, "dhcp"])
                .status();
        } else {
            let _ = Command::new("netsh")
                .args(["interface", "ip", "set", "dns", iface, "static", &saved])
                .status();
        }
    }
}
