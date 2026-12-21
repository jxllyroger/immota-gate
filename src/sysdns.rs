use rusqlite::{Connection, params};
use std::process::Command;

pub fn save_upstream(conn: &Connection, val: &str) {
    let _ = conn.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)", []);
    let _ = conn.execute("INSERT OR REPLACE INTO kv (k, v) VALUES ('orig_dns', ?1)", params![val]);
}

pub fn get_upstream(conn: &Connection) -> String {
    conn.query_row("SELECT v FROM kv WHERE k = 'orig_dns'", [], |r| r.get(0))
        .unwrap_or_else(|_| "auto".to_string())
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
    let Ok(out) = silent_cmd("nmcli").args(["-t", "-f", "NAME", "connection", "show", "--active"]).output() else { return };
    let name = String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().to_string();
    if name.is_empty() { return; }
    if enable {
        let cur = silent_cmd("nmcli").args(["-g", "ipv4.dns", "con", "show", &name]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        let existing = get_upstream(conn);
        if (existing == "auto" || existing.is_empty()) && !cur.is_empty() && !cur.contains("127.0.0.1") { save_upstream(conn, &cur); }
        let _ = silent_cmd("nmcli").args(["con", "mod", &name, "ipv4.ignore-auto-dns", "yes"]).status();
        let _ = silent_cmd("nmcli").args(["con", "mod", &name, "ipv4.dns", "127.0.0.1"]).status();
        let _ = silent_cmd("nmcli").args(["con", "up", &name]).status();
    } else {
        let saved = get_upstream(conn);
        if saved == "auto" || saved.is_empty() || saved.contains("127.0.0.1") {
            let _ = silent_cmd("nmcli").args(["con", "mod", &name, "ipv4.dns", ""]).status();
            let _ = silent_cmd("nmcli").args(["con", "mod", &name, "ipv4.ignore-auto-dns", "no"]).status();
        } else {
            let _ = silent_cmd("nmcli").args(["con", "mod", &name, "ipv4.ignore-auto-dns", "yes"]).status();
            let _ = silent_cmd("nmcli").args(["con", "mod", &name, "ipv4.dns", &saved]).status();
        }
        let _ = silent_cmd("nmcli").args(["con", "up", &name]).status();
    }
}

#[cfg(target_os = "windows")]
fn active_win_ifaces() -> Vec<String> {
    let Ok(out) = silent_cmd("powershell")
        .args(["-NoProfile", "-Command", "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name"])
        .output() else { return vec![] };
    String::from_utf8_lossy(&out.stdout).lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

#[cfg(target_os = "windows")]
fn set_windows_dns(conn: &Connection, enable: bool) {
    let ifaces = active_win_ifaces();
    if ifaces.is_empty() { return; }
    for iface in &ifaces {
        if enable {
            if let Ok(out) = silent_cmd("powershell")
                .args(["-NoProfile", "-Command", &format!("(Get-DnsClientServerAddress -InterfaceAlias '{}' -AddressFamily IPv4).ServerAddresses -join ','", iface.replace('\'', "''"))])
                .output() {
                let cur = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let existing = get_upstream(conn);
                if (existing == "auto" || existing.is_empty()) && !cur.is_empty() && !cur.contains("127.0.0.1") {
                    save_upstream(conn, cur.split(',').next().unwrap_or("auto"));
                }
            }
            let _ = silent_cmd("netsh").args(["interface", "ip", "set", "dns", iface, "static", "127.0.0.1"]).status();
            let _ = silent_cmd("netsh").args(["interface", "ipv6", "delete", "dnsservers", iface, "all"]).status();
        } else {
            let saved = get_upstream(conn);
            if saved == "auto" || saved.is_empty() || saved.contains("127.0.0.1") {
                let _ = silent_cmd("netsh").args(["interface", "ip", "set", "dns", iface, "dhcp"]).status();
            } else {
                let _ = silent_cmd("netsh").args(["interface", "ip", "set", "dns", iface, "static", &saved]).status();
            }
        }
    }
    let _ = silent_cmd("ipconfig").arg("/flushdns").status();
}
fn silent_cmd(prog: &str) -> Command {
    let c = Command::new(prog);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000);
    }
    c
}