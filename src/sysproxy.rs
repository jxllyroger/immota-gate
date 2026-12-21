use std::process::Command;

pub fn set_system_proxy(enable: bool, addr: &str) {
    #[cfg(target_os = "linux")]
    set_linux(enable, addr);

    #[cfg(target_os = "windows")]
    set_windows(enable, addr);

    #[cfg(target_os = "macos")]
    set_macos(enable, addr);
}

#[cfg(target_os = "linux")]
fn set_linux(enable: bool, addr: &str) {
    let (host, port) = addr.split_once(':').unwrap_or(("127.0.0.1", "8080"));
    if enable {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "manual"])
            .status();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.http", "host", host])
            .status();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.http", "port", port])
            .status();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.https", "host", host])
            .status();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.https", "port", port])
            .status();
    } else {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .status();
    }
}

#[cfg(target_os = "windows")]
fn set_windows(enable: bool, addr: &str) {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let en = if enable { "1" } else { "0" };
    let _ = Command::new("reg")
        .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", en, "/f"])
        .status();
    if enable {
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", addr, "/f"])
            .status();
    }
}

#[cfg(target_os = "macos")]
fn set_macos(enable: bool, addr: &str) {
    let (host, port) = addr.split_once(':').unwrap_or(("127.0.0.1", "8080"));
    let st = if enable { "on" } else { "off" };
    for svc in ["Wi-Fi", "Ethernet"] {
        if enable {
            let _ = Command::new("networksetup")
                .args(["-setwebproxy", svc, host, port])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", svc, host, port])
                .status();
        }
        let _ = Command::new("networksetup")
            .args(["-setwebproxystate", svc, st])
            .status();
        let _ = Command::new("networksetup")
            .args(["-setsecurewebproxystate", svc, st])
            .status();
    }
}
