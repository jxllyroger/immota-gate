#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#[path = "../db.rs"]
mod db;
#[path = "../sysdns.rs"]
mod sysdns;

use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{
    CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem,
    PredefinedMenuItem, Submenu,
};
use tray_icon::{Icon, TrayIconBuilder};

fn silent_cmd(prog: &str) -> Command {
    let c = Command::new(prog);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000);
    }
    c
}

fn make_icon(active: bool) -> Icon {
    let size = 32usize;
    let mut rgba = Vec::with_capacity(size * size * 4);
    let accent = if active { [16u8, 185, 129] } else { [239u8, 68, 68] };
    let core = [13u8, 17, 23];

    for y in 0..size {
        for x in 0..size {
            // 2x2 supersampling for crisp anti-aliased edges
            let mut acc = [0.0f32; 4];
            for sy in 0..2 {
                for sx in 0..2 {
                    let fx = (x as f32 + (sx as f32 + 0.5) * 0.5) / size as f32;
                    let fy = (y as f32 + (sy as f32 + 0.5) * 0.5) / size as f32;
                    let dx = (fx - 0.5).abs();

                    // Shield silhouette
                    let top_ok = fy >= 0.08 + dx * 0.14;
                    let side_limit = if fy < 0.52 {
                        0.39
                    } else {
                        let t = (fy - 0.52) / 0.40;
                        0.39 * (1.0 - t * t).max(0.0)
                    };
                    let in_outer = top_ok && fy <= 0.92 && dx <= side_limit;

                    let inner_top = fy >= 0.15 + dx * 0.14;
                    let inner_side = if fy < 0.52 {
                        0.31
                    } else {
                        let t = (fy - 0.52) / 0.33;
                        0.31 * (1.0 - t * t).max(0.0)
                    };
                    let in_inner = inner_top && fy <= 0.85 && dx <= inner_side;

                    // Play triangle (active) or Pause bars (stopped)
                    let in_glyph = if active {
                        let gx = fx - 0.41;
                        let gy = (fy - 0.50).abs();
                        gx >= 0.0 && gx <= 0.24 && gy <= (0.24 - gx) * 0.72
                    } else {
                        let y_ok = (0.35..=0.65).contains(&fy);
                        let left_bar = (0.37..=0.45).contains(&fx);
                        let right_bar = (0.55..=0.63).contains(&fx);
                        y_ok && (left_bar || right_bar)
                    };

                    if in_glyph || (in_outer && !in_inner) {
                        acc[0] += accent[0] as f32;
                        acc[1] += accent[1] as f32;
                        acc[2] += accent[2] as f32;
                        acc[3] += 255.0;
                    } else if in_inner {
                        acc[0] += core[0] as f32;
                        acc[1] += core[1] as f32;
                        acc[2] += core[2] as f32;
                        acc[3] += 245.0;
                    }
                }
            }
            let a = acc[3] / 4.0;
            if a > 0.0 {
                rgba.push((acc[0] / 4.0) as u8);
                rgba.push((acc[1] / 4.0) as u8);
                rgba.push((acc[2] / 4.0) as u8);
                rgba.push(a as u8);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    Icon::from_rgba(rgba, size as u32, size as u32).expect("icon failed")
}

fn check_service_running() -> bool {
    #[cfg(target_os = "linux")]
    {
        silent_cmd("systemctl")
            .args(["--user", "is-active", "--quiet", "immota-dns"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        silent_cmd("schtasks")
            .args(["/Query", "/TN", r"Immota\immota-dns", "/FO", "LIST"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("Running"))
            .unwrap_or(false)
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = silent_cmd("tasklist").args(["/FI", "IMAGENAME eq immota-tray.exe", "/NH"]).output() {
            let count = String::from_utf8_lossy(&out.stdout).matches("immota-tray.exe").count();
            if count > 1 { return; }
        }
    }

    #[cfg(target_os = "linux")]
    gtk::init().expect("gtk init failed");

    let dbp = db::db_path();
    let conn = db::open_db(&dbp).expect("db open failed");
    let _ = db::seed_defaults(&conn);

    let mut cats = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT name, blocked FROM categories ORDER BY name") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))) {
            for r in rows.flatten() { cats.push(r); }
        }
    }

    let mut active = check_service_running();
    if active { sysdns::set_system_dns(&conn, true); }

    let bg_state = Arc::new(AtomicBool::new(active));
    let bg_clone = Arc::clone(&bg_state);
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(3));
        bg_clone.store(check_service_running(), Ordering::Relaxed);
    });

    let menu = Menu::new();
    let lbl = if active { "Stop Proxy" } else { "Start Proxy" };
    let i_toggle = MenuItem::new(lbl, true, None);
    let sub_cats = Submenu::new("Blocked Categories", true);

    let mut cat_map: HashMap<MenuId, String> = HashMap::new();
    let mut cat_items: HashMap<String, CheckMenuItem> = HashMap::new();
    for (name, blk) in &cats {
        let chk = CheckMenuItem::new(name, true, *blk, None);
        cat_map.insert(chk.id().clone(), name.clone());
        cat_items.insert(name.clone(), chk.clone());
        let _ = sub_cats.append(&chk);
    }

    let i_update = MenuItem::new("Update Blocklists (Pull)", true, None);
    let i_settings = MenuItem::new("Settings...", true, None);
    let i_reload = MenuItem::new("Reload Rules", true, None);
    let i_quit = MenuItem::new("Quit Tray", true, None);

    let _ = menu.append_items(&[
        &i_toggle,
        &sub_cats,
        &i_settings,
        &i_update,
        &i_reload,
        &PredefinedMenuItem::separator(),
        &i_quit,
    ]);

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(if active { "IMMOTA // ACTIVE" } else { "IMMOTA // PAUSED" })
        .with_icon(make_icon(active))
        .build()
        .expect("tray build failed");

    let ev_loop = EventLoopBuilder::new().build();
    let rx = MenuEvent::receiver();

    ev_loop.run(move |_event, _, flow| {
        *flow = ControlFlow::WaitUntil(std::time::Instant::now() + std::time::Duration::from_millis(100));

        #[cfg(target_os = "linux")]
        while gtk::events_pending() {
            gtk::main_iteration();
        }

        if let Ok(ev) = rx.try_recv() {
            if let Some(cat) = cat_map.get(&ev.id) {
                let _ = conn.execute("UPDATE categories SET blocked = 1 - blocked WHERE name = ?1", [cat]);
                let _ = silent_cmd("immota-gate").arg("reload").status();
            } else if ev.id == i_toggle.id() {
                toggle_proxy(active);
                let next = !active;
                bg_state.store(next, Ordering::Relaxed);
            } else if ev.id == i_settings.id() {
                let _ = silent_cmd("immota").arg("ui").spawn();
                #[cfg(target_os = "linux")]
                let _ = silent_cmd("xdg-open").arg("http://127.0.0.1:8085").spawn();
                #[cfg(target_os = "windows")]
                let _ = silent_cmd("cmd").args(["/C", "start", "http://127.0.0.1:8085"]).spawn();
            } else if ev.id == i_update.id() {
                let _ = silent_cmd("immota-gate").arg("update").spawn();
            } else if ev.id == i_reload.id() {
                let _ = silent_cmd("immota-gate").arg("reload").status();
            } else if ev.id == i_quit.id() {
                if active { sysdns::set_system_dns(&conn, false); }
                *flow = ControlFlow::Exit;
            }
        }

        if let Ok(mut st) = conn.prepare("SELECT name, blocked FROM categories") {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))) {
                for (name, blk) in rows.flatten() {
                    if let Some(item) = cat_items.get(&name) {
                        if item.is_checked() != blk { item.set_checked(blk); }
                    }
                }
            }
        }
        let now_active = bg_state.load(Ordering::Relaxed);
        if now_active != active {
            active = now_active;
            let conn_bg = db::db_path();
            std::thread::spawn(move || {
                if let Ok(c) = db::open_db(&conn_bg) {
                    sysdns::set_system_dns(&c, active);
                }
            });
            let _ = tray.set_icon(Some(make_icon(active)));
            let _ = tray.set_tooltip(Some(if active { "IMMOTA // ACTIVE" } else { "IMMOTA // PAUSED" }));
            i_toggle.set_text(if active { "Stop Proxy" } else { "Start Proxy" });
        }
    });
}

fn toggle_proxy(active: bool) {
    #[cfg(target_os = "linux")]
    {
        let act = if active { "stop" } else { "start" };
        let _ = silent_cmd("systemctl").args(["--user", act, "immota-dns"]).status();
    }
    #[cfg(target_os = "windows")]
    {
        let arg = if active { "/End" } else { "/Run" };
        let _ = silent_cmd("schtasks").args([arg, "/TN", r"Immota\immota-dns"]).status();
    }
}