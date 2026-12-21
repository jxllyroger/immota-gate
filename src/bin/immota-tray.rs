#[path = "../db.rs"]
mod db;
#[path = "../sysdns.rs"]
mod sysdns;

use std::collections::HashMap;
use std::process::{Child, Command};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{
    CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem,
    PredefinedMenuItem, Submenu,
};
use tray_icon::{Icon, TrayIconBuilder};

fn make_icon(active: bool) -> Icon {
    let mut rgba = Vec::with_capacity(16 * 16 * 4);
    for y in 0..16 {
        for x in 0..16 {
            let border = x == 0 || x == 15 || y == 0 || y == 15;
            let shape = if active {
                let dy = (y as i32 - 8).abs();
                x >= 5 && x <= 11 && dy <= (11 - x as i32)
            } else {
                (5..=10).contains(&x) && (5..=10).contains(&y)
            };
            if shape && active {
                rgba.extend_from_slice(&[16, 185, 129, 255]);
            } else if shape {
                rgba.extend_from_slice(&[239, 68, 68, 255]);
            } else if border {
                rgba.extend_from_slice(&[71, 85, 105, 255]);
            } else {
                rgba.extend_from_slice(&[11, 13, 16, 255]);
            }
        }
    }
    Icon::from_rgba(rgba, 16, 16).expect("icon failed")
}

fn is_running(win_proc: &Option<Child>) -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = win_proc;
        Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", "immota-dns"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        win_proc.is_some()
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    gtk::init().expect("gtk init failed");

    let dbp = db::db_path();
    let conn = db::open_db(&dbp).expect("db open failed");
    let _ = db::seed_defaults(&conn);

    let mut cats = Vec::new();
    if let Ok(mut st) = conn.prepare(
        "SELECT name, blocked FROM categories ORDER BY name"
    ) {
        if let Ok(rows) = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
        }) {
            for r in rows.flatten() { cats.push(r); }
        }
    }

    let mut win_proc: Option<Child> = None;
    let mut active = is_running(&win_proc);
    sysdns::set_system_dns(&conn, active);

    let menu = Menu::new();
    let lbl = if active { "Stop Proxy" } else { "Start Proxy" };
    let i_toggle = MenuItem::new(lbl, true, None);
    let sub_cats = Submenu::new("Blocked Categories", true);

    let mut cat_map: HashMap<MenuId, String> = HashMap::new();
    for (name, blk) in &cats {
        let chk = CheckMenuItem::new(name, true, *blk, None);
        cat_map.insert(chk.id().clone(), name.clone());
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
        .with_tooltip(if active {
            "IMMOTA-GATE // ACTIVE"
        } else {
            "IMMOTA-GATE // STOPPED"
        })
        .with_icon(make_icon(active))
        .build()
        .expect("tray build failed");

    let ev_loop = EventLoopBuilder::new().build();
    let rx = MenuEvent::receiver();

    ev_loop.run(move |_event, _, flow| {
        *flow = ControlFlow::WaitUntil(
            std::time::Instant::now()
                + std::time::Duration::from_millis(500),
        );

        #[cfg(target_os = "linux")]
        while gtk::events_pending() {
            gtk::main_iteration();
        }

        if let Ok(ev) = rx.try_recv() {
            if let Some(cat) = cat_map.get(&ev.id) {
                let _ = conn.execute(
                    "UPDATE categories SET blocked = 1 - blocked \
                     WHERE name = ?1",
                    [cat],
                );
                let _ = Command::new("immota-gate").arg("reload").status();
            } else if ev.id == i_toggle.id() {
                toggle_proxy(&mut win_proc, active);
            } else if ev.id == i_settings.id() {
                let _ = Command::new("immota-gate").arg("ui").spawn();
                #[cfg(target_os = "linux")]
                let _ = Command::new("xdg-open").arg("http://127.0.0.1:8081").spawn();
                #[cfg(target_os = "windows")]
                let _ = Command::new("cmd").args(["/C", "start", "http://127.0.0.1:8081"]).spawn();
            } else if ev.id == i_update.id() {
                let _ = Command::new("immota-gate").arg("update").spawn();
            } else if ev.id == i_reload.id() {
                let _ = Command::new("immota-gate").arg("reload").status();
            } else if ev.id == i_quit.id() {
                if let Some(mut c) = win_proc.take() {
                    let _ = c.kill();
                }
                *flow = ControlFlow::Exit;
            }
        }

        let now_active = is_running(&win_proc);
        if now_active != active {
            active = now_active;
            sysdns::set_system_dns(&conn, active);
            let _ = tray.set_icon(Some(make_icon(active)));
            let _ = tray.set_tooltip(Some(if active {
                "IMMOTA-GATE // ACTIVE"
            } else {
                "IMMOTA-GATE // STOPPED"
            }));
            i_toggle.set_text(if active {
                "Stop Proxy"
            } else {
                "Start Proxy"
            });
        }
    });
}

fn toggle_proxy(win_proc: &mut Option<Child>, active: bool) {
    #[cfg(target_os = "linux")]
    {
        let _ = win_proc;
        let act = if active { "stop" } else { "start" };
        let _ = Command::new("systemctl")
            .args(["--user", act, "immota-dns"])
            .status();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = active;
        if let Some(mut child) = win_proc.take() {
            let _ = child.kill();
        } else if let Ok(c) = Command::new("immota-gate").arg("serve").spawn()
        {
            *win_proc = Some(c);
        }
    }
}
