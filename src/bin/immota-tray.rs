use std::process::{Child, Command};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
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
            .args(["--user", "is-active", "--quiet", "immota-gate"])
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

    let mut win_proc: Option<Child> = None;
    let mut active = is_running(&win_proc);

    let menu = Menu::new();
    let label = if active { "Stop Proxy" } else { "Start Proxy" };
    let i_toggle = MenuItem::new(label, true, None);
    let i_reload = MenuItem::new("Reload Policy & Lists", true, None);
    let i_cfg = MenuItem::new("Open Policy Config", true, None);
    let i_quit = MenuItem::new("Quit Tray", true, None);

    let _ = menu.append_items(&[
        &i_toggle,
        &i_reload,
        &i_cfg,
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
            if ev.id == i_toggle.id() {
                toggle_proxy(&mut win_proc, active);
            } else if ev.id == i_reload.id() {
                let _ = Command::new("immota-gate")
                    .arg("reload")
                    .status();
            } else if ev.id == i_cfg.id() {
                open_config();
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
            .args(["--user", act, "immota-gate"])
            .status();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = active;
        if let Some(mut child) = win_proc.take() {
            let _ = child.kill();
        } else if let Ok(c) = Command::new("immota-gate")
            .arg("serve")
            .spawn()
        {
            *win_proc = Some(c);
        }
    }
}

fn open_config() {
    #[cfg(target_os = "linux")]
    if let Ok(h) = std::env::var("HOME") {
        let p = format!("{}/.config/immota-gate/policy.toml", h);
        let _ = Command::new("xdg-open").arg(p).spawn();
    }
    #[cfg(target_os = "windows")]
    if let Ok(a) = std::env::var("APPDATA") {
        let p = format!("{}\\immota-gate\\policy.toml", a);
        let _ = Command::new("notepad").arg(p).spawn();
    }
}
