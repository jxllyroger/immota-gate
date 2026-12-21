use std::process::{Child, Command};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder};

fn make_icon() -> Icon {
    let mut rgba = Vec::with_capacity(16 * 16 * 4);
    for y in 0..16 {
        for x in 0..16 {
            let border = x == 0 || x == 15 || y == 0 || y == 15;
            let core = (5..=10).contains(&x) && (5..=10).contains(&y);
            if core {
                rgba.extend_from_slice(&[16, 185, 129, 255]);
            } else if border {
                rgba.extend_from_slice(&[71, 85, 105, 255]);
            } else {
                rgba.extend_from_slice(&[11, 13, 16, 255]);
            }
        }
    }
    Icon::from_rgba(rgba, 16, 16).expect("icon failed")
}

fn main() {
    #[cfg(target_os = "linux")]
    gtk::init().expect("gtk init failed");

    let menu = Menu::new();
    let i_toggle = MenuItem::new("Toggle Proxy (Start/Stop)", true, None);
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

    let _tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("IMMOTA-GATE // Egress Proxy")
        .with_icon(make_icon())
        .build()
        .expect("tray build failed");

    let mut win_proc: Option<Child> = None;
    let ev_loop = EventLoopBuilder::new().build();
    let rx = MenuEvent::receiver();

    ev_loop.run(move |_event, _, flow| {
        *flow = ControlFlow::WaitUntil(
            std::time::Instant::now()
                + std::time::Duration::from_millis(200),
        );

        #[cfg(target_os = "linux")]
        while gtk::events_pending() {
            gtk::main_iteration();
        }

        if let Ok(ev) = rx.try_recv() {
            if ev.id == i_toggle.id() {
                toggle_proxy(&mut win_proc);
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
    });
}

fn toggle_proxy(win_proc: &mut Option<Child>) {
    #[cfg(target_os = "linux")]
    {
        let _ = win_proc;
        let active = Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", "immota-gate"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let act = if active { "stop" } else { "start" };
        let _ = Command::new("systemctl")
            .args(["--user", act, "immota-gate"])
            .status();
    }
    #[cfg(not(target_os = "linux"))]
    {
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
