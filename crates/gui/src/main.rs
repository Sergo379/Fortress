#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![deny(unsafe_code)]

mod app;
mod client;
mod picker;
mod preferences;
mod recovery;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::Duration;

use slint::{CloseRequestResponse, ComponentHandle};

use app::{App, Event};

slint::slint! {
    #[edition = "1.19"]
    import { FortressWindow, Design, Entry, Action, Metric, Modal, Screen } from "../ui/window.slint";
    export { FortressWindow, Design, Entry, Action, Metric, Modal, Screen }
}

fn main() -> Result<(), slint::PlatformError> {
    let window = FortressWindow::new()?;
    window.set_version(fortress_ipc::PRODUCT_VERSION.into());
    window.set_busy(true);
    let stopped = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = sync_channel(4);

    let weak = window.as_weak();
    let actions = sender.clone();
    window.on_action(move |code, key, index| {
        if actions
            .try_send(Some(Event::Action {
                code: code.into(),
                key: key.into(),
                index,
            }))
            .is_ok()
            && let Some(window) = weak.upgrade()
        {
            window.set_busy(true);
        }
    });
    let weak = window.as_weak();
    let submissions = sender.clone();
    window.on_submit(move |first, second, index| {
        if submissions
            .try_send(Some(Event::Submit {
                first: zeroize::Zeroizing::new(first.into()),
                second: zeroize::Zeroizing::new(second.into()),
                index,
            }))
            .is_ok()
            && let Some(window) = weak.upgrade()
        {
            window.set_busy(true);
        }
    });
    let quit = stopped.clone();
    let wake = sender.clone();
    window.window().on_close_requested(move || {
        quit.store(true, Ordering::Relaxed);
        let _ = wake.try_send(None);
        CloseRequestResponse::HideWindow
    });

    let weak = window.as_weak();
    let stop_worker = stopped.clone();
    let worker = std::thread::spawn(move || {
        let mut app = App::new();
        loop {
            if stop_worker.load(Ordering::Relaxed) {
                break;
            }
            let delivery = app.present();
            let _ = weak.upgrade_in_event_loop(move |window| {
                window.global::<Design>().set_ru(delivery.prefs.russian);
                window.global::<Design>().set_theme(delivery.prefs.theme);
                if delivery.reset_fields {
                    window.set_first_value("".into());
                    window.set_second_value("".into());
                    window.set_selection(0);
                }
                if let Some(path) = delivery.field {
                    window.set_first_value(path);
                }
                if delivery.reset_query {
                    window.set_search_text(delivery.screen.query.clone());
                }
                window.set_screen(app::Screen::to_slint(delivery.screen, window.get_screen()));
                window.set_modal(app::Modal::to_slint(delivery.modal, window.get_modal()));
                window.set_notice(delivery.notice);
                window.set_notice_error(delivery.error);
                window.set_busy(false);
            });
            match receiver.recv_timeout(Duration::from_secs(4)) {
                Ok(Some(event)) if !stop_worker.load(Ordering::Relaxed) => {
                    app.handle(event, &stop_worker)
                }
                Err(RecvTimeoutError::Timeout) => {}
                _ => break,
            }
        }
        app.close();
    });
    let result = window.run();
    stopped.store(true, Ordering::Relaxed);
    let _ = sender.try_send(None);
    let _ = worker.join();
    result
}
