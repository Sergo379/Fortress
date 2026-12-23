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

use slint::winit_030::{
    EventResult, WinitWindowAccessor, winit::event::WindowEvent, winit::window::Window,
};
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
    track_native_viewport(&window);
    let result = window.run();
    let _ = window.hide();
    stopped.store(true, Ordering::Relaxed);
    let _ = sender.try_send(None);
    let _ = worker.join();
    result
}

fn fit_window(window: &slint::Window, native: &Window) -> bool {
    if native.is_maximized() || native.fullscreen().is_some() {
        return true;
    }
    let Some(monitor) = native
        .current_monitor()
        .or_else(|| native.primary_monitor())
    else {
        return false;
    };
    let outer = native.outer_size();
    let client = native.inner_size();
    let bounds = monitor.size();
    let origin = monitor.position();
    let outside = native.outer_position().is_ok_and(|position| {
        beyond_monitor(position.x, outer.width, origin.x, bounds.width)
            || beyond_monitor(position.y, outer.height, origin.y, bounds.height)
    });
    if outside || outer.width > bounds.width || outer.height > bounds.height {
        let margin = (128.0 * native.scale_factor()).ceil() as u32;
        let width = fitted_side(outer.width, client.width, bounds.width, margin);
        let height = fitted_side(outer.height, client.height, bounds.height, margin);
        let outer_width = width.saturating_add(outer.width.saturating_sub(client.width));
        let outer_height = height.saturating_add(outer.height.saturating_sub(client.height));
        window.set_size(slint::PhysicalSize::new(width, height));
        window.set_position(slint::PhysicalPosition::new(
            origin
                .x
                .saturating_add((bounds.width.saturating_sub(outer_width) / 2) as i32),
            origin
                .y
                .saturating_add((bounds.height.saturating_sub(outer_height) / 2) as i32),
        ));
    }
    true
}

fn track_native_viewport(component: &FortressWindow) {
    let weak = component.as_weak();
    let forced_scale = std::env::var_os("SLINT_SCALE_FACTOR").is_some();
    let mut placed = false;
    component
        .window()
        .on_winit_window_event(move |window, event| {
            if (!placed
                || matches!(
                    event,
                    WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. }
                ))
                && let Some(component) = weak.upgrade()
            {
                window.with_winit_window(|native| {
                    if !placed {
                        placed = fit_window(window, native);
                    }
                    // Queued resize events can describe an earlier size. Read the current client area.
                    let size = native.inner_size();
                    let scale = match event {
                        WindowEvent::ScaleFactorChanged { scale_factor, .. } if !forced_scale => {
                            *scale_factor as f32
                        }
                        _ => window.scale_factor(),
                    };
                    set_viewport(
                        &component,
                        slint::PhysicalSize::new(size.width, size.height),
                        scale,
                    );
                });
            }
            if matches!(event, WindowEvent::ScaleFactorChanged { .. }) {
                let weak = weak.clone();
                // Winit applies the OS-suggested bounds after this handler returns.
                slint::Timer::single_shot(Duration::from_millis(40), move || {
                    if let Some(component) = weak.upgrade() {
                        let window = component.window();
                        window.with_winit_window(|native| fit_window(window, native));
                    }
                });
            }
            EventResult::Propagate
        });
}

fn set_viewport(component: &FortressWindow, size: slint::PhysicalSize, scale: f32) {
    if size.width > 0 && size.height > 0 {
        let size = size.to_logical(scale);
        component.set_fitted_width(size.width);
        component.set_fitted_height(size.height);
    }
}

fn fitted_side(outer: u32, inner: u32, extent: u32, margin: u32) -> u32 {
    let decorations = outer.saturating_sub(inner);
    inner.min(
        extent
            .saturating_sub(decorations)
            .saturating_sub(margin)
            .max(1),
    )
}

fn beyond_monitor(position: i32, size: u32, origin: i32, extent: u32) -> bool {
    // A decorated window can have a small invisible border outside the monitor.
    let offset = i64::from(position) - i64::from(origin);
    offset < -16 || offset + i64::from(size) > i64::from(extent) + 16
}

#[cfg(test)]
mod window_tests {
    use super::*;

    #[test]
    fn startup_bounds_allow_decorations_and_negative_monitor_origins() {
        assert_eq!(fitted_side(2336, 2320, 1920, 64), 1840);
        assert_eq!(fitted_side(1192, 1160, 1920, 64), 1160);
        assert_eq!(fitted_side(1244, 1200, 1080, 224), 812);
        assert!(!beyond_monitor(-1928, 1600, -1920, 1920));
        assert!(beyond_monitor(-1700, 2320, -1920, 1920));
    }
}
