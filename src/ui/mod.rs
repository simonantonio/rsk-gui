// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

pub mod audit;
pub mod cards;
pub mod chrome;
pub mod dialogs;
pub mod led;
pub mod oath;
pub mod overview;
pub mod passkeys;
pub mod security;
pub mod theme;
pub mod widgets;

use eframe::egui::{self, Frame, Margin, ScrollArea};

use crate::app::{App, Page};

pub fn draw(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    chrome::sidebar(app, ui);
    chrome::topbar(app, ui);
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(theme::BG)
                .inner_margin(Margin::symmetric(24, 16)),
        )
        .show(ui, |ui| {
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let cap = ui.available_width().min(900.0);
                    ui.set_max_width(cap);
                    if !app.device_ready() {
                        chrome::empty_state(app, ui);
                        return;
                    }
                    match app.page {
                        Page::Overview => overview::show(app, ui),
                        Page::Security => security::show(app, ui),
                        Page::Passkeys => passkeys::show(app, ui),
                        Page::Oath => oath::show(app, ui),
                        Page::Audit => audit::show(app, ui),
                        Page::Cards => cards::show(app, ui),
                        Page::Led => led::show(app, ui),
                    }
                });
        });
    dialogs::show_all(app, &ctx);
    chrome::toasts(app, &ctx);
}
