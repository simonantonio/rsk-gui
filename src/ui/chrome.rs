// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Area, Color32, Frame, Id, Layout, Margin, Order, Panel, RichText, Sense,
    Stroke, vec2,
};

use super::theme::*;
use super::widgets::*;
use crate::app::{App, Page};
use crate::model::Health;

fn nav_item(ui: &mut egui::Ui, page: Page, selected: bool) -> bool {
    let h = 34.0;
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
    let hovered = resp.hovered();
    if selected || hovered {
        ui.painter().rect_filled(
            rect,
            8.0,
            if selected { CARD_HI } else { Color32::from_rgb(0x17, 0x1b, 0x21) },
        );
    }
    if selected {
        let bar = egui::Rect::from_min_size(
            rect.left_center() - vec2(0.0, 9.0),
            vec2(3.0, 18.0),
        );
        ui.painter().rect_filled(bar, 2.0, ACCENT);
    }
    ui.painter().text(
        rect.left_center() + vec2(14.0, 0.0),
        Align2::LEFT_CENTER,
        page.short(),
        egui::FontId::proportional(14.5),
        if selected { TEXT } else { Color32::from_rgb(0xb7, 0xbf, 0xcc) },
    );
    ui.painter().text(
        rect.right_center() - vec2(10.0, 0.0),
        Align2::RIGHT_CENTER,
        format!("Ctrl+{}", page.index() + 1),
        egui::FontId::proportional(11.0),
        Color32::from_rgb(0x5d, 0x66, 0x75),
    );
    resp.clicked()
}

fn group_label(ui: &mut egui::Ui, text: &str) {
    ui.add_space(10.0);
    ui.label(RichText::new(text).size(11.0).color(Color32::from_rgb(0x66, 0x70, 0x80)).strong());
    ui.add_space(2.0);
}

pub fn sidebar(app: &mut App, ui: &mut egui::Ui) {
    let mut goto = None;
    Panel::left("nav")
        .exact_size(196.0)
        .frame(
            Frame::new()
                .fill(SIDEBAR)
                .inner_margin(Margin::symmetric(10, 14))
                .stroke(Stroke::new(1.0, Color32::from_rgb(0x1c, 0x21, 0x28))),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_space(6.0);
                ui.label(RichText::new("RS-Key").size(20.0).strong());
            });
            ui.add_space(2.0);
            let groups: [(&str, &[Page]); 3] = [
                ("DEVICE", &[Page::Overview, Page::Security]),
                ("CREDENTIALS", &[Page::Passkeys, Page::Oath, Page::Audit]),
                ("APPLETS", &[Page::Cards, Page::Led]),
            ];
            for (label, pages) in groups {
                group_label(ui, label);
                for p in pages {
                    if nav_item(ui, *p, app.page == *p) {
                        goto = Some(*p);
                    }
                }
            }
            let roomy = ui.available_height() > 84.0;
            ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                ui.add_space(4.0);
                if roomy {
                    ui.label(small_dim("F5 refresh   Ctrl+L lock"));
                }
                if let Some(label) = &app.backend_label {
                    ui.add_space(4.0);
                    chip(ui, label, Tone::Warn);
                }
            });
        });
    if let Some(p) = goto {
        app.go(p);
    }
}

pub fn topbar(app: &mut App, ui: &mut egui::Ui) {
    let mut refresh = false;
    let mut lock = false;
    let mut auto = app.auto_refresh;
    Panel::top("top")
        .frame(
            Frame::new()
                .fill(Color32::from_rgb(0x15, 0x18, 0x1e))
                .inner_margin(Margin::symmetric(18, 9))
                .stroke(Stroke::new(1.0, Color32::from_rgb(0x1c, 0x21, 0x28))),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                match (app.attached, app.snapshot.as_ref()) {
                    (Some(1), Some(s)) if s.any_device() => {
                        let h = s.overall_health();
                        let color = match h {
                            Health::Ok => GOOD,
                            Health::Warn => WARN,
                            Health::Error => BAD,
                            _ => DIM,
                        };
                        dot(ui, color);
                        ui.label(RichText::new(s.summary()).strong());
                    }
                    (Some(1), _) => {
                        ui.spinner();
                        ui.label(dim("Reading the key..."));
                    }
                    (Some(0), _) => {
                        dot(ui, DIM);
                        ui.label(dim("No key connected"));
                    }
                    (Some(_), _) => {
                        dot(ui, WARN);
                        ui.label(RichText::new("More than one key connected").color(WARN));
                    }
                    (None, _) => {
                        ui.spinner();
                        ui.label(dim("Looking for a key..."));
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if app.any_unlocked() {
                        let until = app.session.until.unwrap_or_else(Instant::now);
                        let left = until.saturating_duration_since(Instant::now()).as_secs();
                        if ui
                            .add(ghost_button(&format!("Lock  {}:{:02}", left / 60, left % 60)))
                            .on_hover_text("Drop the PIN session now (Ctrl+L)")
                            .clicked()
                        {
                            lock = true;
                        }
                        chip(
                            ui,
                            match app.session.scope {
                                Some(crate::worker::Scope::Audit) => "Unlocked: audit log",
                                _ => "Unlocked: passkeys",
                            },
                            Tone::Good,
                        );
                    }
                    ui.checkbox(&mut auto, "Auto-refresh");
                    if app.busy() {
                        ui.spinner();
                    }
                    if ui
                        .add_enabled(app.attached == Some(1), egui::Button::new("Refresh"))
                        .on_hover_text("F5 or Ctrl+R")
                        .clicked()
                    {
                        refresh = true;
                    }
                });
            });
        });
    app.auto_refresh = auto;
    if refresh {
        app.refresh_page();
    }
    if lock {
        app.lock_now();
    }
}

pub fn empty_state(app: &mut App, ui: &mut egui::Ui) {
    match app.attached {
        None => empty_state_inner(
            ui,
            "Looking for your RS-Key",
            "Checking the USB bus.",
            true,
            |_| {},
        ),
        Some(0) => empty_state_inner(
            ui,
            "Plug in your RS-Key",
            "No RS-Key connected. Plug one in and this window picks it up.",
            true,
            |ui| {
                ui.add_space(8.0);
                ui.label(small_dim(
                    "Nothing shows up? On Linux you need a udev rule for the FIDO device and the pcscd service for the smart-card side.",
                ));
            },
        ),
        Some(n) if n > 1 => empty_state_inner(
            ui,
            "More than one key is plugged in",
            "Unplug all but one. This app will not guess which key to talk to, because PIN attempts and deletions must not land on the wrong one.",
            false,
            |_| {},
        ),
        Some(_) => {
            if app.snapshot.is_none() {
                empty_state_inner(ui, "Reading your key", "One moment.", true, |_| {});
            } else {
                let mut retry = false;
                empty_state_inner(
                    ui,
                    "A key is plugged in, but it is not answering",
                    "The USB device was found but neither the FIDO interface nor the smart-card interface replied. This is usually permissions (a udev rule) or another program holding the reader.",
                    false,
                    |ui| {
                        ui.add_space(6.0);
                        if let Some(s) = &app.snapshot {
                            for e in &s.errors {
                                ui.label(small_dim(e));
                            }
                            if let Some(n) = &s.transport.note {
                                ui.label(small_dim(n));
                            }
                        }
                        if ui.button("Try again").clicked() {
                            retry = true;
                        }
                    },
                );
                if retry {
                    app.refresh_snapshot();
                }
            }
        }
    }
}

fn empty_state_inner(
    ui: &mut egui::Ui,
    title: &str,
    body: &str,
    spinning: bool,
    extra: impl FnOnce(&mut egui::Ui),
) {
    empty_panel(ui, title, body, |ui| {
        if spinning {
            ui.spinner();
        }
        extra(ui);
    });
}

pub fn toasts(app: &mut App, ctx: &egui::Context) {
    if app.toasts.is_empty() {
        return;
    }
    Area::new(Id::unique("toasts"))
        .order(Order::Foreground)
        .anchor(Align2::RIGHT_BOTTOM, vec2(-18.0, -18.0))
        .interactable(false)
        .show(ctx, |ui| {
            ui.with_layout(Layout::bottom_up(Align::RIGHT), |ui| {
                for t in app.toasts.iter().rev() {
                    let age = t.at.elapsed();
                    let fade = if age > Duration::from_millis(4200) { 0.5 } else { 1.0 };
                    Frame::new()
                        .fill(Color32::from_rgb(0x24, 0x2a, 0x33))
                        .stroke(Stroke::new(1.0, tone_color(t.tone)))
                        .corner_radius(10)
                        .inner_margin(Margin::symmetric(14, 9))
                        .multiply_with_opacity(fade)
                        .show(ui, |ui| {
                            ui.set_max_width(380.0);
                            ui.label(RichText::new(&t.text).color(TEXT));
                        });
                }
            });
        });
}
