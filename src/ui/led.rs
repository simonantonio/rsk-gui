// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::time::Duration;

use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, Painter, RichText, Sense, Stroke, vec2};

use super::theme::*;
use super::widgets::*;
use crate::app::{Action, App, Confirm};
use crate::led::{COLORS, EFFECTS, LedSetting, STATUSES};
use crate::ledfx::{self, EFFECT_BLURBS, FACTORY, Look, Rgb};

pub fn swatch(idx: u8) -> Color32 {
    match idx {
        0 => Color32::from_rgb(0x30, 0x34, 0x3a),
        i => {
            let c = ledfx::palette(i);
            Color32::from_rgb(c[0], c[1], c[2])
        }
    }
}

const STATE_TITLES: [&str; 4] = ["Idle", "Working", "Waiting for touch", "Starting up"];
const STATE_HINTS: [&str; 4] = [
    "Ready, nothing in flight.",
    "Handling a request or a crypto operation.",
    "Press the BOOT button to approve.",
    "The brief power-up moment.",
];

fn status_title(i: usize) -> &'static str {
    STATE_TITLES.get(i).copied().unwrap_or("?")
}

fn glow(painter: &Painter, center: egui::Pos2, radius: f32, rgb: Rgb) {
    painter.circle_filled(center, radius + 2.5, Color32::from_rgb(0x0c, 0x0e, 0x11));
    if rgb == [0, 0, 0] {
        painter.circle_stroke(center, radius, Stroke::new(1.0, STROKE));
        return;
    }
    for (grow, alpha) in [(radius * 0.9, 20u8), (radius * 0.45, 44u8)] {
        painter.circle_filled(
            center,
            radius + grow,
            Color32::from_rgba_unmultiplied(rgb[0], rgb[1], rgb[2], alpha),
        );
    }
    painter.circle_filled(center, radius, Color32::from_rgb(rgb[0], rgb[1], rgb[2]));
}

fn leds(ui: &mut egui::Ui, look: &Look, t: f32, n: usize, radius: f32) {
    let pitch = radius * 2.0 + 9.0;
    let (rect, _) = ui.allocate_exact_size(vec2(pitch * n as f32 + 6.0, radius * 2.0 + 12.0), Sense::hover());
    let frame = render_frame(look, t, n);
    let painter = ui.painter_at(rect);
    for (i, rgb) in frame.iter().enumerate() {
        let c = egui::pos2(rect.left() + 3.0 + pitch * (i as f32 + 0.5), rect.center().y);
        glow(&painter, c, radius, *rgb);
    }
}

fn render_frame(look: &Look, t: f32, n: usize) -> Vec<Rgb> {
    ledfx::render(look, t, n)
}

fn look_of(effect: u8, color: u8, brightness: u8, speed: u8, steady: bool) -> Look {
    Look {
        effect,
        color,
        brightness,
        speed,
        steady,
    }
}

fn effect_name(i: u8) -> &'static str {
    EFFECTS.get(usize::from(i)).copied().unwrap_or("?")
}

fn colour_name(i: u8) -> &'static str {
    COLORS.get(usize::from(i)).copied().unwrap_or("?")
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    page_title(
        ui,
        "LED",
        "What the key's light does in each state, with live previews and the controls to change it.",
    );
    if let Some(e) = &app.led.error {
        card(ui, |ui| {
            ui.colored_label(WARN, e);
            ui.label(small_dim("The LED settings are read over the smart-card interface."));
        });
        return;
    }
    let Some(cfg) = app.led.config else {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(dim("Reading LED settings..."));
        });
        return;
    };
    ui.ctx().request_repaint_after(Duration::from_millis(33));
    let t = ui.input(|i| i.time) as f32;

    card_titled(
        ui,
        "On your key right now",
        Some("Animated from the settings stored on the key. Shown as one LED, like the TenStar board."),
        |ui| {
            let mut edit = None;
            for (i, s) in cfg.statuses.iter().enumerate() {
                ui.horizontal(|ui| {
                    let look = look_of(
                        s.effect.unwrap_or(0),
                        s.color,
                        s.brightness,
                        s.speed.unwrap_or(0),
                        cfg.steady,
                    );
                    leds(ui, &look, t, 1, 13.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(status_title(i)).strong().size(15.5));
                        ui.label(small_dim(STATE_HINTS[i]));
                        ui.horizontal_wrapped(|ui| {
                            if let Some(e) = s.effect {
                                chip(ui, effect_name(e), Tone::Info);
                            }
                            chip(ui, colour_name(s.color), Tone::Muted);
                            chip(ui, &format!("brightness {}", s.brightness), Tone::Muted);
                            if let Some(sp) = s.speed {
                                let text = if sp == 0 { "default speed".to_string() } else { format!("speed {sp}") };
                                chip(ui, &text, Tone::Muted);
                            }
                        });
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Edit").clicked() {
                            edit = Some(i as u8);
                        }
                    });
                });
                if i + 1 < cfg.statuses.len() {
                    ui.separator();
                }
            }
            if let Some(i) = edit {
                app.led.status = i;
                app.seed_led_edit();
            }
            ui.add_space(4.0);
            ui.label(small_dim(if cfg.steady {
                "Steady mode is on: every state is a solid light and the effects are ignored."
            } else {
                "Blink mode: each state runs its effect."
            }));
        },
    );
    ui.add_space(10.0);
    effects_gallery(app, ui, t);
    ui.add_space(10.0);
    editor(app, ui, t);
}

fn effects_gallery(app: &mut App, ui: &mut egui::Ui, t: f32) {
    card_titled(
        ui,
        "Effects",
        Some("Previews use the colour you have picked below. They approximate the firmware, they are not a recording of it."),
        |ui| {
            let color = if app.led.color == 0 { 2 } else { app.led.color };
            let gap = ui.spacing().item_spacing.x;
            let avail = ui.available_width();
            let cols = (((avail + gap) / (150.0 + gap)).floor() as usize).clamp(1, EFFECT_BLURBS.len());
            let width = ((avail - gap * (cols as f32 - 1.0)) / cols as f32).floor();
            let tiles: Vec<usize> = (0..EFFECT_BLURBS.len()).collect();
            for row in tiles.chunks(cols) {
                ui.horizontal_top(|ui| {
                    for &i in row {
                        let (name, blurb) = EFFECT_BLURBS[i];
                        let selected = usize::from(app.led.effect) == i;
                        let stroke = if selected { Stroke::new(2.0, ACCENT) } else { Stroke::new(1.0, STROKE) };
                        Frame::new()
                            .fill(CARD_HI)
                            .stroke(stroke)
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(width - 26.0);
                                ui.set_min_height(214.0);
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(name).strong().size(15.5));
                                    ui.label(small_dim(blurb));
                                    ui.add_space(4.0);
                                    let look = look_of(i as u8, color, 255, app.led.speed, false);
                                    ui.label(small_dim("Several LEDs"));
                                    leds(ui, &look, t, 5, 6.5);
                                    ui.label(small_dim("One LED, like your key"));
                                    leds(ui, &look, t, 1, 9.0);
                                    if ui
                                        .add_enabled(!selected, egui::Button::new(if selected { "Selected" } else { "Use this" }))
                                        .clicked()
                                    {
                                        app.led.effect = i as u8;
                                    }
                                });
                            });
                    }
                });
            }
            ui.add_space(6.0);
            ui.label(small_dim(
                "With a single LED, bounce and flow have nothing to move across and show as a steady colour. Vapor, sparkle and legacy are the ones you can tell apart on this key.",
            ));
        },
    );
}

fn editor(app: &mut App, ui: &mut egui::Ui, t: f32) {
    card_titled(
        ui,
        "Change a state",
        Some("Writes to the key. You will be asked to confirm."),
        |ui| {
            let mut changed_status = false;
            ui.horizontal_wrapped(|ui| {
                ui.label(dim("State"));
                for i in 0..STATUSES.len() {
                    if ui
                        .selectable_label(usize::from(app.led.status) == i, status_title(i))
                        .clicked()
                    {
                        app.led.status = i as u8;
                        changed_status = true;
                    }
                }
            });
            if changed_status {
                app.seed_led_edit();
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(dim("Effect"));
                for (i, name) in EFFECTS.iter().enumerate() {
                    if ui
                        .selectable_label(usize::from(app.led.effect) == i, *name)
                        .clicked()
                    {
                        app.led.effect = i as u8;
                    }
                }
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(dim("Colour"));
                for (i, name) in COLORS.iter().enumerate() {
                    let selected = usize::from(app.led.color) == i;
                    let (rect, resp) = ui.allocate_exact_size(vec2(34.0, 34.0), Sense::click());
                    ui.painter().rect_filled(rect, 8.0, swatch(i as u8));
                    if selected {
                        ui.painter().rect_stroke(
                            rect.expand(2.0),
                            9.0,
                            Stroke::new(2.0, ACCENT),
                            egui::StrokeKind::Outside,
                        );
                    }
                    if resp.on_hover_text(*name).clicked() {
                        app.led.color = i as u8;
                    }
                }
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(dim("Brightness"));
                ui.add(egui::Slider::new(&mut app.led.brightness, 0..=255));
            });
            ui.horizontal(|ui| {
                ui.label(dim("Speed"));
                ui.add(egui::Slider::new(&mut app.led.speed, 0..=60).custom_formatter(|v, _| {
                    if v == 0.0 { "default".to_string() } else { format!("{v:.0}") }
                }));
                ui.label(small_dim("higher is slower"));
            });
            ui.checkbox(
                &mut app.led.steady,
                "Steady (solid light, no effects) for every state",
            );
            ui.add_space(6.0);
            ui.label(small_dim("Preview of what you are about to apply"));
            let look = look_of(app.led.effect, app.led.color, app.led.brightness, app.led.speed, app.led.steady);
            ui.horizontal(|ui| {
                leds(ui, &look, t, 1, 13.0);
                ui.add_space(12.0);
                leds(ui, &look, t, 8, 8.0);
            });
            let status = app.led.status;
            let setting = LedSetting {
                status,
                color: app.led.color,
                brightness: app.led.brightness,
                steady: app.led.steady,
                effect: Some(app.led.effect),
                speed: Some(app.led.speed),
            };
            if status == 2 && setting.color == 0 {
                ui.label(small_dim(
                    "The touch light cannot be turned off; the key will use yellow instead.",
                ));
            }
            if status == 2 && setting.brightness == 0 {
                ui.label(small_dim("The touch light cannot go fully dark; the key raises it to a minimum."));
            }
            ui.label(small_dim(
                "The key keeps the touch colour unique: if another state is given the touch state's colour, that state goes back to its factory look.",
            ));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!app.busy(), primary_button("Apply to key..."))
                    .clicked()
                {
                    let speed_text = match setting.speed {
                        Some(0) | None => "default".to_string(),
                        Some(s) => s.to_string(),
                    };
                    app.ask(Confirm {
                        title: "Change the LED?".into(),
                        lines: vec![
                            ("State".into(), status_title(usize::from(status)).into()),
                            ("Effect".into(), effect_name(app.led.effect).into()),
                            ("Colour".into(), colour_name(setting.color).into()),
                            ("Brightness".into(), setting.brightness.to_string()),
                            ("Speed".into(), speed_text),
                            (
                                "Mode".into(),
                                if setting.steady { "steady".into() } else { "effects on".into() },
                            ),
                        ],
                        warning: Some("This is saved on the key and applies immediately.".into()),
                        confirm_label: "Change LED".into(),
                        danger: false,
                        action: Some(Action::LedSet(setting)),
                    });
                }
                if ui.button("Load factory look").clicked() {
                    let (effect, color, brightness) = FACTORY[usize::from(status.min(3))];
                    app.led.effect = effect;
                    app.led.color = color;
                    app.led.brightness = brightness;
                    app.led.speed = 0;
                }
            });
        },
    );
}
