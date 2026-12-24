// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle};

pub const BG: Color32 = Color32::from_rgb(0x12, 0x15, 0x1a);
pub const SIDEBAR: Color32 = Color32::from_rgb(0x0e, 0x11, 0x15);
pub const CARD: Color32 = Color32::from_rgb(0x1b, 0x20, 0x27);
pub const CARD_HI: Color32 = Color32::from_rgb(0x23, 0x29, 0x32);
pub const STROKE: Color32 = Color32::from_rgb(0x2b, 0x32, 0x3d);
pub const TEXT: Color32 = Color32::from_rgb(0xe7, 0xea, 0xef);
pub const DIM: Color32 = Color32::from_rgb(0x8d, 0x96, 0xa5);
pub const ACCENT: Color32 = Color32::from_rgb(0x6f, 0x9b, 0xff);
pub const GOOD: Color32 = Color32::from_rgb(0x4c, 0xc2, 0x7a);
pub const WARN: Color32 = Color32::from_rgb(0xe8, 0xb4, 0x4c);
pub const BAD: Color32 = Color32::from_rgb(0xec, 0x65, 0x65);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Good,
    Warn,
    Bad,
    Info,
    Muted,
}

pub fn tone_color(t: Tone) -> Color32 {
    match t {
        Tone::Good => GOOD,
        Tone::Warn => WARN,
        Tone::Bad => BAD,
        Tone::Info => ACCENT,
        Tone::Muted => DIM,
    }
}

pub fn tone_bg(t: Tone) -> Color32 {
    let c = tone_color(t);
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 34)
}

pub fn install(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.extreme_bg_color = Color32::from_rgb(0x0f, 0x12, 0x16);
    visuals.faint_bg_color = CARD;
    visuals.window_stroke = Stroke::new(1.0, STROKE);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x6f, 0x9b, 0xff, 70);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);
    visuals.hyperlink_color = ACCENT;
    let radius = CornerRadius::same(8);
    for w in [
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        w.corner_radius = radius;
    }
    visuals.widgets.noninteractive.corner_radius = radius;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, STROKE);
    visuals.widgets.inactive.bg_fill = CARD_HI;
    visuals.widgets.inactive.weak_bg_fill = CARD_HI;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, STROKE);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x2c, 0x34, 0x40);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x2c, 0x34, 0x40);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.bg_fill = Color32::from_rgb(0x34, 0x3e, 0x4d);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(0x34, 0x3e, 0x4d);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.global_style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.interact_size.y = 30.0;
    style.spacing.scroll.floating = true;
    style.text_styles = [
        (TextStyle::Heading, FontId::new(24.0, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(14.5, FontFamily::Proportional)),
        (TextStyle::Button, FontId::new(14.5, FontFamily::Proportional)),
        (TextStyle::Small, FontId::new(12.0, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(14.0, FontFamily::Monospace)),
    ]
    .into();
    ctx.set_global_style(style);
}
