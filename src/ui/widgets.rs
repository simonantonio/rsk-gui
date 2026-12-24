// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Ui, vec2,
};

use super::theme::*;

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, STROKE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn card_titled<R>(
    ui: &mut Ui,
    title: &str,
    subtitle: Option<&str>,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    card(ui, |ui| {
        ui.label(RichText::new(title).size(16.0).strong());
        if let Some(s) = subtitle {
            ui.label(RichText::new(s).color(DIM).size(13.0));
        }
        ui.add_space(6.0);
        add(ui)
    })
}

pub fn page_title(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(26.0).strong());
    ui.label(RichText::new(subtitle).color(DIM));
    ui.add_space(10.0);
}

pub fn chip(ui: &mut Ui, text: &str, tone: Tone) {
    Frame::new()
        .fill(tone_bg(tone))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(9, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(tone_color(tone)).size(12.5).strong());
        });
}

pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(12.0, 12.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 5.0, color);
}

pub fn dim(text: &str) -> RichText {
    RichText::new(text).color(DIM)
}

pub fn small_dim(text: &str) -> RichText {
    RichText::new(text).color(DIM).size(12.5)
}

pub fn kv_row(ui: &mut Ui, key: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            vec2(140.0, 22.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.label(dim(key));
            },
        );
        add(ui);
    });
}

pub fn kv_text(ui: &mut Ui, key: &str, value: &str) {
    kv_row(ui, key, |ui| {
        ui.label(value);
    });
}

pub fn primary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text).color(Color32::from_rgb(0x0b, 0x12, 0x20)).strong())
        .fill(ACCENT)
        .stroke(Stroke::NONE)
}

pub fn danger_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text).color(Color32::from_rgb(0x22, 0x08, 0x08)).strong())
        .fill(BAD)
        .stroke(Stroke::NONE)
}

pub fn ghost_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text).color(TEXT)).fill(Color32::TRANSPARENT)
}

pub fn empty_panel(ui: &mut Ui, title: &str, body: &str, add: impl FnOnce(&mut Ui)) {
    ui.add_space(30.0);
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(64.0, 64.0), Sense::hover());
        let p = ui.painter();
        p.circle_stroke(rect.center(), 28.0, Stroke::new(2.0, STROKE));
        p.circle_filled(rect.center(), 6.0, DIM);
        ui.add_space(10.0);
        ui.label(RichText::new(title).size(20.0).strong());
        ui.add_space(2.0);
        ui.allocate_ui(vec2(ui.available_width().min(460.0), 0.0), |ui| {
            ui.label(dim(body));
        });
        ui.add_space(10.0);
        add(ui);
    });
}

pub fn ring(ui: &mut Ui, fraction: f32, label: &str, tone: Tone) {
    let size = 34.0;
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let center = rect.center();
    let radius = size / 2.0 - 3.0;
    let p = ui.painter();
    p.circle_stroke(center, radius, Stroke::new(3.0, STROKE));
    let frac = fraction.clamp(0.0, 1.0);
    if frac > 0.0 {
        let steps = ((frac * 48.0).ceil() as usize).max(2);
        let start = -std::f32::consts::FRAC_PI_2;
        let pts: Vec<egui::Pos2> = (0..=steps)
            .map(|i| {
                let a = start + frac * std::f32::consts::TAU * (i as f32 / steps as f32);
                center + vec2(a.cos(), a.sin()) * radius
            })
            .collect();
        p.add(egui::epaint::PathShape::line(
            pts,
            Stroke::new(3.0, tone_color(tone)),
        ));
    }
    p.text(
        center,
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.5),
        TEXT,
    );
}

pub fn avatar(ui: &mut Ui, text: &str, seed: u32) {
    let size = 34.0;
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let hues = [
        Color32::from_rgb(0x5b, 0x7c, 0xd6),
        Color32::from_rgb(0x3f, 0x9d, 0x8d),
        Color32::from_rgb(0xb0, 0x6a, 0xc4),
        Color32::from_rgb(0xc9, 0x7a, 0x4a),
        Color32::from_rgb(0x4c, 0x9a, 0xc9),
        Color32::from_rgb(0x9a, 0x9f, 0x4a),
    ];
    let color = hues[(seed as usize) % hues.len()];
    ui.painter().circle_filled(rect.center(), size / 2.0, color);
    let initial: String = text
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "?".to_string());
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        initial,
        egui::FontId::proportional(16.0),
        Color32::WHITE,
    );
}

pub fn seed_of(s: &str) -> u32 {
    s.bytes()
        .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)))
}

pub fn group_digits(code: &str) -> String {
    let n = code.len();
    let split = match n {
        6 => 3,
        8 => 4,
        7 => 3,
        _ => return code.to_string(),
    };
    format!("{} {}", &code[..split], &code[split..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digit_grouping() {
        assert_eq!(group_digits("123456"), "123 456");
        assert_eq!(group_digits("12345678"), "1234 5678");
        assert_eq!(group_digits("1234567"), "123 4567");
        assert_eq!(group_digits("12"), "12");
    }
}

pub fn planned_card(ui: &mut Ui, title: &str, blurb: &str, items: &[(&str, &str)]) {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(title).size(16.0).strong());
            chip(ui, "planned", Tone::Muted);
        });
        ui.label(RichText::new(blurb).color(DIM).size(13.0));
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for (label, why) in items {
                ui.add_enabled(false, egui::Button::new(*label))
                    .on_disabled_hover_text(*why);
            }
        });
    });
}
