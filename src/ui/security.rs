// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use eframe::egui::{self, RichText};

use super::overview::{health_tone, health_word};
use super::theme::*;
use super::widgets::*;
use crate::app::App;
use crate::model::{FeatureStatus, Health};

fn hint(key: &str) -> &'static str {
    match key {
        "backup" => "Whether a seed backup exists and whether the one-time export window is still open. Sealing it stops anyone exporting the seed later.",
        "seed lock" => "A soft-lock hides the key's seed until you unlock it.",
        "secure boot" => "Secure boot makes the key refuse firmware that is not signed. 'Locked' means the setting can no longer be switched off.",
        "anti-rollback" => "Stops the key being downgraded to older firmware with known problems.",
        "org attest" => "An organisation attestation identity, if you installed one. It reads as unavailable until the OTP master keys are burned, which is expected on a board that was never fused.",
        "flash" => "How much of the key's storage is in use.",
        _ => "",
    }
}

fn title_case(key: &str) -> String {
    let mut c = key.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(snap) = app.snapshot.clone() else { return };
    page_title(
        ui,
        "Security",
        "The key's protection settings.",
    );
    let mut rows = Vec::new();
    rows.push(match snap.fido.client_pin {
        Some(true) => FeatureStatus::new(Health::Ok, "FIDO2 PIN", "set"),
        Some(false) => FeatureStatus::new(Health::Warn, "FIDO2 PIN", "not set - passkeys are unprotected"),
        None => FeatureStatus::new(Health::Unknown, "FIDO2 PIN", "not read"),
    });
    rows.extend(snap.security_status());
    for r in rows {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                dot(ui, tone_color(health_tone(r.health)));
                ui.label(RichText::new(title_case(&r.key)).strong().size(15.5));
                ui.with_layout(
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| chip(ui, health_word(r.health), health_tone(r.health)),
                );
            });
            ui.label(&r.value);
            let h = hint(&r.key);
            if !h.is_empty() {
                ui.label(small_dim(h));
            }
        });
        ui.add_space(6.0);
    }
    planned_card(
        ui,
        "Key management",
        "Settings that are only in the rsk command-line tool today.",
        &[
            ("Identify key", "Blink this key's LED so you can tell two keys apart"),
            ("Set FIDO PIN", "Set or change the PIN that protects passkeys"),
            ("Hardware settings", "Touch timeout, USB identity strings and LED wiring"),
            ("Seed backup", "Back up the FIDO seed as words and restore it onto another key"),
            ("Soft lock", "Lock the key until it is unlocked again"),
            ("Reboot to BOOTSEL", "Put the key in firmware-update mode without unplugging it"),
        ],
    );
    ui.add_space(8.0);
    ui.label(small_dim(
        "This page only reads. Fusing, flashing, PIN changes and seed backup are in the rsk command-line tool.",
    ));
}
