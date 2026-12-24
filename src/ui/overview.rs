// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use eframe::egui::{self, Frame, Margin, RichText, Stroke};

use super::theme::*;
use super::widgets::*;
use crate::app::{App, Page};
use crate::model::{DeviceSnapshot, Health, Link};

pub fn health_tone(h: Health) -> Tone {
    match h {
        Health::Ok => Tone::Good,
        Health::Warn => Tone::Warn,
        Health::Error => Tone::Bad,
        Health::Unknown | Health::NotApplicable => Tone::Muted,
    }
}

pub fn health_word(h: Health) -> &'static str {
    match h {
        Health::Ok => "Good",
        Health::Warn => "Attention",
        Health::Error => "Problem",
        Health::Unknown => "Unknown",
        Health::NotApplicable => "Not applicable",
    }
}

fn link_chip(ui: &mut egui::Ui, name: &str, link: Link) {
    let (word, tone) = match link {
        Link::Present => ("working", Tone::Good),
        Link::Absent => ("not found", Tone::Muted),
        Link::Busy => ("busy", Tone::Warn),
        Link::Error => ("error", Tone::Bad),
        Link::Unknown => ("unknown", Tone::Muted),
    };
    chip(ui, &format!("{name}: {word}"), tone);
}

fn tile(ui: &mut egui::Ui, width: f32, title: &str, value: &str, chip_text: &str, tone: Tone) {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, STROKE))
        .corner_radius(12)
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(width - 30.0);
            ui.set_min_height(76.0);
            ui.vertical(|ui| {
                ui.label(small_dim(title));
                ui.label(RichText::new(value).size(19.0).strong());
                chip(ui, chip_text, tone);
            });
        });
}

fn copy_row(app: &mut App, ui: &mut egui::Ui, key: &str, value: Option<&str>, mono: bool) {
    let ctx = ui.ctx().clone();
    kv_row(ui, key, |ui| match value {
        Some(v) => {
            let text = if mono {
                RichText::new(v).monospace()
            } else {
                RichText::new(v)
            };
            ui.label(text);
            if ui.small_button("Copy").clicked() {
                app.copy(&ctx, v, key);
            }
        }
        None => {
            ui.label(dim("not read"));
        }
    });
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(snap) = app.snapshot.clone() else { return };
    page_title(ui, "Overview", "What this key is and how it is set up.");
    hero(app, ui, &snap);
    ui.add_space(10.0);
    tiles(app, ui, &snap);
    ui.add_space(10.0);
    card_titled(ui, "Identity", None, |ui| {
        let i = &snap.identity;
        copy_row(app, ui, "Product", i.product.as_deref(), false);
        copy_row(app, ui, "Serial", i.serial.as_deref(), true);
        copy_row(app, ui, "Firmware", i.firmware.as_deref(), false);
        let bcd = i.bcd_device.map(|b| format!("{b:#06x}"));
        copy_row(app, ui, "Build (bcdDevice)", bcd.as_deref(), true);
        copy_row(app, ui, "SDK", i.sdk.as_deref(), false);
        copy_row(app, ui, "AAGUID", i.aaguid.as_deref(), true);
        if i.hid_ambiguous {
            ui.add_space(4.0);
            ui.colored_label(WARN, "More than one FIDO device is plugged in, so this identity may mix two keys.");
        }
    });
    ui.add_space(10.0);
    card_titled(ui, "Connections", Some("How this app reaches the key."), |ui| {
        ui.horizontal_wrapped(|ui| {
            link_chip(ui, "FIDO (USB HID)", snap.transport.hid);
            link_chip(ui, "Smart-card service", snap.transport.pcsc);
            link_chip(ui, "Key smart-card interface", snap.transport.ccid);
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            let up = snap.transport.ccid == Link::Present;
            for (name, present) in [
                ("OpenPGP", snap.applets.openpgp),
                ("PIV", snap.applets.piv),
                ("OATH", snap.applets.oath),
                ("Yubico OTP", snap.applets.otp),
            ] {
                let (text, tone) = match present {
                    _ if !up => ("unknown", Tone::Muted),
                    Some(true) => ("enabled", Tone::Good),
                    Some(false) => ("off", Tone::Muted),
                    None => ("not probed", Tone::Muted),
                };
                chip(ui, &format!("{name}: {text}"), tone);
            }
        });
        if !snap.transport.ccid.eq(&Link::Present) {
            ui.add_space(6.0);
            ui.label(small_dim(
                "The smart-card side is not answering, so the applet status above is unknown, not off. This often clears right after another program has used the reader.",
            ));
        }
        if let Some(n) = &snap.transport.note {
            ui.label(small_dim(n));
        }
    });
    if !snap.errors.is_empty() {
        ui.add_space(10.0);
        card_titled(ui, "Read problems", None, |ui| {
            for e in &snap.errors {
                ui.colored_label(WARN, e);
            }
        });
    }
}

fn hero(app: &mut App, ui: &mut egui::Ui, snap: &DeviceSnapshot) {
    let _ = app;
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(snap.identity.product.as_deref().unwrap_or("RS-Key"))
                        .size(22.0)
                        .strong(),
                );
                let mut parts = Vec::new();
                if let Some(f) = &snap.identity.firmware {
                    parts.push(format!("firmware {f}"));
                }
                if let Some(s) = &snap.identity.serial {
                    parts.push(format!("serial {}", &s[..s.len().min(16)]));
                }
                if !parts.is_empty() {
                    ui.label(dim(&parts.join("   ")));
                }
            });
            ui.with_layout(
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    let h = snap.overall_health();
                    chip(ui, health_word(h), health_tone(h));
                },
            );
        });
    });
}

fn tiles(app: &mut App, ui: &mut egui::Ui, snap: &DeviceSnapshot) {
    let gap = ui.spacing().item_spacing.x;
    let cols = if ui.available_width() >= 560.0 { 3.0 } else { 2.0 };
    let w = ((ui.available_width() - gap * (cols - 1.0)) / cols).floor() - 1.0;
    let (pin_value, pin_chip, pin_tone) = match snap.fido.client_pin {
        Some(true) => ("PIN set", "protected", Tone::Good),
        Some(false) => ("No PIN", "set one soon", Tone::Warn),
        None => ("Unknown", "not read", Tone::Muted),
    };
    let passkey_value = app
        .passkeys
        .list
        .as_ref()
        .map(|l| format!("{} stored", l.capacity.stored))
        .unwrap_or_else(|| "Locked".to_string());
    let passkey_chip = if app.passkeys.list.is_some() { "unlocked" } else { "unlock to count" };
    let oath_value = app
        .oath
        .data
        .as_ref()
        .map(|d| {
            if d.locked {
                "Access code".to_string()
            } else {
                format!("{} accounts", d.rows.len())
            }
        })
        .unwrap_or_else(|| "Not read".to_string());
    let sb = snap.secure_boot;
    let (sb_value, sb_chip, sb_tone) = match sb {
        Some(s) if s.locked => ("Locked", "secure", Tone::Good),
        Some(s) if s.enabled => ("Enabled", "not locked", Tone::Warn),
        Some(_) => ("Off", "development", Tone::Muted),
        None => ("Unknown", "no smart-card", Tone::Muted),
    };
    let (backup_value, backup_tone) = match snap.backup {
        Some(b) if b.sealed => ("Sealed", Tone::Good),
        Some(b) if b.has_seed => ("Window open", Tone::Warn),
        Some(_) => ("No seed", Tone::Muted),
        None => ("Unknown", Tone::Muted),
    };
    let attest = snap.attestation.as_ref().map(|a| a.health());
    let tiles: Vec<(&str, String, &str, Tone)> = vec![
        ("FIDO2 PIN", pin_value.to_string(), pin_chip, pin_tone),
        ("Passkeys", passkey_value, passkey_chip, Tone::Muted),
        ("Authenticator accounts", oath_value, "OATH", Tone::Muted),
        ("Secure boot", sb_value.to_string(), sb_chip, sb_tone),
        ("Seed backup", backup_value.to_string(), "see Security", backup_tone),
        (
            "Org attestation",
            attest.map(health_word).unwrap_or("Unknown").to_string(),
            "see Security",
            attest.map(health_tone).unwrap_or(Tone::Muted),
        ),
    ];
    for row in tiles.chunks(cols as usize) {
        ui.horizontal(|ui| {
            for (title, value, chip_text, tone) in row {
                tile(ui, w, title, value, chip_text, *tone);
            }
        });
    }
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        if ui.link("Manage passkeys").clicked() {
            app.go(Page::Passkeys);
        }
        if ui.link("View authenticator codes").clicked() {
            app.go(Page::Oath);
        }
    });
}
