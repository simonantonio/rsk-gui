// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use eframe::egui::{self, RichText};

use super::theme::*;
use super::widgets::*;
use crate::app::App;
use crate::model::Link;

fn command(app: &mut App, ui: &mut egui::Ui, cmd: &str) {
    let ctx = ui.ctx().clone();
    ui.horizontal(|ui| {
        ui.label(RichText::new(cmd).monospace().color(ACCENT));
        if ui.small_button("Copy").clicked() {
            app.copy(&ctx, cmd, "Command");
        }
    });
}

fn tries(ui: &mut egui::Ui, label: &str, left: u8, total: Option<u8>) {
    kv_row(ui, label, |ui| {
        let tone = match left {
            0 => Tone::Bad,
            1 => Tone::Warn,
            _ => Tone::Good,
        };
        let text = match total {
            Some(t) => format!("{left} of {t} left"),
            None => format!("{left} left"),
        };
        chip(ui, &text, tone);
    });
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(snap) = app.snapshot.clone() else { return };
    page_title(
        ui,
        "PIV and OpenPGP",
        "Smart-card applets. This app shows their status; use the standard tools to manage them.",
    );
    let up = snap.transport.ccid == Link::Present;
    if !up {
        card(ui, |ui| {
            ui.colored_label(
                WARN,
                "The key's smart-card interface is not answering, so nothing below can be read.",
            );
            ui.label(small_dim(
                "That is usually temporary right after another program used the reader. Press F5 to try again.",
            ));
        });
        ui.add_space(8.0);
    }

    card_titled(ui, "PIV", Some("Certificates and keys for sign-in and SSH."), |ui| {
        kv_row(ui, "Applet", |ui| match (up, snap.applets.piv) {
            (false, _) => chip(ui, "unknown", Tone::Muted),
            (_, Some(true)) => chip(ui, "enabled", Tone::Good),
            _ => chip(ui, "off", Tone::Muted),
        });
        if let Some(p) = &snap.piv_meta {
            tries(ui, "PIN tries", p.pin_left, Some(p.pin_total));
            kv_row(ui, "PIN", |ui| {
                if p.pin_default {
                    chip(ui, "still the factory default", Tone::Warn);
                } else {
                    chip(ui, "changed", Tone::Good);
                }
            });
        }
        ui.add_space(6.0);
        ui.label(small_dim("See certificates and slots:"));
        command(app, ui, "ykman piv info");
    });
    ui.add_space(10.0);
    card_titled(ui, "OpenPGP", Some("Signing, encryption and authentication keys for gpg."), |ui| {
        kv_row(ui, "Applet", |ui| match (up, snap.applets.openpgp) {
            (false, _) => chip(ui, "unknown", Tone::Muted),
            (_, Some(true)) => chip(ui, "enabled", Tone::Good),
            _ => chip(ui, "off", Tone::Muted),
        });
        if let Some(p) = &snap.pgp {
            if let Some(s) = &p.serial {
                kv_text(ui, "Card serial", s);
            }
            if let Some(r) = p.pin_retries {
                tries(ui, "User PIN", r[0], None);
                tries(ui, "Reset code", r[1], None);
                tries(ui, "Admin PIN", r[2], None);
            }
            kv_text(ui, "Keys loaded", &format!("{} of 3", p.keys_present));
        }
        ui.add_space(6.0);
        ui.label(small_dim("See the card from gpg:"));
        command(app, ui, "gpg --card-status");
    });
    ui.add_space(10.0);
    card_titled(ui, "Yubico OTP", None, |ui| {
        kv_row(ui, "Applet", |ui| match (up, snap.applets.otp) {
            (false, _) => chip(ui, "unknown", Tone::Muted),
            (_, Some(true)) => chip(ui, "enabled", Tone::Good),
            _ => chip(ui, "off", Tone::Muted),
        });
        command(app, ui, "ykman otp info");
    });
}
