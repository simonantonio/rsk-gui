// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use eframe::egui::{self, Frame, Margin, RichText, Stroke, TextEdit};

use super::theme::*;
use super::widgets::*;
use crate::app::App;
use crate::audit::{AuditLog, Severity, describe, group_by_boot};
use crate::cbor::{hex, short_hex};
use crate::worker::{Cmd, Scope, VerifyReport};

fn uptime_text(ms: u32) -> String {
    let s = ms as f64 / 1000.0;
    if s < 60.0 {
        format!("{s:.1} s after plug-in")
    } else if s < 3600.0 {
        format!("{} min {} s after plug-in", (s / 60.0) as u32, (s % 60.0) as u32)
    } else {
        format!("{:.1} h after plug-in", s / 3600.0)
    }
}

fn severity_tone(s: Severity) -> Tone {
    match s {
        Severity::Info => Tone::Muted,
        Severity::Notice => Tone::Info,
        Severity::Warning => Tone::Warn,
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    page_title(
        ui,
        "Audit log",
        "The key's tamper-evident record of security events. It has no clock: only the order and the time since each plug-in.",
    );
    let pin = app.pin_set();
    let unlocked = app.audit_unlocked();
    let ready = !pin || unlocked;
    card(ui, |ui| {
        if pin && !unlocked {
            ui.label(dim(
                "Because a PIN is set, reading the journal needs it. Unlocking asks the key only for the config permission the audit log uses. The key keeps one PIN session at a time, so this replaces a passkey session if you have one open.",
            ));
            ui.add_space(6.0);
        } else if !pin {
            ui.label(dim(
                "No PIN is set, so the key asks for a touch instead. Press its BOOT button when prompted.",
            ));
            ui.add_space(6.0);
        }
        ui.horizontal(|ui| {
            if pin && !unlocked {
                if ui
                    .add_enabled(!app.busy(), primary_button("Unlock with PIN"))
                    .clicked()
                {
                    app.open_unlock(Scope::Audit);
                }
            }
            if ui
                .add_enabled(ready && !app.busy(), egui::Button::new("Read journal"))
                .clicked()
            {
                app.send(Cmd::AuditRead, "Reading the audit log");
            }
            if ui
                .add_enabled(ready && !app.busy(), egui::Button::new("Verify device identity"))
                .on_hover_text("Reads the journal, then asks the key to sign it (needs a touch)")
                .clicked()
            {
                app.send(Cmd::AuditVerify, "Verifying the device identity");
            }
        });
        if let Some(e) = &app.audit.error {
            ui.add_space(6.0);
            ui.colored_label(BAD, e);
        }
    });
    if let Some(v) = app.audit.verify.clone() {
        ui.add_space(8.0);
        verify_card(app, ui, &v);
    }
    if let Some(log) = app.audit.log.clone() {
        ui.add_space(8.0);
        journal(app, ui, &log);
    } else if !app.busy() {
        ui.add_space(8.0);
        ui.label(small_dim("Nothing has been read yet."));
    }
}

fn verify_card(app: &mut App, ui: &mut egui::Ui, v: &VerifyReport) {
    let ctx = ui.ctx().clone();
    if v.unavailable {
        Frame::new()
            .fill(tone_bg(Tone::Info))
            .stroke(Stroke::new(1.0, ACCENT))
            .corner_radius(12)
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Not available until OTP is provisioned").strong().size(16.0));
                ui.label(dim(
                    "Identity checks need the device key that the OTP burn writes. This board has not been burned, so Verify is unavailable. The journal below still works.",
                ));
            });
        return;
    }
    let Some(ok) = &v.verified else { return };
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Signature checked").strong().size(16.0));
            chip(ui, "signature valid", Tone::Good);
            if ok.head_matches_log {
                chip(ui, "journal matches", Tone::Good);
            } else {
                chip(ui, "journal changed in between: run again", Tone::Warn);
            }
        });
        ui.label(dim(
            "The key signed a fresh random challenge with the attestation key it advertises. Because that key is not pinned, this alone does not prove which physical device you hold. Record the fingerprint and compare it on later checks.",
        ));
        ui.add_space(4.0);
        kv_row(ui, "Fingerprint", |ui| {
            ui.label(RichText::new(&ok.fingerprint).monospace());
            if ui.small_button("Copy").clicked() {
                app.copy(&ctx, &ok.fingerprint, "Fingerprint");
            }
        });
        kv_row(ui, "Attestation key", |ui| {
            ui.label(RichText::new(short_hex(&hex_bytes(&ok.attestation_key), 8)).monospace());
            if ui.small_button("Copy").clicked() {
                app.copy(&ctx, &ok.attestation_key, "Attestation key");
            }
        });
        kv_text(ui, "Sequence", &ok.seq_next.to_string());
    });
}

fn hex_bytes(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .filter_map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

fn journal(app: &mut App, ui: &mut egui::Ui, log: &AuditLog) {
    let ctx = ui.ctx().clone();
    if log.entries.is_empty() {
        let off = log.enabled == Some(false);
        Frame::new()
            .fill(tone_bg(if off { Tone::Warn } else { Tone::Muted }))
            .corner_radius(12)
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if off {
                    ui.label(RichText::new("Journalling is turned off on this key").strong());
                    ui.label(dim(
                        "The audit journal is opt-in, so nothing has been recorded. To turn it on, run rsk audit enable from the command line (it needs your PIN and a touch). This app does not change it.",
                    ));
                } else {
                    ui.label(dim("The journal is empty: nothing has been recorded yet."));
                }
            });
        return;
    }
    card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            match log.enabled {
                Some(true) => chip(ui, "journalling on", Tone::Good),
                Some(false) => chip(ui, "journalling off", Tone::Warn),
                None => {}
            }
            chip(ui, &format!("{} events", log.entries.len()), Tone::Info);
            if log.start > 0 {
                chip(ui, &format!("{} older folded into the chain", log.start), Tone::Muted);
            }
            chip(ui, &format!("sequence {}-{}", log.start, log.seq_next), Tone::Muted);
        });
        kv_row(ui, "Chain head", |ui| {
            ui.label(RichText::new(short_hex(&log.head, 10)).monospace());
            if ui.small_button("Copy").clicked() {
                app.copy(&ctx, &hex(&log.head), "Chain head");
            }
        });
        ui.horizontal(|ui| {
            let r = ui.add(
                TextEdit::singleline(&mut app.audit.filter)
                    .hint_text("Filter events (Ctrl+F)")
                    .desired_width(220.0),
            );
            if app.focus_search {
                r.request_focus();
                app.focus_search = false;
            }
            ui.checkbox(&mut app.audit.only_notable, "Hide routine sign-ins");
        });
    });
    ui.add_space(8.0);
    let needle = app.audit.filter.to_lowercase();
    let groups = group_by_boot(&log.entries);
    let total = groups.len();
    let mut shown = 0;
    for (gi, group) in groups.iter().enumerate().rev() {
        let rows: Vec<_> = group
            .iter()
            .rev()
            .map(|e| (e, describe(e, &app.sites)))
            .filter(|(_, d)| {
                (!app.audit.only_notable
                    || (d.severity != Severity::Info || d.code == "BOOT")
                        && d.code != "GET_ASSERTION"
                        && d.code != "U2F_AUTH")
                    && (needle.is_empty()
                        || d.title.to_lowercase().contains(&needle)
                        || d.detail.to_lowercase().contains(&needle)
                        || d.code.to_lowercase().contains(&needle))
            })
            .collect();
        if rows.is_empty() {
            continue;
        }
        shown += rows.len();
        ui.label(small_dim(&format!("Power cycle {} of {}", gi + 1, total)));
        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0, STROKE))
            .corner_radius(12)
            .inner_margin(Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                for (i, (e, d)) in rows.iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.horizontal(|ui| {
                        dot(ui, tone_color(severity_tone(d.severity)));
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&d.title).strong());
                                if d.severity == Severity::Warning {
                                    chip(ui, "check this", Tone::Warn);
                                }
                            });
                            if !d.detail.is_empty() {
                                ui.label(dim(&d.detail));
                            }
                        });
                        ui.with_layout(
                            egui::Layout::top_down(egui::Align::Max),
                            |ui| {
                                ui.label(small_dim(&uptime_text(e.uptime_ms)));
                                ui.label(small_dim(&format!("#{} {}", e.seq, d.code)));
                            },
                        );
                    });
                }
            });
        ui.add_space(8.0);
    }
    if shown == 0 {
        ui.label(small_dim("No events match."));
    }
}
