// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::collections::BTreeMap;

use eframe::egui::{self, Frame, Margin, ProgressBar, RichText, Stroke, TextEdit};

use super::theme::*;
use super::widgets::*;
use crate::app::{Action, App, Confirm};
use crate::cbor::short_hex;
use crate::credman::Passkey;
use crate::worker::{IDLE_LOCK, Scope};

fn matches(p: &Passkey, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let n = needle.to_lowercase();
    [
        Some(p.rp_id.as_str()),
        p.rp_name.as_deref(),
        p.user_name.as_deref(),
        p.display_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|s| s.to_lowercase().contains(&n))
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    page_title(
        ui,
        "Passkeys",
        "Sign-in credentials stored on the key. Listing them needs your PIN.",
    );
    let pin_state = app.snapshot.as_ref().and_then(|s| s.fido.client_pin);
    if pin_state == Some(false) {
        card(ui, |ui| {
            ui.label(RichText::new("No PIN is set on this key").size(16.0).strong());
            ui.label(dim(
                "The key only lists and manages passkeys once a FIDO2 PIN exists. Set one from your browser's security-key settings or with ykman; this app does not change PINs.",
            ));
        });
    } else if !app.passkeys_unlocked() {
        locked_card(app, ui);
    } else {
        unlocked(app, ui);
    }
    ui.add_space(12.0);
    details(app, ui);
}

fn locked_card(app: &mut App, ui: &mut egui::Ui) {
    card(ui, |ui| {
        ui.label(RichText::new("Locked").size(18.0).strong());
        ui.label(dim(
            "Enter your FIDO2 PIN to see which sites have a passkey on this key. The session only asks the key for passkey-management rights, and locks itself after 2 idle minutes.",
        ));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!app.busy(), primary_button("Unlock with PIN"))
                .clicked()
            {
                app.open_unlock(Scope::Passkeys);
            }
            if let Some(e) = &app.passkeys.error {
                ui.colored_label(WARN, e);
            }
        });
    });
}

fn unlocked(app: &mut App, ui: &mut egui::Ui) {
    let Some(list) = app.passkeys.list.clone() else {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                if app.busy() {
                    ui.spinner();
                    ui.label(dim("Reading passkeys..."));
                } else {
                    if let Some(e) = &app.passkeys.error {
                        ui.colored_label(BAD, e);
                    }
                    if ui.button("Read passkeys").clicked() {
                        app.refresh_page();
                    }
                }
            });
        });
        return;
    };
    let cap = list.capacity;
    card(ui, |ui| {
        ui.horizontal(|ui| {
            chip(
                ui,
                &format!("{} passkey{}", cap.stored, if cap.stored == 1 { "" } else { "s" }),
                Tone::Info,
            );
            chip(ui, &format!("room for about {} more", cap.remaining), Tone::Muted);
            if let Some(until) = app.session.until {
                let left = until.saturating_duration_since(std::time::Instant::now()).as_secs();
                chip(
                    ui,
                    &format!("locks in {}:{:02}", left / 60, left % 60),
                    if left < 20 { Tone::Warn } else { Tone::Muted },
                );
            }
        });
        if cap.total() > 0 {
            ui.add_space(4.0);
            ui.add(
                ProgressBar::new(cap.stored as f32 / cap.total() as f32)
                    .desired_height(6.0)
                    .fill(ACCENT),
            );
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let id = egui::Id::unique("passkey_search");
            let r = ui.add(
                TextEdit::singleline(&mut app.passkeys.filter)
                    .id(id)
                    .hint_text("Filter by site or account (Ctrl+F)")
                    .desired_width(280.0),
            );
            if app.focus_search {
                r.request_focus();
                app.focus_search = false;
            }
            if !app.passkeys.filter.is_empty() && ui.small_button("Clear").clicked() {
                app.passkeys.filter.clear();
            }
        });
    });
    ui.add_space(8.0);
    if list.passkeys.is_empty() {
        card(ui, |ui| {
            ui.label(dim("No passkeys are stored on this key yet."));
        });
        return;
    }
    let mut groups: BTreeMap<String, Vec<&Passkey>> = BTreeMap::new();
    for p in list.passkeys.iter().filter(|p| matches(p, &app.passkeys.filter)) {
        groups.entry(p.rp_id.clone()).or_default().push(p);
    }
    if groups.is_empty() {
        card(ui, |ui| {
            ui.label(dim("Nothing matches that filter."));
        });
        return;
    }
    let ctx = ui.ctx().clone();
    let mut to_delete: Option<Passkey> = None;
    let mut to_copy: Option<String> = None;
    for (rp, items) in &groups {
        let first = items[0];
        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0, STROKE))
            .corner_radius(12)
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    avatar(ui, rp, seed_of(rp));
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(first.rp_name.as_deref().unwrap_or(rp))
                                .size(16.0)
                                .strong(),
                        );
                        if first.rp_name.as_deref().is_some_and(|n| n != rp) {
                            ui.label(small_dim(rp));
                        }
                    });
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| chip(ui, &format!("{}", items.len()), Tone::Muted),
                    );
                });
                for p in items {
                    ui.add_space(4.0);
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(p.label()).strong());
                            if let Some(d) = &p.display_name
                                && p.user_name.as_deref() != Some(d.as_str())
                                && !d.is_empty()
                            {
                                ui.label(small_dim(d));
                            }
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(short_hex(&p.credential_id, 6))
                                        .monospace()
                                        .size(12.0)
                                        .color(DIM),
                                );
                                if let Some(a) = p.algorithm_text() {
                                    chip(ui, a, Tone::Muted);
                                }
                                if p.cred_protect == Some(3) {
                                    chip(ui, "needs PIN", Tone::Info);
                                }
                            });
                        });
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if ui
                                    .add_enabled(!app.busy(), egui::Button::new("Delete"))
                                    .clicked()
                                {
                                    to_delete = Some((*p).clone());
                                }
                                if ui.small_button("Copy ID").clicked() {
                                    to_copy = Some(crate::cbor::hex(&p.credential_id));
                                }
                            },
                        );
                    });
                }
            });
        ui.add_space(6.0);
    }
    if let Some(t) = to_copy {
        app.copy(&ctx, &t, "Credential ID");
    }
    if let Some(p) = to_delete {
        let summary = format!("{} at {}", p.label(), p.rp_id);
        app.ask(Confirm {
            title: "Delete this passkey?".into(),
            lines: vec![
                ("Site".into(), p.rp_id.clone()),
                ("Account".into(), p.label()),
                ("Credential".into(), short_hex(&p.credential_id, 8)),
            ],
            warning: Some(
                "This permanently removes the passkey from your key. If it is your only way into that account you could be locked out. This cannot be undone.".into(),
            ),
            confirm_label: "Delete passkey".into(),
            danger: true,
            action: Some(Action::DeletePasskey {
                credential_id: p.credential_id.clone(),
                summary,
            }),
        });
    }
    ui.label(small_dim(&format!(
        "PIN session locks after {} minutes of inactivity.",
        IDLE_LOCK.as_secs() / 60
    )));
}

fn friendly(option: &str) -> (&'static str, &'static str, u8) {
    match option {
        "up" => ("Touch to approve", "Asks for a button press before it signs anything.", 0),
        "rk" => ("Passkeys", "Can store discoverable credentials (passkeys) on the key.", 0),
        "clientPin" => ("PIN set", "A FIDO2 PIN is set and protects the key.", 0),
        "pinUvAuthToken" => ("PIN sessions", "Hands out short-lived PIN tokens with limited permissions.", 1),
        "credMgmt" => ("Manage passkeys", "Lets this app list and delete stored passkeys.", 1),
        "perCredMgmtRO" => ("Read-only listing", "Passkeys can be listed with a read-only token.", 1),
        "authnrCfg" => ("Configuration", "Supports authenticator configuration commands.", 1),
        "setMinPINLength" => ("Minimum PIN length", "The minimum PIN length can be raised.", 1),
        "largeBlobs" => ("Large blobs", "Can store extra data such as certificates next to passkeys.", 2),
        "makeCredUvNotRqd" => ("Non-discoverable without PIN", "Can create ordinary security-key logins without asking for the PIN.", 2),
        "alwaysUv" => ("Always require PIN", "Every sign-in needs the PIN.", 0),
        "ep" => ("Enterprise attestation", "Reports a company-installed identity when a site asks.", 2),
        "uv" => ("Built-in user verification", "Verifies you on the key itself, such as a fingerprint.", 0),
        "plat" => ("Platform device", "Built into the computer rather than a roaming key.", 2),
        _ => ("", "", 2),
    }
}

fn version_label(v: &str) -> String {
    match v.strip_prefix("FIDO_") {
        Some(rest) => format!("FIDO {}", rest.replace('_', ".")),
        None => v.replace("_V", " v"),
    }
}

fn details(app: &mut App, ui: &mut egui::Ui) {
    let Some(snap) = app.snapshot.clone() else { return };
    let mut options: Vec<&String> = snap.fido.options.iter().collect();
    options.sort_by_key(|o| (friendly(o).2, o.to_string()));
    egui::CollapsingHeader::new(RichText::new("Authenticator details").strong().size(15.5))
        .default_open(false)
        .show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(dim("Speaks"));
                for v in &snap.fido.versions {
                    chip(ui, &version_label(v), Tone::Info);
                }
            });
            ui.add_space(8.0);
            ui.label(small_dim("What this key can do"));
            ui.add_space(2.0);
            for o in options {
                let (name, blurb, group) = friendly(o);
                let (name, blurb) = if name.is_empty() { (o.as_str(), "") } else { (name, blurb) };
                ui.horizontal(|ui| {
                    ui.allocate_ui(egui::vec2(16.0, 18.0), |ui| {
                        dot(ui, if group == 0 { GOOD } else { ACCENT });
                    });
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(name).strong());
                            ui.label(RichText::new(o.as_str()).monospace().color(DIM).size(12.0));
                        });
                        if !blurb.is_empty() {
                            ui.label(small_dim(blurb));
                        }
                    });
                });
                ui.add_space(2.0);
            }
            if snap.fido.options.is_empty() {
                ui.label(dim("The key did not report any options."));
            }
        });
}
