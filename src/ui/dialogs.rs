// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio


use eframe::egui::{self, Frame, Id, Key, Margin, Modal, ProgressBar, RichText, Stroke, TextEdit};

use super::theme::*;
use super::widgets::*;
use crate::app::App;
use crate::pin::validate_pin_text;
use crate::worker::{Scope, TOUCH_WINDOW};

fn modal_frame() -> Frame {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, STROKE))
        .corner_radius(14)
        .inner_margin(Margin::same(22))
        .shadow(egui::epaint::Shadow {
            offset: [0, 8],
            blur: 28,
            spread: 0,
            color: egui::Color32::from_black_alpha(140),
        })
}

pub fn show_all(app: &mut App, ctx: &egui::Context) {
    if app.confirm.is_some() {
        confirm(app, ctx);
    } else if app.cred.is_some() {
        cred(app, ctx);
    } else if app.pgp.is_some() {
        pgp_settings(app, ctx);
    } else if app.pgp_keys.is_some() {
        pgp_keys(app, ctx);
    } else if app.unlock.is_some() {
        unlock(app, ctx);
    } else if app.oath.export.is_some() {
        super::oath::export_dialog(app, ctx);
    } else if app.oath.import.is_some() {
        super::oath::import_dialog(app, ctx);
    } else if app.oath.add.is_some() {
        super::oath::add_dialog(app, ctx);
    }
    if app.touch.is_some() {
        touch(app, ctx);
    }
}

fn confirm(app: &mut App, ctx: &egui::Context) {
    let mut accept = false;
    let mut cancel = false;
    {
        let Some(c) = app.confirm.as_ref() else { return };
        let busy = app.busy();
        let m = Modal::new(Id::unique("confirm")).frame(modal_frame()).show(ctx, |ui| {
            ui.set_width(430.0);
            ui.label(RichText::new(&c.title).size(19.0).strong());
            ui.add_space(8.0);
            for (k, v) in &c.lines {
                kv_row(ui, k, |ui| {
                    ui.label(RichText::new(v).strong());
                });
            }
            if let Some(w) = &c.warning {
                ui.add_space(8.0);
                Frame::new()
                    .fill(tone_bg(if c.danger { Tone::Bad } else { Tone::Warn }))
                    .corner_radius(8)
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(w).color(if c.danger { BAD } else { WARN }),
                        );
                    });
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let btn = if c.danger {
                    danger_button(&c.confirm_label)
                } else {
                    primary_button(&c.confirm_label)
                };
                if ui.add_enabled(!busy, btn).clicked() {
                    accept = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if m.should_close() {
            cancel = true;
        }
    }
    if cancel {
        app.confirm = None;
    } else if accept {
        if let Some(mut c) = app.confirm.take()
            && let Some(a) = c.action.take()
        {
            app.run_action(a);
        }
    }
}

fn unlock(app: &mut App, ctx: &egui::Context) {
    let busy = app.busy();
    let retries = app.retries.clone();
    let wrong = app.wrong_this_plug;
    let mut submit = false;
    let mut cancel = false;
    {
        let Some(u) = app.unlock.as_mut() else { return };
        let m = Modal::new(Id::unique("unlock")).frame(modal_frame()).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.label(RichText::new("Unlock with your PIN").size(19.0).strong());
            ui.add_space(4.0);
            ui.label(dim(
                "The PIN is only used to get a short-lived session from the key. It is never stored or logged, and the session locks after 2 idle minutes.",
            ));
            ui.add_space(10.0);
            ui.label(RichText::new("Allow this session to").strong());
            ui.radio_value(&mut u.scope, Scope::Passkeys, "Manage passkeys (list and delete)");
            ui.radio_value(
                &mut u.scope,
                Scope::Audit,
                "Read the audit log and verify the key's identity",
            );
            ui.label(small_dim(
                "The key keeps one PIN session at a time: choosing another permission later replaces this one.",
            ));
            ui.add_space(10.0);

            let mut can_try = false;
            let mut needs_ack = false;
            match &retries {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(dim("Checking how many PIN attempts are left..."));
                    });
                }
                Some(Err(e)) => {
                    ui.colored_label(BAD, format!("Could not read the PIN attempt counter: {e}"));
                }
                Some(Ok(r)) if r.needs_replug => {
                    Frame::new()
                        .fill(tone_bg(Tone::Bad))
                        .corner_radius(8)
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.colored_label(
                                BAD,
                                "Too many wrong PINs since the key was plugged in. Unplug it, plug it back in, then try again.",
                            );
                        });
                }
                Some(Ok(r)) if r.left == 0 => {
                    ui.colored_label(BAD, "The PIN is blocked: no attempts are left.");
                }
                Some(Ok(r)) => {
                    can_try = true;
                    ui.horizontal(|ui| {
                        let tone = match r.left {
                            0..=1 => Tone::Bad,
                            2..=3 => Tone::Warn,
                            _ => Tone::Good,
                        };
                        chip(
                            ui,
                            &format!("{} PIN attempt{} left", r.left, if r.left == 1 { "" } else { "s" }),
                            tone,
                        );
                        if wrong > 0 {
                            chip(
                                ui,
                                &format!("{wrong} wrong since plug-in (3 in a row needs a replug)"),
                                Tone::Warn,
                            );
                        }
                    });
                    if r.left <= 3 {
                        needs_ack = true;
                        ui.add_space(4.0);
                        ui.colored_label(
                            if r.left <= 1 { BAD } else { WARN },
                            if r.left <= 1 {
                                "This is the last attempt. A wrong PIN will block the PIN for good."
                            } else {
                                "Few attempts left. Check the PIN carefully; this app never retries on its own."
                            },
                        );
                        ui.checkbox(&mut u.ack, "I have double-checked my PIN");
                    }
                }
            }

            if let Some(e) = &u.error {
                ui.add_space(6.0);
                ui.colored_label(BAD, e);
            }
            ui.add_space(8.0);
            let field_id = Id::unique("pin_field");
            let resp = ui.add_enabled(
                can_try && !busy,
                TextEdit::singleline(&mut *u.pin)
                    .password(true)
                    .id(field_id)
                    .hint_text("FIDO PIN")
                    .desired_width(f32::INFINITY),
            );
            if can_try && !busy && !resp.has_focus() && u.pin.is_empty() && ui.memory(|m| m.focused().is_none()) {
                resp.request_focus();
            }
            let valid = validate_pin_text(&u.pin).is_ok();
            let ack_ok = !needs_ack || u.ack;
            let ready = can_try && valid && ack_ok && !busy;
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(ready, primary_button("Unlock")).clicked() || (enter && ready) {
                    submit = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
                if busy {
                    ui.spinner();
                }
            });
        });
        if m.should_close() {
            cancel = true;
        }
    }
    if cancel {
        app.close_unlock(ctx);
    } else if submit {
        app.submit_unlock(ctx);
    }
}

fn touch(app: &mut App, ctx: &egui::Context) {
    let Some(t) = app.touch.as_ref() else { return };
    let elapsed = t.since.elapsed();
    let left = TOUCH_WINDOW.saturating_sub(elapsed);
    let fraction = left.as_secs_f32() / TOUCH_WINDOW.as_secs_f32();
    let cancellable = t.cancellable;
    let label = t.label.clone();
    let mut cancel = false;
    let m = Modal::new(Id::unique("touch")).frame(modal_frame()).show(ctx, |ui| {
        ui.set_width(380.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("Touch the key now").size(22.0).strong());
            ui.add_space(4.0);
            ui.label(dim(&format!(
                "{label}. Press the BOOT button while the key's LED blinks."
            )));
            ui.add_space(14.0);
            ui.label(
                RichText::new(format!("{}", left.as_secs() + 1))
                    .size(44.0)
                    .strong()
                    .color(if fraction < 0.25 { WARN } else { ACCENT }),
            );
            ui.label(dim("seconds left"));
            ui.add_space(8.0);
            ui.add(
                ProgressBar::new(fraction)
                    .desired_width(300.0)
                    .fill(if fraction < 0.25 { WARN } else { ACCENT }),
            );
            ui.add_space(12.0);
            if cancellable {
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            } else {
                ui.label(small_dim(
                    "A smart-card touch cannot be aborted from here. The key gives up by itself after 30 seconds.",
                ));
                if ui.button("Hide").clicked() {
                    cancel = true;
                }
            }
        });
    });
    if m.should_close() && cancellable {
        cancel = true;
    }
    if cancel {
        app.cancel_touch();
    }
    ctx.request_repaint_after(std::time::Duration::from_millis(100));
}

pub fn clear_text_state(ctx: &egui::Context, id: &str) {
    ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(Id::unique(id)));
}


fn cred(app: &mut App, ctx: &egui::Context) {
    let busy = app.busy();
    let mut submit = false;
    let mut cancel = false;
    {
        let Some(f) = app.cred.as_mut() else { return };
        let kind = f.kind;
        let m = Modal::new(Id::unique("cred")).frame(modal_frame()).show(ctx, |ui| {
            ui.set_width(430.0);
            ui.label(RichText::new(kind.title()).size(19.0).strong());
            ui.add_space(4.0);
            ui.label(small_dim(kind.rules()));
            ui.add_space(8.0);
            if kind.needs_current() {
                ui.label(dim(kind.current_label()));
                ui.add(
                    TextEdit::singleline(&mut *f.current)
                        .id(Id::unique("cred_current"))
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
            }
            ui.label(dim(kind.new_label()));
            ui.add(
                TextEdit::singleline(&mut *f.new)
                    .id(Id::unique("cred_new"))
                    .password(true)
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(4.0);
            ui.label(dim("Type the new one again"));
            let r = ui.add(
                TextEdit::singleline(&mut *f.confirm)
                    .id(Id::unique("cred_confirm"))
                    .password(true)
                    .desired_width(f32::INFINITY),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) && !busy {
                submit = true;
            }
            if let Some(e) = &f.error {
                ui.add_space(6.0);
                ui.colored_label(BAD, e);
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let ready = (!kind.needs_current() || !f.current.is_empty()) && !f.new.is_empty();
                if ui.add_enabled(!busy && ready, primary_button("Change")).clicked() {
                    submit = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if m.should_close() {
            cancel = true;
        }
    }
    if cancel {
        if let Some(mut f) = app.cred.take() {
            f.scrub();
        }
        clear_text_state(ctx, "cred_current");
        clear_text_state(ctx, "cred_new");
        clear_text_state(ctx, "cred_confirm");
    } else if submit {
        app.cred_submit();
    }
}

fn pgp_settings(app: &mut App, ctx: &egui::Context) {
    use crate::pgpcard::{UIF_OFF, UIF_ON, touch_label};
    let busy = app.busy();
    let mut save_touch = false;
    let mut save_url = false;
    let mut close = false;
    {
        let Some(d) = app.pgp.as_mut() else { return };
        let m = Modal::new(Id::unique("pgp_settings")).frame(modal_frame()).show(ctx, |ui| {
            ui.set_width(470.0);
            ui.label(RichText::new("OpenPGP settings").size(19.0).strong());
            ui.add_space(4.0);
            ui.label(small_dim("Both changes need the admin PIN."));
            ui.add_space(8.0);
            ui.label(RichText::new("Touch policy").strong());
            ui.label(small_dim("Require a press of the key's button before it signs, decrypts or logs you in."));
            let names = ["Signing", "Decrypting", "Logging in (SSH)"];
            for (i, name) in names.iter().enumerate() {
                let current = d.loaded.as_ref().and_then(|l| l.touch[i]);
                let editable = crate::pgpcard::PgpSettings::touch_editable(current);
                ui.horizontal(|ui| {
                    ui.label(dim(name));
                    if editable {
                        egui::ComboBox::from_id_salt(("pgp_touch", i))
                            .selected_text(touch_label(Some(d.touch[i])))
                            .show_ui(ui, |ui| {
                                for m in [UIF_OFF, UIF_ON] {
                                    ui.selectable_value(&mut d.touch[i], m, touch_label(Some(m)));
                                }
                            });
                    } else {
                        ui.label(touch_label(current));
                    }
                });
            }
            ui.add_space(10.0);
            ui.label(RichText::new("Public key address").strong());
            ui.label(small_dim("Where your public key can be downloaded. A new computer can then fetch it straight from the card."));
            ui.add(
                TextEdit::singleline(&mut d.url)
                    .id(Id::unique("pgp_url"))
                    .hint_text("https://example.com/my-key.asc")
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(10.0);
            ui.label(dim("Admin PIN"));
            ui.add(
                TextEdit::singleline(&mut *d.admin)
                    .id(Id::unique("pgp_admin"))
                    .password(true)
                    .desired_width(f32::INFINITY),
            );
            if let Some(e) = &d.error {
                ui.add_space(6.0);
                ui.colored_label(BAD, e);
            }
            if let Some(i) = &d.info {
                ui.add_space(6.0);
                ui.colored_label(GOOD, i);
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let ready = !d.admin.is_empty() && d.loaded.is_some() && !busy;
                if ui.add_enabled(ready, primary_button("Save touch policy")).clicked() {
                    save_touch = true;
                }
                if ui.add_enabled(ready, egui::Button::new("Save address")).clicked() {
                    save_url = true;
                }
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        });
        if m.should_close() {
            close = true;
        }
    }
    if close {
        if let Some(mut d) = app.pgp.take() {
            zeroize::Zeroize::zeroize(&mut d.admin);
        }
        clear_text_state(ctx, "pgp_admin");
        clear_text_state(ctx, "pgp_url");
    } else if save_touch {
        app.pgp_save_touch();
    } else if save_url {
        app.pgp_save_url();
    }
}

fn pgp_keys(app: &mut App, ctx: &egui::Context) {
    use crate::app::KeyMode;
    let busy = app.busy();
    let ctx2 = ctx.clone();
    let mut go = false;
    let mut close = false;
    let mut copy: Option<String> = None;
    let mut save: Option<String> = None;
    {
        let Some(d) = app.pgp_keys.as_mut() else { return };
        let m = Modal::new(Id::unique("pgp_keys")).frame(modal_frame()).show(ctx, |ui| {
            ui.set_width(520.0);
            if let Some(res) = &d.result {
                ui.label(RichText::new("Your public key").size(19.0).strong());
                ui.add_space(4.0);
                ui.label(small_dim("Fingerprint"));
                ui.label(RichText::new(&res.fingerprint).monospace());
                ui.add_space(6.0);
                ui.label(small_dim("Save this somewhere safe. It is the public half only, so it is fine to share. Without it a new computer can't use the card until you export it again."));
                ui.add_space(6.0);
                let mut shown = res.armored.clone();
                egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut shown)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY)
                            .desired_rows(8),
                    );
                });
                if let Some(s) = &d.saved {
                    ui.colored_label(GOOD, s);
                }
                if let Some(e) = &d.error {
                    ui.colored_label(BAD, e);
                }
                ui.add_space(8.0);
                ui.label(small_dim("Next: run `gpg --import` on that file, then `gpg --card-status`. The gpg help section lists the rest."));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(primary_button("Save to a file...")).clicked() {
                        save = Some(res.armored.clone());
                    }
                    if ui.button("Copy").clicked() {
                        copy = Some(res.armored.clone());
                    }
                    if ui.button("Done").clicked() {
                        close = true;
                    }
                });
                return;
            }
            let gen_mode = d.mode == KeyMode::Generate;
            ui.label(
                RichText::new(if gen_mode { "Make keys on the card" } else { "Export the public key" })
                    .size(19.0)
                    .strong(),
            );
            ui.add_space(4.0);
            if gen_mode {
                ui.label(small_dim("Creates a signing key, an encryption key and a login key (Ed25519 and Curve25519) inside the card. The private keys never leave it."));
            } else {
                ui.label(small_dim("Rebuilds the public key file from what is on the card. The card signs it, so it asks for your user PIN, and for a touch if you set a touch policy for signing."));
            }
            ui.add_space(8.0);
            ui.label(dim("Name"));
            ui.add(TextEdit::singleline(&mut d.name).hint_text("Your Name").desired_width(f32::INFINITY));
            ui.label(dim("Email (optional)"));
            ui.add(TextEdit::singleline(&mut d.email).hint_text("you@example.com").desired_width(f32::INFINITY));
            if gen_mode {
                ui.label(dim("Admin PIN"));
                ui.add(
                    TextEdit::singleline(&mut *d.admin)
                        .id(Id::unique("pgpk_admin"))
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
            }
            ui.label(dim("User PIN"));
            ui.add(
                TextEdit::singleline(&mut *d.user)
                    .id(Id::unique("pgpk_user"))
                    .password(true)
                    .desired_width(f32::INFINITY),
            );
            if gen_mode && d.has_keys {
                ui.add_space(6.0);
                ui.checkbox(&mut d.replace_ack, "This card already has keys. Replace them for good.");
            }
            if let Some(e) = &d.error {
                ui.add_space(6.0);
                ui.colored_label(BAD, e);
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let ready = !d.name.trim().is_empty()
                    && !d.user.is_empty()
                    && (!gen_mode || !d.admin.is_empty())
                    && (!gen_mode || !d.has_keys || d.replace_ack)
                    && !busy;
                let label = if gen_mode { "Make keys" } else { "Export" };
                if ui.add_enabled(ready, primary_button(label)).clicked() {
                    go = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if m.should_close() {
            close = true;
        }
    }
    if let Some(text) = copy {
        ctx2.copy_text(text);
        app.toast("Copied the public key", Tone::Good);
    }
    if let Some(text) = save {
        match crate::filedlg::pick_save("public-key.asc") {
            Ok(Some(path)) => match std::fs::write(&path, text) {
                Ok(()) => {
                    if let Some(d) = app.pgp_keys.as_mut() {
                        d.saved = Some(format!("Saved to {}", path.display()));
                        d.error = None;
                    }
                }
                Err(e) => {
                    if let Some(d) = app.pgp_keys.as_mut() {
                        d.error = Some(format!("Could not save: {e}"));
                    }
                }
            },
            Ok(None) => {}
            Err(e) => {
                if let Some(d) = app.pgp_keys.as_mut() {
                    d.error = Some(e);
                }
            }
        }
    }
    if close {
        if let Some(mut d) = app.pgp_keys.take() {
            zeroize::Zeroize::zeroize(&mut d.admin);
            zeroize::Zeroize::zeroize(&mut d.user);
        }
        clear_text_state(ctx, "pgpk_admin");
        clear_text_state(ctx, "pgpk_user");
    } else if go {
        app.pgp_keys_submit();
    }
}
