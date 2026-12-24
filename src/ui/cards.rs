// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use eframe::egui::{self, RichText};

use super::theme::*;
use super::widgets::*;
use crate::app::{App, CredForm};
use crate::cardpin::CredKind;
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
        ui.horizontal_wrapped(|ui| {
            cred_button(app, ui, up, CredKind::PivPin, "Change PIN");
            cred_button(app, ui, up, CredKind::PivPuk, "Change PUK");
            cred_button(app, ui, up, CredKind::PivUnblock, "Unblock PIN");
        });
        ui.add_space(4.0);
        ui.label(small_dim(
            "The PIV PIN is its own thing: it is not your FIDO PIN or your OpenPGP PINs. The PUK is the spare key that unblocks a locked PIN, and it starts out as a public default too, so change both.",
        ));
        ui.add_space(6.0);
        ui.label(small_dim("See certificates and slots:"));
        command(app, ui, "ykman piv info");
    });
    ui.add_space(6.0);
    planned_card(
        ui,
        "PIV management",
        "Certificates and keys for sign-in, SSH and S/MIME.",
        &[
            ("View certificates", "List slots 9a, 9c, 9d and 9e with their certificates"),
            ("Generate key", "Make a key in a slot and a self-signed certificate"),
            ("Import certificate", "Load an existing certificate into a slot"),
            ("Change PIN", "The PIN is still the factory default"),
            ("Change PUK", "Unblocks the PIN"),
            ("Management key", "Needed to write keys and certificates"),
        ],
    );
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
        ui.horizontal_wrapped(|ui| {
            cred_button(app, ui, up, CredKind::PgpUser, "Change user PIN");
            cred_button(app, ui, up, CredKind::PgpAdmin, "Change admin PIN");
            cred_button(app, ui, up, CredKind::PgpSetResetCode, "Set reset code");
            cred_button(app, ui, up, CredKind::PgpUnblockWithAdmin, "Unblock with admin PIN");
            cred_button(app, ui, up, CredKind::PgpUnblockWithResetCode, "Unblock with reset code");
        });
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(up && !app.busy(), egui::Button::new("Touch policy and key address...")).clicked() {
                app.pgp_open();
            }
            let has_keys = snap.pgp.as_ref().map(|p| p.keys_present > 0).unwrap_or(false);
            if ui.add_enabled(up && !app.busy(), egui::Button::new("Make keys on the card...")).clicked() {
                app.pgp_keys = Some(crate::app::PgpKeyDialog::new(crate::app::KeyMode::Generate, has_keys));
            }
            if ui
                .add_enabled(up && !app.busy() && has_keys, egui::Button::new("Export public key..."))
                .clicked()
            {
                app.pgp_keys = Some(crate::app::PgpKeyDialog::new(crate::app::KeyMode::Export, has_keys));
            }
        });
        ui.add_space(4.0);
        ui.label(small_dim(
            "A reset code of 0 tries just means none is set yet. It is optional: the admin PIN can unblock the user PIN too.",
        ));
        ui.add_space(6.0);
        ui.label(small_dim("See the card from gpg:"));
        command(app, ui, "gpg --card-status");
    });
    ui.add_space(6.0);
    gpg_guide(app, ui);
    ui.add_space(6.0);
    planned_card(
        ui,
        "More OpenPGP in the app",
        "Not built yet. The gpg help above covers each of these.",
        &[
            ("RSA and other curves", "Making or exporting keys other than Ed25519 and Curve25519"),
            ("Import a key", "Move an existing private key onto the card"),
        ],
    );
    ui.add_space(10.0);
    card_titled(ui, "Yubico OTP", None, |ui| {
        kv_row(ui, "Applet", |ui| match (up, snap.applets.otp) {
            (false, _) => chip(ui, "unknown", Tone::Muted),
            (_, Some(true)) => chip(ui, "enabled", Tone::Good),
            _ => chip(ui, "off", Tone::Muted),
        });
        command(app, ui, "ykman otp info");
    });
    ui.add_space(6.0);
    planned_card(
        ui,
        "Yubico OTP slots",
        "The two slots behind the key's button.",
        &[
            ("Show slots", "Which of slot 1 and slot 2 are programmed"),
            ("Yubico OTP", "Program a slot for a Yubico OTP validation server"),
            ("Static password", "Type a fixed string on a long press"),
            ("Challenge-response", "HMAC-SHA1 for tools like KeePassXC and LUKS"),
            ("Delete a slot", "Clear slot 1 or 2"),
        ],
    );
}

fn cred_button(app: &mut App, ui: &mut egui::Ui, up: bool, kind: CredKind, label: &str) {
    if ui
        .add_enabled(up && !app.busy(), egui::Button::new(label))
        .clicked()
    {
        app.cred = Some(CredForm::new(kind));
    }
}

fn step(ui: &mut egui::Ui, text: &str) {
    ui.label(small_dim(text));
}

fn gpg_guide(app: &mut App, ui: &mut egui::Ui) {
    card_titled(
        ui,
        "gpg help",
        Some("Plain-English steps for using this key with gpg. Click Copy, then paste into a terminal."),
        |ui| {
            egui::CollapsingHeader::new("What lives where").show(ui, |ui| {
                step(ui, "The card holds your private keys and never lets them out. gpg keeps the public half in a keyring on your computer. You only need to publish the public half if other people have to check your signatures or encrypt to you.");
                step(ui, "You will see three PINs: the user PIN (signing, decrypting, logging in), the admin PIN (changing settings, making keys) and an optional reset code.");
            });
            egui::CollapsingHeader::new("1. Check gpg can see the card").show(ui, |ui| {
                command(app, ui, "gpg --card-status");
                step(ui, "If it says no card was found, run this and try again:");
                command(app, ui, "gpgconf --kill scdaemon");
                step(ui, "If ykman or this app stops working after gpg runs, gpg is holding the reader. The RS-Key linux guide has the one-line scdaemon setting that fixes it.");
            });
            egui::CollapsingHeader::new("2. Make your keys on the card").show(ui, |ui| {
                step(ui, "Change the admin PIN first (button above). Then:");
                command(app, ui, "gpg --card-edit");
                step(ui, "At the gpg/card> prompt type these one at a time:");
                command(app, ui, "admin");
                command(app, ui, "generate");
                step(ui, "Say No when it offers an off-card backup of the encryption key, unless you want a copy outside the key. Then give your name and email. RSA keys take a while to generate on the card; that is normal.");
            });
            egui::CollapsingHeader::new("3. Share or back up the public key").show(ui, |ui| {
                step(ui, "Replace YOU@EXAMPLE.COM with the email you used:");
                command(app, ui, "gpg --armor --export YOU@EXAMPLE.COM > public-key.asc");
                step(ui, "Keep that file somewhere safe: without the public half, gpg on a new computer can't use the card. Uploading it to a keyserver is optional and only for other people's benefit.");
            });
            egui::CollapsingHeader::new("4. Use the key on a new computer").show(ui, |ui| {
                step(ui, "Import the public key file, then tell gpg about the card:");
                command(app, ui, "gpg --import public-key.asc");
                command(app, ui, "gpg --card-status");
                step(ui, "Or store a web address for the public key on the card once (gpg --card-edit, admin, url), and on any new computer run gpg --card-edit then fetch.");
            });
            egui::CollapsingHeader::new("5. Sign git commits").show(ui, |ui| {
                step(ui, "Find your key id with gpg --list-secret-keys --keyid-format long, then:");
                command(app, ui, "git config --global user.signingkey YOUR_KEY_ID");
                command(app, ui, "git config --global commit.gpgsign true");
                step(ui, "Every commit then asks for the user PIN and, if you set a touch policy, a press of the button.");
            });
            egui::CollapsingHeader::new("6. Log in over SSH with it").show(ui, |ui| {
                command(app, ui, "gpg --export-ssh-key YOU@EXAMPLE.COM");
                step(ui, "Put that line in ~/.ssh/authorized_keys on the server. The RS-Key ssh guide covers pointing ssh at gpg-agent.");
            });
        },
    );
}
