// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use eframe::egui::{self, Frame, Id, Margin, Modal, RichText, Stroke, TextEdit};

use super::theme::*;
use super::widgets::*;
use crate::app::{Action, AddForm, AddMode, App, Confirm, ExportPhase, ExportState, ImportRow, ImportState};
use crate::oath::{self, Algo, Kind, Slot};
use crate::migration;
use crate::otpauth::{self, Draft};
use crate::worker::{OathRow, now_unix};

fn matches(r: &OathRow, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    r.account.full_name().to_lowercase().contains(&needle.to_lowercase())
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    page_title(
        ui,
        "Authenticator codes",
        "One-time codes (TOTP and HOTP) computed on the key. The secrets never leave it.",
    );
    if let Some(e) = app.oath.error.clone() {
        card(ui, |ui| {
            ui.colored_label(BAD, &e);
            if ui.button("Try again").clicked() {
                app.load_oath();
            }
        });
        return;
    }
    let Some(data) = app.oath.data.clone() else {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(dim("Reading accounts..."));
        });
        return;
    };
    if data.locked {
        card(ui, |ui| {
            ui.label(RichText::new("The OATH applet has an access code").size(17.0).strong());
            ui.label(dim(
                "An access code protects the account list, so the key will not show or compute anything until it is given. This app does not handle access codes. Use ykman oath access to change or remove it, then press F5.",
            ));
        });
        return;
    }
    let ctx = ui.ctx().clone();
    card(ui, |ui| {
        ui.horizontal(|ui| {
            chip(
                ui,
                &format!("{} account{}", data.rows.len(), if data.rows.len() == 1 { "" } else { "s" }),
                Tone::Info,
            );
            let r = ui.add(
                TextEdit::singleline(&mut app.oath.filter)
                    .hint_text("Filter accounts (Ctrl+F)")
                    .desired_width(220.0),
            );
            if app.focus_search {
                r.request_focus();
                app.focus_search = false;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!app.busy(), primary_button("Add account"))
                    .clicked()
                {
                    app.oath.add = Some(AddForm::new());
                }
                if ui
                    .add_enabled(!app.busy() && !data.rows.is_empty(), egui::Button::new("Export..."))
                    .clicked()
                {
                    app.oath.export = Some(ExportState::new());
                }
            });
        });
    });
    ui.add_space(8.0);
    let mut rows: Vec<&OathRow> = data
        .rows
        .iter()
        .filter(|r| matches(r, &app.oath.filter))
        .collect();
    rows.sort_by_key(|r| r.account.full_name().to_lowercase());
    if rows.is_empty() {
        card(ui, |ui| {
            ui.label(dim(if data.rows.is_empty() {
                "No accounts yet. Add one with an otpauth:// link or a secret."
            } else {
                "Nothing matches that filter."
            }));
        });
        return;
    }
    let now = now_unix();
    let mut generate: Option<(Vec<u8>, Kind, u32, bool, String)> = None;
    let mut delete: Option<(Vec<u8>, String)> = None;
    let mut copy: Option<(String, String)> = None;
    for r in rows {
        let a = &r.account;
        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0, STROKE))
            .corner_radius(12)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let title = a.issuer.clone().unwrap_or_else(|| a.label.clone());
                    avatar(ui, &title, seed_of(&a.full_name()));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&title).strong().size(15.5));
                        if a.issuer.is_some() {
                            ui.label(small_dim(&a.label));
                        }
                        ui.horizontal_wrapped(|ui| {
                            if a.kind == Kind::Hotp {
                                chip(ui, "HOTP", Tone::Info);
                            } else if a.period != 30 {
                                chip(ui, &format!("{} s", a.period), Tone::Muted);
                            }
                            if a.algo != Algo::Sha1 {
                                chip(ui, a.algo.label(), Tone::Muted);
                            }
                            if a.touch {
                                chip(ui, "touch required", Tone::Warn);
                            }
                        });
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.menu_button("...", |ui| {
                            if ui.button("Delete account...").clicked() {
                                delete = Some((a.raw_name.clone(), a.display()));
                                ui.close();
                            }
                        });
                        let revealed = app.oath.revealed.get(&a.raw_name);
                        match (r.slot, revealed) {
                            (_, Some(rv)) => {
                                code_cell(ui, &rv.text, a, rv.valid_until, now, &mut copy);
                            }
                            (Slot::Code { digits, truncated }, None) => {
                                let text = oath::render_code(truncated, digits);
                                let until = {
                                    let p = u64::from(a.period.max(1));
                                    Some((data.at_unix / p + 1) * p)
                                };
                                code_cell(ui, &text, a, until, now, &mut copy);
                            }
                            (Slot::NeedsTouch { .. }, None) => {
                                if ui
                                    .add_enabled(!app.busy(), egui::Button::new("Touch to reveal"))
                                    .clicked()
                                {
                                    generate = Some((
                                        a.raw_name.clone(),
                                        a.kind,
                                        a.period,
                                        true,
                                        a.display(),
                                    ));
                                }
                            }
                            (Slot::NeedsClick { .. }, None) => {
                                if ui
                                    .add_enabled(!app.busy(), egui::Button::new("Generate"))
                                    .clicked()
                                {
                                    generate = Some((
                                        a.raw_name.clone(),
                                        a.kind,
                                        a.period,
                                        a.touch,
                                        a.display(),
                                    ));
                                }
                            }
                            (Slot::Unavailable, None) => {
                                chip(ui, "no code", Tone::Muted);
                            }
                        }
                    });
                });
            });
        ui.add_space(6.0);
    }
    if let Some((text, name)) = copy {
        app.copy(&ctx, &text, &format!("Code for {name}"));
    }
    if let Some((raw_name, kind, period, touch, display)) = generate {
        if kind == Kind::Hotp {
            app.ask(Confirm {
                title: "Generate a counter-based code?".into(),
                lines: vec![("Account".into(), display)],
                warning: Some(
                    "A counter-based (HOTP) code moves the counter on the key forward by one each time. If you do not use this code, the key and the website can fall out of step."
                        .into(),
                ),
                confirm_label: "Generate code".into(),
                danger: false,
                action: Some(Action::OathGenerate {
                    raw_name,
                    kind,
                    period,
                    touch,
                }),
            });
        } else {
            app.run_action(Action::OathGenerate {
                raw_name,
                kind,
                period,
                touch,
            });
        }
    }
    if let Some((raw_name, display)) = delete {
        app.ask(Confirm {
            title: "Delete this account?".into(),
            lines: vec![("Account".into(), display.clone())],
            warning: Some(
                "The secret is erased from the key and cannot be read back. Make sure you can still sign in to that service some other way, or you will be locked out."
                    .into(),
            ),
            confirm_label: "Delete account".into(),
            danger: true,
            action: Some(Action::OathDelete {
                raw_name,
                summary: display,
            }),
        });
    }
}

fn code_cell(
    ui: &mut egui::Ui,
    text: &str,
    a: &oath::Account,
    valid_until: Option<u64>,
    now: u64,
    copy: &mut Option<(String, String)>,
) {
    if ui.button("Copy").clicked() {
        *copy = Some((text.to_string(), a.display()));
    }
    let expired = valid_until.is_some_and(|v| now >= v);
    let color = if expired { DIM } else { TEXT };
    ui.label(
        RichText::new(group_digits(text))
            .monospace()
            .size(24.0)
            .strong()
            .color(color),
    );
    if let Some(v) = valid_until
        && a.kind == Kind::Totp
    {
        let left = v.saturating_sub(now);
        let period = u64::from(a.period.max(1));
        let tone = if left <= 5 { Tone::Warn } else { Tone::Info };
        ring(ui, left as f32 / period as f32, &left.to_string(), tone);
    }
}

pub fn build_draft(f: &AddForm) -> Result<Draft, String> {
    match f.mode {
        AddMode::Uri => {
            let mut d = otpauth::parse_uri(&f.uri)?;
            d.touch = f.touch;
            Ok(d)
        }
        AddMode::Migrate => Err("Use Review to read the export link.".into()),
        AddMode::Manual => {
            let mut d = Draft::blank();
            d.kind = f.kind;
            d.issuer = f.issuer.trim().to_string();
            d.name = f.name.trim().to_string();
            d.secret = otpauth::decode_base32(&f.secret)?;
            d.algo = f.algo;
            d.digits = f.digits;
            d.period = f.period.max(1);
            d.counter = f.counter;
            d.touch = f.touch;
            Ok(d)
        }
    }
}

enum ScanSource {
    Pick,
    Path(std::path::PathBuf),
    Bytes(std::sync::Arc<[u8]>),
}

fn start_scan(f: &mut AddForm, ctx: &egui::Context, source: ScanSource) {
    let (tx, rx) = std::sync::mpsc::channel();
    let ctx = ctx.clone();
    f.scan = Some(rx);
    f.error = None;
    f.notice = None;
    std::thread::spawn(move || {
        let result = match source {
            ScanSource::Pick => match crate::qrscan::pick_file() {
                Ok(Some(p)) => crate::qrscan::scan_file(&p),
                Ok(None) => Ok(Vec::new()),
                Err(e) => Err(e),
            },
            ScanSource::Path(p) => crate::qrscan::scan_file(&p),
            ScanSource::Bytes(b) => crate::qrscan::scan_bytes(&b),
        };
        let _ = tx.send(result);
        ctx.request_repaint();
    });
}

fn apply_scan(f: &mut AddForm, codes: Vec<zeroize::Zeroizing<String>>) {
    if codes.is_empty() {
        return;
    }
    let mut migration = 0;
    let mut duplicate = 0;
    let mut plain = 0;
    for c in &codes {
        if c.starts_with("otpauth-migration://") {
            if f.migration.split_whitespace().any(|t| t == c.as_str()) {
                duplicate += 1;
                continue;
            }
            if !f.migration.is_empty() && !f.migration.ends_with('\n') {
                f.migration.push('\n');
            }
            f.migration.push_str(c);
            migration += 1;
        } else if c.starts_with("otpauth://") {
            f.uri = c.clone();
            plain += 1;
        }
    }
    if migration > 0 || duplicate > 0 {
        f.mode = AddMode::Migrate;
        f.error = None;
        let mut note = if migration == 0 {
            "That code was already loaded.".to_string()
        } else {
            String::new()
        };
        if let Some(s) = migration::batch_summary(&f.migration) {
            if s.missing() > 0 {
                note.push_str(&format!(
                    "Loaded {} of {} QR codes ({} accounts). Google splits an export across several codes: load the other {} before you press Review.",
                    s.loaded, s.expected, s.accounts, s.missing()
                ));
            } else {
                note.push_str(&format!("Loaded all {} QR code(s): {} accounts. Press Review.", s.loaded, s.accounts));
            }
        }
        f.notice = Some(note);
    } else if plain > 0 {
        f.mode = AddMode::Uri;
        f.notice = Some("Read the QR code. Press Review.".into());
    } else {
        f.error = Some("That QR code isn't an authenticator link (otpauth:// or otpauth-migration://).".into());
    }
}

pub fn add_dialog(app: &mut App, ctx: &egui::Context) {
    let busy = app.busy();
    let existing: Vec<Vec<u8>> = app
        .oath
        .data
        .as_ref()
        .map(|d| d.rows.iter().map(|r| r.account.raw_name.clone()).collect())
        .unwrap_or_default();
    let count = existing.len();
    let mut review: Option<Draft> = None;
    let mut import_items: Option<Vec<migration::MigrationItem>> = None;
    let mut missing_codes = 0usize;
    let mut cancel = false;
    {
        let Some(f) = app.oath.add.as_mut() else { return };
        if let Some(rx) = &f.scan {
            match rx.try_recv() {
                Ok(Ok(codes)) => {
                    f.scan = None;
                    apply_scan(f, codes);
                }
                Ok(Err(e)) => {
                    f.scan = None;
                    f.error = Some(e);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => f.scan = None,
            }
        }
        if f.scan.is_none() {
            let dropped = ctx.input(|i| i.raw.dropped_files.clone());
            if let Some(file) = dropped.into_iter().next() {
                let path = file.path();
                if !path.as_os_str().is_empty() {
                    start_scan(f, ctx, ScanSource::Path(path.to_path_buf()));
                } else if let Ok(b) = file.bytes() {
                    start_scan(f, ctx, ScanSource::Bytes(std::sync::Arc::from(b)));
                }
            }
        }
        let m = Modal::new(Id::unique("oath_add"))
            .frame(
                Frame::new()
                    .fill(CARD)
                    .stroke(Stroke::new(1.0, STROKE))
                    .corner_radius(14)
                    .inner_margin(Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.set_width(460.0);
                ui.label(RichText::new("Add an account").size(19.0).strong());
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut f.mode, AddMode::Uri, "Paste an otpauth:// link");
                    ui.selectable_value(&mut f.mode, AddMode::Manual, "Enter details");
                    ui.selectable_value(&mut f.mode, AddMode::Migrate, "Google Authenticator export");
                });
                ui.add_space(6.0);
                match f.mode {
                    AddMode::Uri => {
                        ui.label(dim(
                            "Paste the link the site gives you (the text behind the QR code).",
                        ));
                        ui.add(
                            TextEdit::singleline(&mut *f.uri)
                                .id(Id::unique("oath_uri"))
                                .hint_text("otpauth://totp/Issuer:name?secret=...")
                                .desired_width(f32::INFINITY),
                        );
                    }
                    AddMode::Migrate => {
                        ui.label(dim(
                            "In Google Authenticator choose Transfer accounts, then Export accounts. Photograph or screenshot each QR code and load the picture below, or paste the otpauth-migration:// text here.",
                        ));
                        ui.add(
                            TextEdit::multiline(&mut *f.migration)
                                .id(Id::unique("oath_migration"))
                                .hint_text("otpauth-migration://offline?data=...")
                                .desired_rows(4)
                                .desired_width(f32::INFINITY),
                        );
                    }
                    AddMode::Manual => {
                        egui::Grid::new("add_grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                            ui.label(dim("Issuer"));
                            ui.add(TextEdit::singleline(&mut f.issuer).hint_text("GitHub").desired_width(280.0));
                            ui.end_row();
                            ui.label(dim("Account name"));
                            ui.add(TextEdit::singleline(&mut f.name).hint_text("me@example.com").desired_width(280.0));
                            ui.end_row();
                            ui.label(dim("Secret (base32)"));
                            ui.add(
                                TextEdit::singleline(&mut *f.secret)
                                    .id(Id::unique("oath_secret"))
                                    .password(!f.show_secret)
                                    .hint_text("JBSWY3DPEHPK3PXP")
                                    .desired_width(280.0),
                            );
                            ui.end_row();
                            ui.label(dim("Type"));
                            ui.horizontal(|ui| {
                                ui.selectable_value(&mut f.kind, Kind::Totp, "Time-based (TOTP)");
                                ui.selectable_value(&mut f.kind, Kind::Hotp, "Counter-based (HOTP)");
                            });
                            ui.end_row();
                            ui.label(dim("Algorithm"));
                            egui::ComboBox::from_id_salt("algo")
                                .selected_text(f.algo.label())
                                .show_ui(ui, |ui| {
                                    for a in [Algo::Sha1, Algo::Sha256, Algo::Sha512] {
                                        ui.selectable_value(&mut f.algo, a, a.label());
                                    }
                                });
                            ui.end_row();
                            ui.label(dim("Digits"));
                            egui::ComboBox::from_id_salt("digits")
                                .selected_text(f.digits.to_string())
                                .show_ui(ui, |ui| {
                                    for d in [6u8, 7, 8] {
                                        ui.selectable_value(&mut f.digits, d, d.to_string());
                                    }
                                });
                            ui.end_row();
                            if f.kind == Kind::Totp {
                                ui.label(dim("Period (seconds)"));
                                ui.add(egui::DragValue::new(&mut f.period).range(1..=3600));
                            } else {
                                ui.label(dim("Starting counter"));
                                ui.add(egui::DragValue::new(&mut f.counter).range(0..=u32::MAX));
                            }
                            ui.end_row();
                        });
                    }
                }
                if f.mode != AddMode::Manual {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(f.scan.is_none(), egui::Button::new("Read a QR image..."))
                            .clicked()
                        {
                            start_scan(f, ctx, ScanSource::Pick);
                        }
                        if f.scan.is_some() {
                            ui.spinner();
                        } else {
                            ui.label(dim("or drop a screenshot onto this window"));
                        }
                    });
                    if let Some(n) = &f.notice {
                        ui.colored_label(GOOD, n);
                    }
                }
                ui.add_space(6.0);
                ui.checkbox(&mut f.touch, "Require a touch every time the code is shown");
                if f.mode == AddMode::Manual {
                    ui.checkbox(&mut f.show_secret, "Show the secret while typing");
                }
                if let Some(e) = &f.error {
                    ui.add_space(4.0);
                    ui.colored_label(BAD, e);
                }
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.add_enabled(!busy, primary_button("Review...")).clicked() {
                        if f.mode == AddMode::Migrate {
                            let summary = migration::batch_summary(&f.migration);
                            missing_codes = summary.as_ref().map(|s| s.missing()).unwrap_or(0);
                            match migration::parse_links(&f.migration) {
                                Ok(items) => import_items = Some(items),
                                Err(e) => f.error = Some(e),
                            }
                        } else {
                        match build_draft(f) {
                            Ok(d) => match oath::validate_draft(&d) {
                                Ok(_) => {
                                    f.error = None;
                                    review = Some(d);
                                }
                                Err(e) => f.error = Some(e),
                            },
                            Err(e) => f.error = Some(e),
                        }
                        }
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
        if let Some(mut f) = app.oath.add.take() {
            f.scrub();
        }
        super::dialogs::clear_text_state(ctx, "oath_uri");
        super::dialogs::clear_text_state(ctx, "oath_secret");
        super::dialogs::clear_text_state(ctx, "oath_migration");
    } else if let Some(items) = import_items {
        if let Some(mut f) = app.oath.add.take() {
            f.scrub();
        }
        super::dialogs::clear_text_state(ctx, "oath_migration");
        let rows = items
            .into_iter()
            .map(|it| {
                let name = oath::encode_name(it.draft.issuer.trim(), it.draft.name.trim(), it.draft.kind, it.draft.period);
                let replaces = existing.iter().any(|n| n.as_slice() == name.as_bytes());
                let valid = it.skip.is_none() && oath::validate_draft(&it.draft).is_ok();
                ImportRow { draft: it.draft, skip: it.skip, selected: valid, replaces, fixable: false }
            })
            .collect();
        app.oath.import = Some(ImportState { rows, touch_all: false, missing_codes });
    } else if let Some(d) = review {
        let name = oath::validate_draft(&d).unwrap_or_default();
        let replaces = existing.iter().any(|n| n.as_slice() == name.as_bytes());
        let full = !replaces && count >= 255;
        let mut lines = vec![
            ("Name".into(), name),
            (
                "Type".into(),
                match d.kind {
                    Kind::Totp => format!("time-based, {} s", d.period),
                    Kind::Hotp => format!("counter-based, starting at {}", d.counter),
                },
            ),
            ("Algorithm".into(), d.algo.label().into()),
            ("Digits".into(), d.digits.to_string()),
        ];
        lines.push((
            "Touch".into(),
            if d.touch { "required each time".into() } else { "not required".into() },
        ));
        if full {
            if let Some(f) = app.oath.add.as_mut() {
                f.error = Some("The key already holds 255 accounts. Delete one first.".into());
            }
            return;
        }
        app.ask(Confirm {
            title: if replaces {
                "Replace this account?".into()
            } else {
                "Store this account on the key?".into()
            },
            lines,
            warning: Some(if replaces {
                "An account with this exact name already exists. Saving overwrites its secret. The key cannot read secrets back, so keep your own copy of the otpauth link.".into()
            } else {
                "The secret is stored on the key and can never be read back out. Keep your own copy of the otpauth link or QR code somewhere safe.".into()
            }),
            confirm_label: if replaces { "Replace account".into() } else { "Store account".into() },
            danger: replaces,
            action: Some(Action::OathPut(Box::new(d))),
        });
    }
}


pub fn import_dialog(app: &mut App, ctx: &egui::Context) {
    let busy = app.busy();
    let existing: Vec<Vec<u8>> = app
        .oath
        .data
        .as_ref()
        .map(|d| d.rows.iter().map(|r| r.account.raw_name.clone()).collect())
        .unwrap_or_default();
    let count = app.oath.data.as_ref().map(|d| d.rows.len()).unwrap_or(0);
    let mut cancel = false;
    let mut go = false;
    {
        let Some(st) = app.oath.import.as_mut() else { return };
        let picked = st.rows.iter().filter(|r| r.selected).count();
        let new_ones = st.rows.iter().filter(|r| r.selected && !r.replaces).count();
        let over = count + new_ones > 255;
        let m = Modal::new(Id::unique("oath_import"))
            .frame(
                Frame::new()
                    .fill(CARD)
                    .stroke(Stroke::new(1.0, STROKE))
                    .corner_radius(14)
                    .inner_margin(Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.set_width(520.0);
                ui.label(RichText::new("Import from Google Authenticator").size(19.0).strong());
                ui.add_space(4.0);
                let found = format!("Found {} accounts. Tick the ones to copy to the key.", st.rows.len());
                ui.label(dim(&found));
                ui.label(dim("Edit the issuer or name to rename an account before it is stored."));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.small_button("All").clicked() {
                        for r in st.rows.iter_mut().filter(|r| r.skip.is_none()) {
                            r.selected = true;
                        }
                    }
                    if ui.small_button("None").clicked() {
                        for r in st.rows.iter_mut() {
                            r.selected = false;
                        }
                    }
                });
                egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                    for (i, r) in st.rows.iter_mut().enumerate() {
                        let stored_len =
                            oath::encode_name(r.draft.issuer.trim(), r.draft.name.trim(), r.draft.kind, r.draft.period).len();
                        let problem = r.skip.clone().or_else(|| {
                            if stored_len > oath::NAME_MAX {
                                Some(format!(
                                    "the key stores at most {} bytes of issuer and name together, and this is {stored_len}. Shorten it by {}.",
                                    oath::NAME_MAX,
                                    stored_len - oath::NAME_MAX
                                ))
                            } else {
                                oath::validate_draft(&r.draft).err()
                            }
                        });
                        if problem.is_some() {
                            if r.skip.is_none() {
                                r.fixable = true;
                            }
                            r.selected = false;
                        } else if r.fixable {
                            r.fixable = false;
                            r.selected = true;
                        }
                        ui.horizontal(|ui| {
                            ui.add_enabled(problem.is_none(), egui::Checkbox::without_text(&mut r.selected));
                            ui.add(
                                TextEdit::singleline(&mut r.draft.issuer)
                                    .id_salt(("import_issuer", i))
                                    .hint_text("Issuer")
                                    .desired_width(130.0),
                            );
                            ui.add(
                                TextEdit::singleline(&mut r.draft.name)
                                    .id_salt(("import_name", i))
                                    .hint_text("Account name")
                                    .desired_width(210.0),
                            );
                        });
                        let kind = match r.draft.kind {
                            Kind::Totp => "TOTP",
                            Kind::Hotp => "HOTP",
                        };
                        let detail = format!("    {kind}, {} digits, {}", r.draft.digits, r.draft.algo.label());
                        ui.label(dim(&detail));
                        let stored =
                            oath::encode_name(r.draft.issuer.trim(), r.draft.name.trim(), r.draft.kind, r.draft.period);
                        r.replaces = existing.iter().any(|n| n.as_slice() == stored.as_bytes());
                        if let Some(why) = &problem {
                            ui.colored_label(BAD, format!("    Can't import: {why}"));
                        } else if r.replaces {
                            ui.colored_label(WARN, "    Already on the key. Importing overwrites its secret.");
                        }
                        ui.add_space(4.0);
                    }
                });
                ui.add_space(8.0);
                ui.checkbox(&mut st.touch_all, "Require a touch every time a code is shown");
                if st.missing_codes > 0 {
                    ui.colored_label(
                        WARN,
                        format!(
                            "This export has {} more QR code(s) that you haven't loaded, so some accounts are missing here. Cancel and load them first, or import these now and the rest later.",
                            st.missing_codes
                        ),
                    );
                }
                if over {
                    ui.colored_label(BAD, format!("The key holds 255 accounts and has {count}. Untick some."));
                }
                ui.add_space(6.0);
                ui.label(dim("The secrets are stored on the key and can't be read back out. Keep Google Authenticator until you've checked the codes."));
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy && picked > 0 && !over, primary_button(&format!("Import {picked} accounts")))
                        .clicked()
                    {
                        go = true;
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
        app.oath.import = None;
    } else if go {
        if let Some(st) = app.oath.import.as_mut() {
            let touch = st.touch_all;
            let drafts: Vec<Draft> = st
                .rows
                .iter_mut()
                .filter(|r| r.selected)
                .map(|r| {
                    let mut d = std::mem::replace(&mut r.draft, Draft::blank());
                    d.touch = touch;
                    d
                })
                .collect();
            app.run_action(Action::OathImport(drafts));
        }
    }
}


fn qr_image(data: &str) -> Option<egui::ColorImage> {
    use qrcode::{EcLevel, QrCode};
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M).ok()?;
    let width = code.width();
    let quiet = 4usize;
    let scale = 6usize;
    let side = (width + quiet * 2) * scale;
    let colors = code.to_colors();
    let mut pixels = vec![egui::Color32::WHITE; side * side];
    for y in 0..width {
        for x in 0..width {
            if colors[y * width + x] == qrcode::Color::Dark {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let px = (x + quiet) * scale + dx;
                        let py = (y + quiet) * scale + dy;
                        pixels[py * side + px] = egui::Color32::BLACK;
                    }
                }
            }
        }
    }
    Some(egui::ColorImage::new([side, side], pixels))
}

const EXPORT_IDLE_SECS: u64 = 120;

pub fn export_dialog(app: &mut App, ctx: &egui::Context) {
    let busy = app.busy();
    let mut cancel = false;
    let mut go_export = false;
    let mut go_setpin = false;
    {
        let Some(st) = app.oath.export.as_mut() else { return };
        if st.phase == ExportPhase::Showing {
            if st.shown_at.elapsed().as_secs() >= EXPORT_IDLE_SECS {
                cancel = true;
            }
            if st.textures.len() != st.codes.len() {
                st.textures = st
                    .codes
                    .iter()
                    .enumerate()
                    .filter_map(|(i, c)| {
                        qr_image(c).map(|img| ctx.load_texture(format!("export_qr_{i}"), img, egui::TextureOptions::NEAREST))
                    })
                    .collect();
            }
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
        let m = Modal::new(Id::unique("oath_export"))
            .frame(
                Frame::new()
                    .fill(CARD)
                    .stroke(Stroke::new(1.0, STROKE))
                    .corner_radius(14)
                    .inner_margin(Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.set_width(480.0);
                match st.phase {
                    ExportPhase::Form => {
                        ui.label(RichText::new("Export accounts as QR codes").size(19.0).strong());
                        ui.add_space(6.0);
                        ui.label(dim("This reads every secret off the key and draws it as a Google Authenticator transfer QR code. Anyone who can see or photograph those codes can copy your 2FA, so do it somewhere private."));
                        ui.add_space(6.0);
                        ui.label(dim("You need the OATH PIN (not the FIDO PIN), then one press of the BOOT button for the whole export. The key counts wrong PIN attempts."));
                        ui.add_space(8.0);
                        ui.label(dim("OATH PIN"));
                        let r = ui.add(
                            TextEdit::singleline(&mut *st.pin)
                                .id(Id::unique("export_pin"))
                                .password(true)
                                .desired_width(f32::INFINITY),
                        );
                        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !st.pin.is_empty() && !busy {
                            go_export = true;
                        }
                        if let Some(e) = &st.error {
                            ui.add_space(4.0);
                            ui.colored_label(BAD, e);
                        }
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!busy && !st.pin.is_empty(), primary_button("Export"))
                                .clicked()
                            {
                                go_export = true;
                            }
                            if ui.button("Cancel").clicked() {
                                cancel = true;
                            }
                        });
                    }
                    ExportPhase::SetPin => {
                        ui.label(RichText::new("Set an OATH PIN").size(19.0).strong());
                        ui.add_space(6.0);
                        ui.label(dim("Export is gated by a PIN stored on the key. Choose one now. Setting it asks for one BOOT press. Write it down: the key locks the PIN after too many wrong tries."));
                        ui.add_space(8.0);
                        ui.label(dim("New PIN"));
                        ui.add(TextEdit::singleline(&mut *st.pin).id(Id::unique("export_pin_a")).password(true).desired_width(f32::INFINITY));
                        ui.label(dim("Again"));
                        ui.add(TextEdit::singleline(&mut *st.pin2).id(Id::unique("export_pin_b")).password(true).desired_width(f32::INFINITY));
                        if let Some(e) = &st.error {
                            ui.add_space(4.0);
                            ui.colored_label(BAD, e);
                        }
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!busy && st.pin.len() >= 4, primary_button("Set PIN"))
                                .clicked()
                            {
                                go_setpin = true;
                            }
                            if ui.button("Cancel").clicked() {
                                cancel = true;
                            }
                        });
                    }
                    ExportPhase::Showing => {
                        let left = EXPORT_IDLE_SECS.saturating_sub(st.shown_at.elapsed().as_secs());
                        ui.label(RichText::new("Scan with Google Authenticator").size(19.0).strong());
                        ui.add_space(4.0);
                        let intro = format!(
                            "{} accounts in {} code(s). On the other device choose Import accounts, then scan each code in turn. This window closes itself in {left} s.",
                            st.count,
                            st.codes.len()
                        );
                        ui.label(dim(&intro));
                        ui.add_space(8.0);
                        if st.codes.is_empty() {
                            ui.colored_label(BAD, "Nothing could be exported.");
                        } else if let Some(tex) = st.textures.get(st.index) {
                            ui.vertical_centered(|ui| {
                                ui.image((tex.id(), egui::vec2(300.0, 300.0)));
                                ui.add_space(4.0);
                                ui.label(dim(&format!("Code {} of {}", st.index + 1, st.codes.len())));
                            });
                            ui.horizontal(|ui| {
                                if ui.add_enabled(st.index > 0, egui::Button::new("Previous")).clicked() {
                                    st.index -= 1;
                                }
                                if ui.add_enabled(st.index + 1 < st.codes.len(), egui::Button::new("Next")).clicked() {
                                    st.index += 1;
                                }
                            });
                        } else {
                            ui.colored_label(BAD, "A code was too big to draw.");
                        }
                        if !st.notes.is_empty() {
                            ui.add_space(8.0);
                            for n in &st.notes {
                                ui.colored_label(WARN, n);
                            }
                        }
                        ui.add_space(12.0);
                        if ui.add(primary_button("Done")).clicked() {
                            cancel = true;
                        }
                    }
                }
            });
        if m.should_close() {
            cancel = true;
        }
    }
    if cancel {
        if let Some(mut st) = app.oath.export.take() {
            st.scrub();
        }
        super::dialogs::clear_text_state(ctx, "export_pin");
        super::dialogs::clear_text_state(ctx, "export_pin_a");
        super::dialogs::clear_text_state(ctx, "export_pin_b");
    } else if go_export {
        app.export_start();
    } else if go_setpin {
        app.export_set_pin();
    }
}

#[cfg(test)]
mod qr_tests {
    use super::qr_image;

    #[test]
    fn rendered_qr_decodes_with_zbar() {
        let Ok(out) = std::env::var("RSK_QR_PPM") else { return };
        let text = "otpauth-migration://offline?data=CjEKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhFhbGljZUBleGFtcGxlLmNvbRoHRXhhbXBsZSABKAEwAg%3D%3D";
        let img = qr_image(text).unwrap();
        let [w, h] = img.resolution();
        let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
        for p in img.pixels() {
            ppm.extend_from_slice(&[p.r(), p.g(), p.b()]);
        }
        std::fs::write(out, ppm).unwrap();
    }
}
