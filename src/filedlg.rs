// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::path::PathBuf;
use std::process::Command;

fn run(cmd: &mut Command) -> Option<Option<PathBuf>> {
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return Some(None);
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some((!text.is_empty()).then(|| PathBuf::from(text)))
}

pub fn pick_save(default_name: &str) -> Result<Option<PathBuf>, String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let start = format!("{home}/{default_name}");
    let mut kde = Command::new("kdialog");
    kde.args(["--getsavefilename", &start]);
    if let Some(r) = run(&mut kde) {
        return Ok(r);
    }
    let mut gtk = Command::new("zenity");
    gtk.args([
        "--file-selection",
        "--save",
        "--confirm-overwrite",
        &format!("--filename={start}"),
    ]);
    if let Some(r) = run(&mut gtk) {
        return Ok(r);
    }
    Err("No file chooser found (kdialog or zenity). Use Copy and paste it into a file instead.".into())
}
