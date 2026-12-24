// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

#![allow(dead_code)]

#[path = "upstream/model.rs"]
mod model;
#[path = "upstream/device.rs"]
mod device;

mod app;
mod audit;
mod cardpin;
mod cbor;
mod ccid;
mod credman;
mod filedlg;
mod hid;
mod led;
mod ledfx;
mod migration;
mod oath;
mod otpauth;
mod qrscan;
mod pgpcard;
mod pgpgen;
mod pgpkey;
mod pin;
mod ui;
mod worker;

#[cfg(test)]
mod e2e_tests;

use eframe::egui;

use crate::app::App;
use crate::worker::Backend;

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        ui::draw(self, ui);
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        self.save_state(storage);
    }

    fn persist_egui_memory(&self) -> bool {
        false
    }
}

fn backend_from_env() -> Backend {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--no-device") {
        return Backend::NoDevice;
    }
    let fido = args
        .iter()
        .position(|a| a == "--emu")
        .map(|i| {
            args.get(i + 1)
                .filter(|v| !v.starts_with("--"))
                .cloned()
                .unwrap_or_else(|| "127.0.0.1:7799".to_string())
        })
        .or_else(|| std::env::var("RSK_EMU").ok());
    match fido {
        Some(fido) => Backend::Emulator {
            fido,
            ccid: std::env::var("RSK_EMU_CCID").unwrap_or_else(|_| "127.0.0.1:7800".to_string()),
        },
        None => Backend::Hardware,
    }
}

fn main() -> eframe::Result {
    let backend = backend_from_env();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([860.0, 560.0])
            .with_min_inner_size([640.0, 420.0])
            .with_title("rsk-gui"),
        persist_window: true,
        ..Default::default()
    };
    eframe::run_native(
        "rsk-gui",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, backend)))),
    )
}
