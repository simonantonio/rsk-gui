// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::path::{Path, PathBuf};
use std::process::Command;

use image::imageops::FilterType;
use image::{DynamicImage, GrayImage};
use zeroize::Zeroizing;

const IMAGE_GLOB: &str = "*.png *.jpg *.jpeg *.webp *.bmp";

fn push_unique(found: &mut Vec<Zeroizing<String>>, text: String) {
    if !text.is_empty() && !found.iter().any(|t| **t == *text) {
        found.push(Zeroizing::new(text));
    }
}

fn read_rqrr(gray: &GrayImage, found: &mut Vec<Zeroizing<String>>) {
    let (w, h) = gray.dimensions();
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
        gray.get_pixel(x as u32, y as u32).0[0]
    });
    for g in prepared.detect_grids() {
        if let Ok((_, text)) = g.decode() {
            push_unique(found, text);
        }
    }
}

fn read_rxing(gray: &GrayImage, found: &mut Vec<Zeroizing<String>>) {
    let (w, h) = gray.dimensions();
    let mut hints = rxing::DecodeHints::default();
    hints.TryHarder = Some(true);
    hints.AlsoInverted = Some(true);
    hints.PossibleFormats = Some(std::collections::HashSet::from([rxing::BarcodeFormat::QR_CODE]));
    if let Ok(list) = rxing::helpers::detect_multiple_in_luma_with_hints(gray.as_raw().clone(), w, h, &mut hints) {
        for r in list {
            push_unique(found, r.getText().to_string());
        }
    }
    if found.is_empty() {
        let mut hints = rxing::DecodeHints::default();
        hints.TryHarder = Some(true);
        hints.AlsoInverted = Some(true);
        if let Ok(r) = rxing::helpers::detect_in_luma_with_hints(
            gray.as_raw().clone(),
            w,
            h,
            Some(rxing::BarcodeFormat::QR_CODE),
            &mut hints,
        ) {
            push_unique(found, r.getText().to_string());
        }
    }
}

fn autocontrast(gray: &GrayImage) -> GrayImage {
    let mut hist = [0u32; 256];
    for p in gray.pixels() {
        hist[p.0[0] as usize] += 1;
    }
    let total: u32 = hist.iter().sum();
    let cut = total / 100;
    let (mut lo, mut hi) = (0usize, 255usize);
    let mut acc = 0;
    for (i, c) in hist.iter().enumerate() {
        acc += c;
        if acc > cut {
            lo = i;
            break;
        }
    }
    acc = 0;
    for (i, c) in hist.iter().enumerate().rev() {
        acc += c;
        if acc > cut {
            hi = i;
            break;
        }
    }
    if hi <= lo + 8 {
        return gray.clone();
    }
    let span = (hi - lo) as f32;
    GrayImage::from_fn(gray.width(), gray.height(), |x, y| {
        let v = gray.get_pixel(x, y).0[0] as f32;
        image::Luma([(((v - lo as f32) / span).clamp(0.0, 1.0) * 255.0) as u8])
    })
}

fn local_threshold(gray: &GrayImage, radius: u32) -> GrayImage {
    let (w, h) = gray.dimensions();
    let (wi, hi) = (w as usize, h as usize);
    let mut integral = vec![0u64; (wi + 1) * (hi + 1)];
    for y in 0..hi {
        let mut row = 0u64;
        for x in 0..wi {
            row += gray.get_pixel(x as u32, y as u32).0[0] as u64;
            integral[(y + 1) * (wi + 1) + x + 1] = integral[y * (wi + 1) + x + 1] + row;
        }
    }
    let r = radius as i64;
    GrayImage::from_fn(w, h, |x, y| {
        let x0 = (x as i64 - r).max(0) as usize;
        let y0 = (y as i64 - r).max(0) as usize;
        let x1 = ((x as i64 + r + 1) as usize).min(wi);
        let y1 = ((y as i64 + r + 1) as usize).min(hi);
        let area = ((x1 - x0) * (y1 - y0)) as u64;
        let sum = integral[y1 * (wi + 1) + x1] + integral[y0 * (wi + 1) + x0]
            - integral[y0 * (wi + 1) + x1]
            - integral[y1 * (wi + 1) + x0];
        let mean = sum / area.max(1);
        let v = gray.get_pixel(x, y).0[0] as u64;
        image::Luma([if v * 100 < mean * 92 { 0 } else { 255 }])
    })
}

fn scaled(img: &DynamicImage, factor: f32) -> GrayImage {
    let w = ((img.width() as f32) * factor).round().max(1.0) as u32;
    let h = ((img.height() as f32) * factor).round().max(1.0) as u32;
    img.resize_exact(w, h, FilterType::Lanczos3).to_luma8()
}

fn try_variants(gray: &GrayImage, found: &mut Vec<Zeroizing<String>>) {
    read_rxing(gray, found);
    if !found.is_empty() {
        return;
    }
    read_rqrr(gray, found);
    if !found.is_empty() {
        return;
    }
    let stretched = autocontrast(gray);
    read_rxing(&stretched, found);
    if !found.is_empty() {
        return;
    }
    let radius = (gray.width().min(gray.height()) / 16).clamp(8, 60);
    let bin = local_threshold(&stretched, radius);
    read_rxing(&bin, found);
    if found.is_empty() {
        read_rqrr(&bin, found);
    }
}

fn crops(gray: &GrayImage) -> Vec<GrayImage> {
    let (w, h) = gray.dimensions();
    if w < 400 || h < 400 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let (cw, ch) = (w * 3 / 5, h * 3 / 5);
    for (cx, cy) in [(0, 0), (w - cw, 0), (0, h - ch), (w - cw, h - ch), ((w - cw) / 2, (h - ch) / 2)] {
        out.push(image::imageops::crop_imm(gray, cx, cy, cw, ch).to_image());
    }
    out
}

pub fn scan_image(img: &DynamicImage) -> Result<Vec<Zeroizing<String>>, String> {
    let mut found: Vec<Zeroizing<String>> = Vec::new();
    let longest = img.width().max(img.height()) as f32;
    let cap = if longest > 3000.0 { 3000.0 / longest } else { 1.0 };
    let mut factors = vec![cap, cap * 0.6, cap * 0.4, cap * 0.25];
    if longest * cap < 1400.0 {
        factors.push(cap * 1.5);
        factors.push(cap * 2.0);
    }
    for f in factors {
        let gray = if (f - 1.0).abs() < 0.001 { img.to_luma8() } else { scaled(img, f) };
        try_variants(&gray, &mut found);
        if !found.is_empty() {
            break;
        }
        for piece in crops(&gray) {
            try_variants(&piece, &mut found);
            if !found.is_empty() {
                break;
            }
        }
        if !found.is_empty() {
            break;
        }
    }
    if found.is_empty() {
        return Err("No QR code found in that image. Try a sharper photo with the whole code in frame, or a screenshot where the code is bigger.".into());
    }
    Ok(found)
}

pub fn scan_bytes(bytes: &[u8]) -> Result<Vec<Zeroizing<String>>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("Could not open that image ({e}). PNG, JPEG, WebP and BMP work; HEIC photos need converting to JPEG first."))?;
    scan_image(&img)
}

pub fn scan_file(path: &Path) -> Result<Vec<Zeroizing<String>>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    scan_bytes(&bytes)
}

fn run_dialog(cmd: &mut Command) -> Option<Option<PathBuf>> {
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return Some(None);
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some((!text.is_empty()).then(|| PathBuf::from(text)))
}

pub fn pick_file() -> Result<Option<PathBuf>, String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let mut kde = Command::new("kdialog");
    kde.args(["--getopenfilename", &home, &format!("Images ({IMAGE_GLOB})")]);
    if let Some(r) = run_dialog(&mut kde) {
        return Ok(r);
    }
    let mut gtk = Command::new("zenity");
    gtk.args([
        "--file-selection",
        "--title=Choose a QR code image",
        &format!("--file-filter=Images | {IMAGE_GLOB}"),
    ]);
    if let Some(r) = run_dialog(&mut gtk) {
        return Ok(r);
    }
    Err("No file chooser found (kdialog or zenity). Drop the image onto this window instead.".into())
}

#[cfg(test)]
#[path = "qrscan_tests.rs"]
mod tests;
