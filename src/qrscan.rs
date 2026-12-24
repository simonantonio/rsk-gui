// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::path::{Path, PathBuf};
use std::process::Command;

use image::imageops::FilterType;
use image::{DynamicImage, GrayImage};
use zeroize::Zeroizing;

const IMAGE_GLOB: &str = "*.png *.jpg *.jpeg *.webp *.bmp";

fn read_grids(gray: &GrayImage) -> Vec<Zeroizing<String>> {
    let (w, h) = gray.dimensions();
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
        gray.get_pixel(x as u32, y as u32).0[0]
    });
    prepared
        .detect_grids()
        .iter()
        .filter_map(|g| g.decode().ok())
        .map(|(_, text)| Zeroizing::new(text))
        .collect()
}

fn scaled(img: &DynamicImage, factor: f32) -> GrayImage {
    let w = ((img.width() as f32) * factor).round().max(1.0) as u32;
    let h = ((img.height() as f32) * factor).round().max(1.0) as u32;
    img.resize_exact(w, h, FilterType::Lanczos3).to_luma8()
}

pub fn scan_image(img: &DynamicImage) -> Result<Vec<Zeroizing<String>>, String> {
    let mut found: Vec<Zeroizing<String>> = Vec::new();
    let longest = img.width().max(img.height());
    let mut factors = vec![1.0f32, 0.5, 0.35];
    if longest < 900 {
        factors.insert(1, 2.0);
    }
    for f in factors {
        let gray = if f == 1.0 { img.to_luma8() } else { scaled(img, f) };
        for text in read_grids(&gray) {
            if !found.iter().any(|t| **t == *text) {
                found.push(text);
            }
        }
        if !found.is_empty() {
            break;
        }
    }
    if found.is_empty() {
        return Err("No QR code found in that image. Try a tighter crop, or a screenshot where the code is bigger.".into());
    }
    Ok(found)
}

pub fn scan_bytes(bytes: &[u8]) -> Result<Vec<Zeroizing<String>>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("Could not open that image: {e}"))?;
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
