// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::io::Cursor;

use image::{DynamicImage, GrayImage, ImageFormat, Luma};

use super::*;

fn qr_pixels(text: &str, module: u32) -> GrayImage {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).unwrap();
    let width = code.width() as u32;
    let quiet = 4;
    let side = (width + quiet * 2) * module;
    let colors = code.to_colors();
    GrayImage::from_fn(side, side, |x, y| {
        let (mx, my) = (x / module, y / module);
        if mx < quiet || my < quiet || mx >= width + quiet || my >= width + quiet {
            return Luma([255]);
        }
        let dark = colors[((my - quiet) * width + (mx - quiet)) as usize] == qrcode::Color::Dark;
        Luma([if dark { 0 } else { 255 }])
    })
}

fn screenshot(code: &GrayImage, w: u32, h: u32, at: (u32, u32)) -> GrayImage {
    GrayImage::from_fn(w, h, |x, y| {
        if x >= at.0 && y >= at.1 && x < at.0 + code.width() && y < at.1 + code.height() {
            *code.get_pixel(x - at.0, y - at.1)
        } else {
            Luma([(40 + (x / 7 + y / 5) % 90) as u8])
        }
    })
}

fn png(img: GrayImage) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());
    DynamicImage::ImageLuma8(img).write_to(&mut out, ImageFormat::Png).unwrap();
    out.into_inner()
}

const LINK: &str = "otpauth-migration://offline?data=CjEKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhFhbGljZUBleGFtcGxlLmNvbRoHRXhhbXBsZSABKAEwAg%3D%3D";

#[test]
fn reads_a_code_inside_a_wide_non_square_screenshot() {
    let code = qr_pixels(LINK, 3);
    let shot = screenshot(&code, 1280, 540, (700, 120));
    let got = scan_bytes(&png(shot)).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(&*got[0], LINK);
}

#[test]
fn reads_a_large_hi_dpi_screenshot() {
    let code = qr_pixels(LINK, 6);
    let shot = screenshot(&code, 2880, 1800, (1500, 700));
    let got = scan_bytes(&png(shot)).unwrap();
    assert_eq!(&*got[0], LINK);
}

#[test]
fn reads_two_codes_in_one_picture() {
    let a = qr_pixels("otpauth://totp/A:one?secret=JBSWY3DPEHPK3PXP", 5);
    let b = qr_pixels("otpauth://totp/B:two?secret=JBSWY3DPEHPK3PXP", 5);
    let mut canvas = screenshot(&a, 1200, 500, (30, 30));
    image::imageops::overlay(&mut canvas, &b, 600, 30);
    let got = scan_bytes(&png(canvas)).unwrap();
    assert_eq!(got.len(), 2);
}

#[test]
fn a_picture_with_no_code_says_so() {
    let blank = GrayImage::from_pixel(400, 300, Luma([200]));
    assert!(scan_bytes(&png(blank)).unwrap_err().contains("No QR code"));
    assert!(scan_bytes(b"not an image").is_err());
}
