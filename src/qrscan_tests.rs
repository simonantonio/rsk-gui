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

fn bilinear(img: &GrayImage, x: f32, y: f32) -> f32 {
    let (w, h) = img.dimensions();
    if x < 0.0 || y < 0.0 || x >= (w - 1) as f32 || y >= (h - 1) as f32 {
        return 255.0;
    }
    let (x0, y0) = (x.floor() as u32, y.floor() as u32);
    let (fx, fy) = (x - x0 as f32, y - y0 as f32);
    let p = |dx, dy| img.get_pixel(x0 + dx, y0 + dy).0[0] as f32;
    p(0, 0) * (1.0 - fx) * (1.0 - fy) + p(1, 0) * fx * (1.0 - fy) + p(0, 1) * (1.0 - fx) * fy + p(1, 1) * fx * fy
}

fn photo(code: &GrayImage, w: u32, h: u32, angle_deg: f32, tilt: f32, blur: f32, jpeg_q: u8, seed: u32) -> Vec<u8> {
    let (cx, cy) = (code.width() as f32 / 2.0, code.height() as f32 / 2.0);
    let (sin, cos) = angle_deg.to_radians().sin_cos();
    let (ox, oy) = (w as f32 / 2.0 + 40.0, h as f32 / 2.0 - 30.0);
    let mut rng = seed;
    let mut next = move || {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        ((rng >> 16) & 0xFF) as f32 / 255.0
    };
    let mut canvas = GrayImage::from_fn(w, h, |x, y| {
        let wood = 90.0 + 40.0 * (((x as f32) / 37.0).sin() * ((y as f32) / 53.0).cos());
        Luma([wood as u8])
    });
    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = (x as f32 - ox, y as f32 - oy);
            let persp = 1.0 + tilt * dy / h as f32;
            let (rx, ry) = (dx / persp, dy / persp);
            let sx = rx * cos + ry * sin + cx;
            let sy = -rx * sin + ry * cos + cy;
            if sx >= 0.0 && sy >= 0.0 && sx < code.width() as f32 && sy < code.height() as f32 {
                let v = bilinear(code, sx, sy);
                let shade = 0.78 + 0.22 * (1.0 - (x as f32 / w as f32));
                let v = 25.0 + (v / 255.0) * 200.0 * shade;
                canvas.put_pixel(x, y, Luma([v as u8]));
            }
        }
    }
    let mut img = image::imageops::blur(&canvas, blur);
    for p in img.pixels_mut() {
        let n = (next() - 0.5) * 36.0;
        p.0[0] = (p.0[0] as f32 + n).clamp(0.0, 255.0) as u8;
    }
    let mut out = Cursor::new(Vec::new());
    let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, jpeg_q);
    DynamicImage::ImageLuma8(img).write_with_encoder(enc).unwrap();
    out.into_inner()
}

fn dense_link() -> String {
    let mut payload = Vec::new();
    for i in 0..4u8 {
        let mut e = Vec::new();
        e.extend([0x0A, 64]);
        e.extend((0..64u8).map(|b| b.wrapping_mul(7).wrapping_add(i * 31)));
        let name = format!("Some Long Issuer Name:someone.with.a.long.address.{i}@example-domain.com");
        e.extend([0x12, name.len() as u8]);
        e.extend(name.as_bytes());
        e.extend([0x1A, 11]);
        e.extend(b"Some Issuer");
        e.extend([0x20, 3, 0x28, 1, 0x30, 2]);
        payload.extend([0x0A, e.len() as u8]);
        payload.extend(e);
    }
    payload.extend([0x10, 1, 0x18, 1, 0x20, 0, 0x28, 77]);
    let b64 = {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in payload.chunks(3) {
            let n = c.iter().enumerate().fold(0u32, |a, (i, b)| a | ((*b as u32) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= c.len() {
                    s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s
    };
    format!("otpauth-migration://offline?data={}", b64.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"))
}

fn check(name: &str, bytes: Vec<u8>, want: &str) -> bool {
    match scan_bytes(&bytes) {
        Ok(got) => {
            let ok = got.iter().any(|g| **g == *want);
            eprintln!("{name}: {}", if ok { "ok" } else { "WRONG TEXT" });
            ok
        }
        Err(_) => {
            eprintln!("{name}: not found");
            false
        }
    }
}

#[test]
fn reads_dense_codes_from_phone_style_photos() {
    let link = dense_link();
    eprintln!("link is {} bytes", link.len());
    let code = qr_pixels(&link, 5);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("straight, light jpeg", photo(&code, 1600, 1200, 0.0, 0.0, 0.8, 85, 1)),
        ("rotated 12deg", photo(&code, 1600, 1200, 12.0, 0.0, 1.0, 80, 2)),
        ("rotated 35deg + blur", photo(&code, 1600, 1200, 35.0, 0.0, 1.4, 70, 3)),
        ("tilted", photo(&code, 1600, 1200, 5.0, 0.35, 1.0, 75, 4)),
        ("tilted + rotated + noisy jpeg", photo(&code, 1800, 1300, -18.0, 0.3, 1.3, 50, 5)),
        ("portrait", photo(&code, 1100, 1900, 8.0, 0.2, 1.1, 75, 6)),
    ];
    let mut failed = Vec::new();
    for (name, bytes) in cases {
        if !check(name, bytes, &link) {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "failed: {failed:?}");
}

#[test]
fn a_twelve_megapixel_photo_is_read_in_reasonable_time() {
    let link = dense_link();
    let code = qr_pixels(&link, 6);
    let bytes = photo(&code, 4000, 3000, 14.0, 0.25, 1.6, 80, 9);
    let start = std::time::Instant::now();
    assert!(check("12MP", bytes, &link));
    assert!(start.elapsed().as_secs() < 20, "took {:?}", start.elapsed());
}
