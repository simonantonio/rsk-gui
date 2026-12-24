// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

pub type Rgb = [u8; 3];

pub const FACTORY: [(u8, u8, u8); 4] = [(1, 2, 16), (3, 4, 16), (2, 4, 16), (4, 1, 16)];

pub const EFFECT_BLURBS: [(&str, &str); 5] = [
    ("legacy", "Classic on/off blink."),
    ("vapor", "The whole light breathes in and out."),
    ("bounce", "A soft glow slides back and forth along the strip."),
    ("flow", "A warm trail runs along the strip."),
    ("sparkle", "Each LED flashes its own random colour."),
];

pub fn palette(idx: u8) -> Rgb {
    match idx {
        1 => [0xe5, 0x39, 0x35],
        2 => [0x43, 0xa0, 0x47],
        3 => [0x1e, 0x88, 0xe5],
        4 => [0xfd, 0xd8, 0x35],
        5 => [0xd8, 0x1b, 0x9a],
        6 => [0x00, 0xbc, 0xd4],
        7 => [0xf2, 0xf2, 0xf2],
        _ => [0x00, 0x00, 0x00],
    }
}

pub fn brightness_scale(brightness: u8) -> f32 {
    0.2 + 0.8 * (f32::from(brightness) / 255.0)
}

fn hash(a: u32, b: u32) -> u32 {
    let mut h = a.wrapping_mul(0x9e37_79b1) ^ b.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 15;
    h = h.wrapping_mul(0x2c1b_3c6d);
    h ^= h >> 12;
    h = h.wrapping_mul(0x297a_2d39);
    h ^ (h >> 15)
}

fn pingpong(x: f32, len: f32) -> f32 {
    if len <= 0.0 {
        return 0.0;
    }
    let m = x.rem_euclid(2.0 * len);
    if m > len { 2.0 * len - m } else { m }
}

fn scale(c: Rgb, k: f32) -> Rgb {
    let k = k.clamp(0.0, 1.0);
    [
        (f32::from(c[0]) * k) as u8,
        (f32::from(c[1]) * k) as u8,
        (f32::from(c[2]) * k) as u8,
    ]
}

pub fn speed_factor(speed: u8) -> f32 {
    if speed == 0 {
        1.0
    } else {
        (f32::from(speed) / 8.0).clamp(0.25, 6.0)
    }
}

pub struct Look {
    pub effect: u8,
    pub color: u8,
    pub brightness: u8,
    pub speed: u8,
    pub steady: bool,
}

pub fn render(look: &Look, t: f32, leds: usize) -> Vec<Rgb> {
    let n = leds.max(1);
    let base = palette(look.color);
    let gain = brightness_scale(look.brightness);
    let slow = speed_factor(look.speed);
    let mut out = vec![[0u8; 3]; n];
    if look.color == 0 {
        return out;
    }
    if look.steady {
        out.fill(scale(base, gain));
        return out;
    }
    match look.effect {
        1 => {
            let phase = (t / (2.4 * slow)).rem_euclid(1.0);
            let tri = 1.0 - (2.0 * phase - 1.0).abs();
            out.fill(scale(base, gain * (0.1 + 0.9 * tri)));
        }
        2 => {
            if n == 1 {
                out.fill(scale(base, gain));
            } else {
                let p = pingpong(t * 3.2 / slow, (n - 1) as f32);
                for (i, px) in out.iter_mut().enumerate() {
                    let level = (1.0 - (i as f32 - p).abs() / 2.2).max(0.04);
                    *px = scale(base, gain * level);
                }
            }
        }
        3 => {
            if n == 1 {
                out.fill(scale(base, gain));
            } else {
                let span = n as f32 + 4.0;
                let head = (t * 4.5 / slow).rem_euclid(span);
                for (i, px) in out.iter_mut().enumerate() {
                    let d = head - i as f32;
                    let level = if (0.0..4.0).contains(&d) { 1.0 - d / 4.0 } else { 0.04 };
                    *px = scale(base, gain * level.max(0.04));
                }
            }
        }
        4 => {
            let step = (t / (0.16 * slow)).floor() as u32;
            for (i, px) in out.iter_mut().enumerate() {
                let pick = 1 + (hash(i as u32, step) % 7) as u8;
                *px = scale(palette(pick), gain);
            }
        }
        _ => {
            let on = (t / slow).rem_euclid(1.0) < 0.5;
            if on {
                out.fill(scale(base, gain));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn look(effect: u8) -> Look {
        Look {
            effect,
            color: 2,
            brightness: 255,
            speed: 0,
            steady: false,
        }
    }

    #[test]
    fn off_colour_is_dark_for_every_effect() {
        for e in 0..5 {
            let mut l = look(e);
            l.color = 0;
            assert!(render(&l, 0.7, 8).iter().all(|p| *p == [0, 0, 0]));
        }
    }

    #[test]
    fn steady_mode_ignores_the_effect() {
        let mut l = look(4);
        l.steady = true;
        let a = render(&l, 0.1, 4);
        let b = render(&l, 3.3, 4);
        assert_eq!(a, b);
        assert!(a.iter().all(|p| *p == a[0]));
    }

    #[test]
    fn vapor_breathes_between_dim_and_bright() {
        let dim = render(&look(1), 0.0, 1)[0];
        let bright = render(&look(1), 1.2, 1)[0];
        assert!(bright[1] > dim[1]);
    }

    #[test]
    fn bounce_and_flow_are_solid_on_one_led() {
        for e in [2, 3] {
            let a = render(&look(e), 0.3, 1);
            let b = render(&look(e), 2.9, 1);
            assert_eq!(a, b);
        }
    }

    #[test]
    fn bounce_moves_across_a_strip() {
        let a = render(&look(2), 0.0, 8);
        let b = render(&look(2), 0.6, 8);
        assert_ne!(a, b);
    }

    #[test]
    fn sparkle_changes_over_time() {
        assert_ne!(render(&look(4), 0.0, 8), render(&look(4), 0.5, 8));
    }

    #[test]
    fn legacy_blinks() {
        assert_ne!(render(&look(0), 0.1, 1), render(&look(0), 0.7, 1));
    }

    #[test]
    fn pingpong_reflects() {
        assert_eq!(pingpong(3.0, 4.0), 3.0);
        assert_eq!(pingpong(5.0, 4.0), 3.0);
        assert_eq!(pingpong(8.0, 4.0), 0.0);
    }
}
