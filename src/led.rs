// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use crate::ccid::{self, Card, exchange};

pub const VENDOR_AID: &[u8] = &[0xF0, 0x00, 0x00, 0x00, 0x01];
const INS_SET: u8 = 0x10;
const INS_GET: u8 = 0x11;
const P2_STEADY: u8 = 0x08;

pub const COLORS: [&str; 8] = [
    "off", "red", "green", "blue", "yellow", "magenta", "cyan", "white",
];
pub const EFFECTS: [&str; 5] = ["legacy", "vapor", "bounce", "flow", "sparkle"];
pub const STATUSES: [&str; 4] = ["idle", "processing", "touch", "boot"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatusLed {
    pub effect: Option<u8>,
    pub color: u8,
    pub brightness: u8,
    pub speed: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LedConfig {
    pub steady: bool,
    pub statuses: [StatusLed; 4],
}

pub fn parse_config(d: &[u8]) -> Option<LedConfig> {
    if d.len() < 9 {
        return None;
    }
    let stride = if d.len() >= 17 {
        4
    } else if d.len() >= 13 {
        3
    } else {
        2
    };
    let mut cfg = LedConfig {
        steady: d[0] != 0,
        statuses: [StatusLed::default(); 4],
    };
    for (i, slot) in cfg.statuses.iter_mut().enumerate() {
        let off = 1 + i * stride;
        *slot = if stride >= 3 {
            StatusLed {
                effect: Some(*d.get(off)?),
                color: *d.get(off + 1)?,
                brightness: *d.get(off + 2)?,
                speed: if stride >= 4 { Some(*d.get(off + 3)?) } else { None },
            }
        } else {
            StatusLed {
                effect: None,
                color: *d.get(off)?,
                brightness: *d.get(off + 1)?,
                speed: None,
            }
        };
    }
    Some(cfg)
}

pub fn read(card: &mut dyn Card) -> Result<LedConfig, String> {
    let sel = exchange(card, &ccid::select_apdu(VENDOR_AID))?;
    if !sel.ok() {
        return Err(format!("the LED applet did not answer ({:04X})", sel.sw));
    }
    let r = exchange(card, &[0x00, INS_GET, 0x00, 0x00, 0x00])?;
    if !r.ok() {
        return Err(format!("reading the LED settings failed ({:04X})", r.sw));
    }
    parse_config(&r.data).ok_or_else(|| "the LED settings block was too short".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedSetting {
    pub status: u8,
    pub color: u8,
    pub brightness: u8,
    pub steady: bool,
    pub effect: Option<u8>,
    pub speed: Option<u8>,
}

pub fn set_apdu(s: &LedSetting) -> Vec<u8> {
    let p2 = (s.color & 0x07) | if s.steady { P2_STEADY } else { 0 } | ((s.status & 0x03) << 4);
    let mut apdu = vec![0x00, INS_SET, s.brightness, p2];
    match (s.effect, s.speed) {
        (Some(e), Some(sp)) => apdu.extend_from_slice(&[0x02, e, sp]),
        (Some(e), None) => apdu.extend_from_slice(&[0x01, e]),
        (None, _) => {}
    }
    apdu
}

pub fn set(card: &mut dyn Card, setting: &LedSetting) -> Result<(), String> {
    let sel = exchange(card, &ccid::select_apdu(VENDOR_AID))?;
    if !sel.ok() {
        return Err(format!("the LED applet did not answer ({:04X})", sel.sw));
    }
    let r = exchange(card, &set_apdu(setting))?;
    match r.sw {
        ccid::SW_OK => Ok(()),
        0x6986 => Err("the key's configuration is locked, so the LED cannot be changed".into()),
        0x6982 => Err("the change was declined or timed out on the key".into()),
        sw => Err(format!("setting the LED failed ({sw:04X})")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_17_byte_block() {
        let mut d = vec![1u8];
        for (e, c, b, s) in [(1, 6, 16, 0), (3, 3, 32, 0), (2, 2, 64, 0), (4, 7, 8, 0)] {
            d.extend_from_slice(&[e, c, b, s]);
        }
        let cfg = parse_config(&d).unwrap();
        assert!(cfg.steady);
        assert_eq!(cfg.statuses[0].color, 6);
        assert_eq!(cfg.statuses[1].effect, Some(3));
        assert_eq!(cfg.statuses[3].brightness, 8);
        assert_eq!(cfg.statuses[0].speed, Some(0));
    }

    #[test]
    fn parses_the_two_byte_legacy_block() {
        let d = [0u8, 1, 10, 2, 20, 3, 30, 4, 40];
        let cfg = parse_config(&d).unwrap();
        assert!(!cfg.steady);
        assert_eq!(cfg.statuses[2].color, 3);
        assert_eq!(cfg.statuses[2].effect, None);
        assert!(parse_config(&d[..8]).is_none());
    }

    #[test]
    fn set_command_packs_color_steady_and_status() {
        let plain = |status, color, brightness, steady| LedSetting {
            status,
            color,
            brightness,
            steady,
            effect: None,
            speed: None,
        };
        assert_eq!(set_apdu(&plain(0, 6, 16, false)), vec![0, 0x10, 16, 0x06]);
        assert_eq!(set_apdu(&plain(2, 1, 64, true)), vec![0, 0x10, 64, 0x29]);
    }

    #[test]
    fn set_command_carries_effect_and_speed_as_data() {
        let s = LedSetting {
            status: 1,
            color: 4,
            brightness: 32,
            steady: false,
            effect: Some(3),
            speed: Some(12),
        };
        assert_eq!(set_apdu(&s), vec![0, 0x10, 32, 0x14, 2, 3, 12]);
        let e = LedSetting { speed: None, ..s };
        assert_eq!(set_apdu(&e), vec![0, 0x10, 32, 0x14, 1, 3]);
    }
}
