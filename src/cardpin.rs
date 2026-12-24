// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use zeroize::Zeroizing;

use crate::ccid::{self, Card, exchange};

const PIV_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00];
const PGP_AID: &[u8] = &[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];

const INS_VERIFY: u8 = 0x20;
const INS_CHANGE: u8 = 0x24;
const INS_RESET_RETRY: u8 = 0x2C;
const INS_GET_DATA: u8 = 0xCA;
const INS_PUT_DATA: u8 = 0xDA;

const PIV_PIN: u8 = 0x80;
const PIV_PUK: u8 = 0x81;
const PGP_PW1: u8 = 0x81;
const PGP_PW3: u8 = 0x83;

const DO_RESET_CODE: u8 = 0xD3;
const DO_KDF: u8 = 0xF9;
const KDF_OFF: &[u8] = &[0x81, 0x01, 0x00];

pub const PIV_LEN: std::ops::RangeInclusive<usize> = 6..=8;
pub const PW1_MIN: usize = 6;
pub const PW3_MIN: usize = 8;
pub const RC_MIN: usize = 8;
pub const PGP_MAX: usize = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredKind {
    PivPin,
    PivPuk,
    PivUnblock,
    PgpUser,
    PgpAdmin,
    PgpSetResetCode,
    PgpUnblockWithAdmin,
    PgpUnblockWithResetCode,
    FidoSet,
    FidoChange,
}

impl CredKind {
    pub fn needs_current(self) -> bool {
        self != CredKind::FidoSet
    }

    pub fn is_fido(self) -> bool {
        matches!(self, CredKind::FidoSet | CredKind::FidoChange)
    }

    pub fn title(self) -> &'static str {
        match self {
            CredKind::PivPin => "Change the PIV PIN",
            CredKind::PivPuk => "Change the PIV PUK",
            CredKind::PivUnblock => "Unblock the PIV PIN",
            CredKind::PgpUser => "Change the OpenPGP user PIN",
            CredKind::PgpAdmin => "Change the OpenPGP admin PIN",
            CredKind::PgpSetResetCode => "Set the OpenPGP reset code",
            CredKind::PgpUnblockWithAdmin => "Unblock the OpenPGP user PIN with the admin PIN",
            CredKind::PgpUnblockWithResetCode => "Unblock the OpenPGP user PIN with the reset code",
            CredKind::FidoSet => "Set the passkey PIN",
            CredKind::FidoChange => "Change the passkey PIN",
        }
    }

    pub fn current_label(self) -> &'static str {
        match self {
            CredKind::PivPin => "Current PIV PIN",
            CredKind::PivPuk => "Current PUK",
            CredKind::PivUnblock => "PUK",
            CredKind::PgpUser => "Current user PIN",
            CredKind::PgpAdmin => "Current admin PIN",
            CredKind::PgpSetResetCode => "Admin PIN",
            CredKind::PgpUnblockWithAdmin => "Admin PIN",
            CredKind::PgpUnblockWithResetCode => "Reset code",
            CredKind::FidoSet => "",
            CredKind::FidoChange => "Current passkey PIN",
        }
    }

    pub fn new_label(self) -> &'static str {
        match self {
            CredKind::PivPin | CredKind::PivUnblock => "New PIV PIN",
            CredKind::PivPuk => "New PUK",
            CredKind::PgpUser | CredKind::PgpUnblockWithAdmin | CredKind::PgpUnblockWithResetCode => {
                "New user PIN"
            }
            CredKind::PgpAdmin => "New admin PIN",
            CredKind::PgpSetResetCode => "New reset code",
            CredKind::FidoSet | CredKind::FidoChange => "New passkey PIN",
        }
    }

    pub fn rules(self) -> &'static str {
        match self {
            CredKind::PivPin | CredKind::PivUnblock => {
                "6 to 8 characters. Three wrong tries in a row lock it, and then only the PUK can unblock it."
            }
            CredKind::PivPuk => {
                "6 to 8 characters. Three wrong tries lock the PUK for good: the only way back is a PIV reset that erases the keys."
            }
            CredKind::PgpUser | CredKind::PgpUnblockWithAdmin | CredKind::PgpUnblockWithResetCode => {
                "At least 6 characters. This is the PIN gpg asks for when you sign, decrypt or log in."
            }
            CredKind::PgpAdmin => "At least 8 characters. It is only for changing settings and loading keys.",
            CredKind::PgpSetResetCode => {
                "At least 8 characters. It lets you unblock the user PIN later without the admin PIN."
            }
            CredKind::FidoSet => {
                "At least 4 characters. Sites ask for it when you sign in with a passkey. There is no unblock: if it locks, only a FIDO reset gets you back in, and that erases every passkey."
            }
            CredKind::FidoChange => {
                "At least 4 characters. Eight wrong tries in total lock it for good, and then only a FIDO reset (which erases every passkey) gets you back in."
            }
        }
    }

    pub fn min_len(self) -> usize {
        match self {
            CredKind::PivPin | CredKind::PivPuk | CredKind::PivUnblock => *PIV_LEN.start(),
            CredKind::PgpUser | CredKind::PgpUnblockWithAdmin | CredKind::PgpUnblockWithResetCode => PW1_MIN,
            CredKind::PgpAdmin => PW3_MIN,
            CredKind::PgpSetResetCode => RC_MIN,
            CredKind::FidoSet | CredKind::FidoChange => crate::pin::MIN_PIN_CODEPOINTS,
        }
    }

    pub fn max_len(self) -> usize {
        match self {
            CredKind::PivPin | CredKind::PivPuk | CredKind::PivUnblock => *PIV_LEN.end(),
            CredKind::FidoSet | CredKind::FidoChange => crate::pin::MAX_PIN_BYTES,
            _ => PGP_MAX,
        }
    }
}

pub fn check_new(kind: CredKind, new: &str) -> Result<(), String> {
    let n = new.chars().count();
    if n < kind.min_len() || n > kind.max_len() {
        return Err(format!(
            "The new value must be {} to {} characters.",
            kind.min_len(),
            kind.max_len()
        ));
    }
    if matches!(kind, CredKind::PivPin | CredKind::PivPuk | CredKind::PivUnblock) && !new.is_ascii() {
        return Err("PIV PINs must be plain ASCII characters.".into());
    }
    Ok(())
}

fn pin_sw(sw: u16, what: &str, unblock_with: &str) -> String {
    match sw {
        0x63C0..=0x63CF => {
            let left = sw & 0x000F;
            if left == 0 {
                format!("That {what} was wrong and it is now locked. Unblock it with {unblock_with}.")
            } else {
                format!("That {what} was wrong. {left} tries left before it locks.")
            }
        }
        0x6983 => format!("The {what} is locked. Unblock it with {unblock_with}."),
        0x6982 => format!("The key did not accept the {what}."),
        0x6A80 | 0x6985 | 0x6700 => {
            format!("The key refused that value. Check the length and characters of the {what}.")
        }
        0x6A88 | 0x6A86 => "The key does not support that on this applet.".into(),
        other => format!("The key answered {other:04X}."),
    }
}

fn select(card: &mut dyn Card, aid: &[u8], name: &str) -> Result<(), String> {
    let r = exchange(card, &ccid::select_apdu(aid))?;
    if r.ok() {
        Ok(())
    } else {
        Err(format!("The {name} applet did not answer ({:04X}). Is it enabled?", r.sw))
    }
}

fn piv_pad(s: &str) -> Zeroizing<[u8; 8]> {
    let mut out = Zeroizing::new([0xFFu8; 8]);
    for (i, b) in s.bytes().take(8).enumerate() {
        out[i] = b;
    }
    out
}

fn piv_pair(old: &str, new: &str) -> Zeroizing<Vec<u8>> {
    let mut data = Zeroizing::new(Vec::with_capacity(16));
    data.extend_from_slice(&*piv_pad(old));
    data.extend_from_slice(&*piv_pad(new));
    data
}

fn piv_change(card: &mut dyn Card, reference: u8, old: &str, new: &str, what: &str) -> Result<(), String> {
    select(card, PIV_AID, "PIV")?;
    let r = exchange(card, &ccid::apdu(0x00, INS_CHANGE, 0x00, reference, &piv_pair(old, new)))?;
    if r.ok() {
        Ok(())
    } else {
        Err(pin_sw(r.sw, what, "the PUK"))
    }
}

fn piv_unblock(card: &mut dyn Card, puk: &str, new: &str) -> Result<(), String> {
    select(card, PIV_AID, "PIV")?;
    let r = exchange(card, &ccid::apdu(0x00, INS_RESET_RETRY, 0x00, PIV_PIN, &piv_pair(puk, new)))?;
    if r.ok() {
        Ok(())
    } else {
        Err(pin_sw(r.sw, "PUK", "a full PIV reset (which erases its keys)"))
    }
}

fn pgp_kdf_active(card: &mut dyn Card) -> Result<bool, String> {
    let r = exchange(card, &ccid::apdu(0x00, INS_GET_DATA, 0x00, DO_KDF, &[]))?;
    Ok(r.ok() && !r.data.is_empty() && r.data != KDF_OFF)
}

pub(crate) fn pgp_verify(card: &mut dyn Card, p2: u8, pin: &str, what: &str) -> Result<(), String> {
    let r = exchange(card, &ccid::apdu(0x00, INS_VERIFY, 0x00, p2, pin.as_bytes()))?;
    if r.ok() {
        return Ok(());
    }
    let sw = if r.sw == 0x6982 {
        match exchange(card, &ccid::apdu(0x00, INS_VERIFY, 0x00, p2, &[])) {
            Ok(q) if q.sw >> 4 == 0x063C => q.sw,
            _ => r.sw,
        }
    } else {
        r.sw
    };
    Err(pin_sw(sw, what, "the reset code or admin PIN"))
}

pub(crate) fn pgp_start(card: &mut dyn Card) -> Result<(), String> {
    select(card, PGP_AID, "OpenPGP")?;
    if pgp_kdf_active(card)? {
        return Err("This card hashes its PINs before use (KDF is on), which this app can't do yet. Use `gpg --card-edit`, then `admin`, then `passwd` for now.".into());
    }
    Ok(())
}

fn pgp_change(card: &mut dyn Card, p2: u8, old: &str, new: &str, what: &str) -> Result<(), String> {
    pgp_start(card)?;
    pgp_verify(card, p2, old, what)?;
    let mut data = Zeroizing::new(Vec::with_capacity(old.len() + new.len()));
    data.extend_from_slice(old.as_bytes());
    data.extend_from_slice(new.as_bytes());
    let r = exchange(card, &ccid::apdu(0x00, INS_CHANGE, 0x00, p2, &data))?;
    if r.ok() {
        Ok(())
    } else {
        Err(pin_sw(r.sw, what, "the reset code or admin PIN"))
    }
}

fn pgp_set_reset_code(card: &mut dyn Card, admin: &str, code: &str) -> Result<(), String> {
    pgp_start(card)?;
    pgp_verify(card, PGP_PW3, admin, "admin PIN")?;
    let r = exchange(card, &ccid::apdu(0x00, INS_PUT_DATA, 0x00, DO_RESET_CODE, code.as_bytes()))?;
    if r.ok() {
        Ok(())
    } else {
        Err(pin_sw(r.sw, "reset code", "the admin PIN"))
    }
}

fn pgp_unblock_admin(card: &mut dyn Card, admin: &str, new: &str) -> Result<(), String> {
    pgp_start(card)?;
    pgp_verify(card, PGP_PW3, admin, "admin PIN")?;
    let r = exchange(card, &ccid::apdu(0x00, INS_RESET_RETRY, 0x02, PGP_PW1, new.as_bytes()))?;
    if r.ok() {
        Ok(())
    } else {
        Err(pin_sw(r.sw, "new PIN", "the admin PIN"))
    }
}

fn pgp_unblock_rc(card: &mut dyn Card, code: &str, new: &str) -> Result<(), String> {
    pgp_start(card)?;
    let mut data = Zeroizing::new(Vec::with_capacity(code.len() + new.len()));
    data.extend_from_slice(code.as_bytes());
    data.extend_from_slice(new.as_bytes());
    let r = exchange(card, &ccid::apdu(0x00, INS_RESET_RETRY, 0x00, PGP_PW1, &data))?;
    match r.sw {
        0x6A88 => Err("No reset code is set on this card. Use the admin PIN instead.".into()),
        _ if r.ok() => Ok(()),
        sw => Err(pin_sw(sw, "reset code", "the admin PIN")),
    }
}

pub fn change(card: &mut dyn Card, kind: CredKind, current: &str, new: &str) -> Result<(), String> {
    check_new(kind, new)?;
    match kind {
        CredKind::PivPin => piv_change(card, PIV_PIN, current, new, "PIV PIN"),
        CredKind::PivPuk => piv_change(card, PIV_PUK, current, new, "PUK"),
        CredKind::PivUnblock => piv_unblock(card, current, new),
        CredKind::PgpUser => pgp_change(card, PGP_PW1, current, new, "user PIN"),
        CredKind::PgpAdmin => pgp_change(card, PGP_PW3, current, new, "admin PIN"),
        CredKind::PgpSetResetCode => pgp_set_reset_code(card, current, new),
        CredKind::PgpUnblockWithAdmin => pgp_unblock_admin(card, current, new),
        CredKind::PgpUnblockWithResetCode => pgp_unblock_rc(card, current, new),
        CredKind::FidoSet | CredKind::FidoChange => Err("The passkey PIN is not changed over the card interface.".into()),
    }
}

#[cfg(test)]
#[path = "cardpin_tests.rs"]
mod tests;
