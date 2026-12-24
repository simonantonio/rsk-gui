// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use ciborium::value::Value;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::cbor::{self, iv};
use crate::hid::{self, Ctap, TcpLink};
use crate::oath::{Algo, Kind, Slot};
use crate::otpauth::Draft;
use crate::pin;
use crate::worker::{self, Backend, Cmd, Event, Outcome, Request, Scope, UnlockRequest};

struct Emu {
    child: Child,
    fido: String,
    ccid: String,
}

impl Drop for Emu {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_emu() -> Option<Emu> {
    let bin = std::env::var("RSK_EMU_BIN").ok()?;
    let (f, c) = (free_port(), free_port());
    let child = Command::new(bin)
        .args([
            "--fido-port",
            &f.to_string(),
            "--ccid-port",
            &c.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start rsk-emu");
    let emu = Emu {
        child,
        fido: format!("127.0.0.1:{f}"),
        ccid: format!("127.0.0.1:{c}"),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(&emu.fido).is_ok()
            && std::net::TcpStream::connect(&emu.ccid).is_ok()
        {
            return Some(emu);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("emulator did not come up");
}

struct Rig {
    tx: Sender<Request>,
    rx: Receiver<Event>,
    next: u64,
    emu: Emu,
}

impl Rig {
    fn new(emu: Emu) -> Self {
        let (tx, rx_req) = channel();
        let (tx_ev, rx) = channel();
        worker::spawn(
            Backend::Emulator {
                fido: emu.fido.clone(),
                ccid: emu.ccid.clone(),
            },
            rx_req,
            tx_ev,
            Arc::new(|| {}),
            Arc::new(AtomicBool::new(false)),
        );
        Rig {
            tx,
            rx,
            next: 1,
            emu,
        }
    }

    fn call(&mut self, cmd: Cmd) -> Outcome {
        let id = self.next;
        self.next += 1;
        self.tx.send(Request { id, cmd }).unwrap();
        loop {
            match self.rx.recv_timeout(Duration::from_secs(60)).expect("worker answer") {
                Event::Done { id: got, outcome } if got == id => return outcome,
                _ => {}
            }
        }
    }

    fn raw_ctap(&self) -> Ctap {
        Ctap::open(Box::new(TcpLink::connect(&self.emu.fido).unwrap())).unwrap()
    }
}

fn with_ctl<R>(f: impl FnOnce(&mut hid::Control<'_>) -> R) -> R {
    let cancel = AtomicBool::new(false);
    let mut ka = |_: u8| {};
    let mut ctl = hid::simple_control(&cancel, 10, &mut ka);
    f(&mut ctl)
}

fn set_pin(ctap: &mut Ctap, pin_text: &str) {
    with_ctl(|ctl| {
        let ag = pin::key_agreement(ctap, ctl).unwrap();
        let mut padded = pin_text.as_bytes().to_vec();
        padded.resize(64, 0);
        let enc = pin::aes_encrypt(&ag.aes, &padded);
        let auth = pin::hmac256(ag.hmac.as_ref(), &enc);
        let req = Value::Map(vec![
            (iv(1), iv(2)),
            (iv(2), iv(3)),
            (iv(3), ag.platform_key.clone()),
            (iv(4), cbor::bytes(&auth)),
            (iv(5), cbor::bytes(&enc)),
        ]);
        pin::client_pin(ctap, ctl, req).ok();
    });
}

fn enable_audit(ctap: &mut Ctap, pin_text: &str) {
    with_ctl(|ctl| {
        let token = pin::get_token(ctap, ctl, pin_text, pin::PERM_ACFG).unwrap();
        let raw = cbor::encode(&Value::Map(vec![(iv(1), iv(1))]));
        let mut m = vec![
            (iv(1), iv(crate::audit::VENDOR_AUDIT_CONFIG)),
            (iv(2), Value::Map(vec![(iv(1), iv(1))])),
        ];
        m.extend(crate::audit::gate(Some(&token), crate::audit::VENDOR_AUDIT_CONFIG, &raw));
        ctap.call(crate::audit::CTAP_VENDOR, Some(&Value::Map(m)), ctl).unwrap();
    });
}

fn make_credential(ctap: &mut Ctap, pin_text: &str, rp: &str, user: &str) {
    with_ctl(|ctl| {
        let token = pin::get_token_for(ctap, ctl, pin_text, 0x01, Some(rp)).unwrap();
        let hash = [7u8; 32];
        let mut mac = Hmac::<Sha256>::new_from_slice(token.as_ref()).unwrap();
        mac.update(&hash);
        let auth = mac.finalize().into_bytes().to_vec();
        let req = Value::Map(vec![
            (iv(1), cbor::bytes(&hash)),
            (
                iv(2),
                Value::Map(vec![
                    (cbor::text("id"), cbor::text(rp)),
                    (cbor::text("name"), cbor::text(rp)),
                ]),
            ),
            (
                iv(3),
                Value::Map(vec![
                    (cbor::text("id"), cbor::bytes(user.as_bytes())),
                    (cbor::text("name"), cbor::text(user)),
                    (cbor::text("displayName"), cbor::text(&user.to_uppercase())),
                ]),
            ),
            (
                iv(4),
                Value::Array(vec![Value::Map(vec![
                    (cbor::text("alg"), iv(-7)),
                    (cbor::text("type"), cbor::text("public-key")),
                ])]),
            ),
            (iv(7), Value::Map(vec![(cbor::text("rk"), Value::Bool(true))])),
            (iv(8), cbor::bytes(&auth)),
            (iv(9), iv(2)),
        ]);
        ctap.call(0x01, Some(&req), ctl).unwrap();
    });
}

fn draft(name: &str, kind: Kind, algo: Algo, touch: bool) -> Box<Draft> {
    let mut d = Draft::blank();
    d.name = name.to_string();
    d.kind = kind;
    d.algo = algo;
    d.touch = touch;
    d.secret = Zeroizing::new(b"12345678901234567890123456789012".to_vec());
    Box::new(d)
}

fn local_totp_sha256(secret: &[u8], step: u64, digits: u8) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(&step.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let off = (out[out.len() - 1] & 0xf) as usize;
    let word = u32::from_be_bytes([out[off], out[off + 1], out[off + 2], out[off + 3]]);
    crate::oath::render_code(word, digits)
}

#[test]
fn passkeys_audit_and_oath_against_the_emulator() {
    let Some(emu) = start_emu() else {
        eprintln!("RSK_EMU_BIN not set: skipping the emulator end-to-end test");
        return;
    };
    let mut rig = Rig::new(emu);

    let Outcome::Snapshot(snap) = rig.call(Cmd::Snapshot) else { panic!() };
    assert!(snap.fido.present);
    assert_eq!(snap.fido.client_pin, Some(false));
    assert_eq!(snap.applets.oath, Some(true));

    let mut ctap = rig.raw_ctap();
    set_pin(&mut ctap, "2468");
    enable_audit(&mut ctap, "2468");
    make_credential(&mut ctap, "2468", "example.com", "alice");
    make_credential(&mut ctap, "2468", "example.com", "bob");
    make_credential(&mut ctap, "2468", "other.test", "carol");
    drop(ctap);

    let Outcome::Retries(Ok(r)) = rig.call(Cmd::Retries) else { panic!() };
    assert!(r.left >= 7 && !r.needs_replug, "{r:?}");

    let Outcome::Passkeys(Err(e)) = rig.call(Cmd::ListPasskeys) else { panic!("listing must need unlock") };
    assert_eq!(e.kind, worker::ErrKind::NeedsUnlock);

    let Outcome::Unlocked(Err(f)) = rig.call(Cmd::Unlock(UnlockRequest {
        pin: Zeroizing::new("1111".into()),
        scope: Scope::Audit,
    })) else { panic!("wrong PIN must fail") };
    assert!(f.msg.contains("wrong"), "{}", f.msg);
    let after = f.retries.expect("retries after a wrong PIN");
    assert_eq!(after.left, r.left - 1);

    let Outcome::Unlocked(Ok(())) = rig.call(Cmd::Unlock(UnlockRequest {
        pin: Zeroizing::new("2468".into()),
        scope: Scope::Passkeys,
    })) else { panic!("right PIN must unlock") };

    let list = match rig.call(Cmd::ListPasskeys) {
        Outcome::Passkeys(Ok(l)) => l,
        Outcome::Passkeys(Err(e)) => panic!("list failed: {}", e.msg),
        _ => panic!(),
    };
    assert_eq!(list.capacity.stored, 3);
    assert!(list.capacity.remaining > 0);
    assert_eq!(list.passkeys.len(), 3);
    let alice = list.passkeys.iter().find(|p| p.user_name.as_deref() == Some("alice")).unwrap();
    assert_eq!(alice.rp_id, "example.com");
    assert_eq!(alice.display_name.as_deref(), Some("ALICE"));
    assert!(list.passkeys.iter().any(|p| p.rp_id == "other.test"));

    let Outcome::PasskeyDeleted { result, list, .. } = rig.call(Cmd::DeletePasskey {
        credential_id: alice.credential_id.clone(),
        summary: "alice at example.com".into(),
    }) else { panic!() };
    result.unwrap();
    let list = list.expect("relist after delete");
    assert_eq!(list.passkeys.len(), 2);
    assert!(list.passkeys.iter().all(|p| p.user_name.as_deref() != Some("alice")));

    let Outcome::Audit(Err(e)) = rig.call(Cmd::AuditRead) else { panic!("audit needs its own unlock") };
    assert_eq!(e.kind, worker::ErrKind::NeedsUnlock);
    let Outcome::Unlocked(Ok(())) = rig.call(Cmd::Unlock(UnlockRequest {
        pin: Zeroizing::new("2468".into()),
        scope: Scope::Audit,
    })) else { panic!("audit unlock") };
    let Outcome::Passkeys(Err(e)) = rig.call(Cmd::ListPasskeys) else { panic!("single session") };
    assert_eq!(e.kind, worker::ErrKind::NeedsUnlock);
    let Outcome::Audit(Ok(log)) = rig.call(Cmd::AuditRead) else { panic!("audit read") };
    assert_eq!(log.enabled, Some(true));
    eprintln!("audit entries: {:?}", log.entries.iter().map(|e| (e.seq, e.kind, e.aux)).collect::<Vec<_>>());
    assert!(log.entries.iter().any(|e| e.kind == 0x02), "MAKE_CREDENTIAL logged");
    assert!(log.entries.iter().any(|e| e.kind == 0x16), "AUDIT_CFG logged");
    let mut sites = crate::audit::SiteMap::new();
    sites.insert(crate::audit::site_key("example.com"), "example.com".into());
    let hits = log
        .entries
        .iter()
        .filter(|e| e.kind == 0x02 && crate::audit::describe(e, &sites).detail == "example.com")
        .count();
    assert_eq!(hits, 2);

    let Outcome::Verify(v) = rig.call(Cmd::AuditVerify) else { panic!() };
    match v {
        Ok(rep) => eprintln!("verify: unavailable={} verified={:?}", rep.unavailable, rep.verified.is_some()),
        Err(e) => eprintln!("verify error: {}", e.msg),
    }

    let Outcome::Locked = rig.call(Cmd::Lock) else { panic!() };
    let Outcome::Passkeys(Err(e)) = rig.call(Cmd::ListPasskeys) else { panic!() };
    assert_eq!(e.kind, worker::ErrKind::NeedsUnlock);

    let Outcome::Oath(Ok(data)) = rig.call(Cmd::OathList) else { panic!() };
    assert!(!data.locked);
    assert!(data.rows.is_empty());
    for (n, kind, algo, touch) in [
        ("Plain", Kind::Totp, Algo::Sha1, false),
        ("Sha256Acct", Kind::Totp, Algo::Sha256, false),
        ("Touchy", Kind::Totp, Algo::Sha1, true),
        ("Counter", Kind::Hotp, Algo::Sha1, false),
    ] {
        let Outcome::OathAdded(r) = rig.call(Cmd::OathPut(draft(n, kind, algo, touch))) else { panic!() };
        assert_eq!(r.unwrap(), n);
    }
    let Outcome::Oath(Ok(data)) = rig.call(Cmd::OathList) else { panic!() };
    assert_eq!(data.rows.len(), 4);
    let find = |n: &str| data.rows.iter().find(|r| r.account.label == n).unwrap();
    assert!(matches!(find("Plain").slot, Slot::Code { digits: 6, .. }));
    assert!(matches!(find("Touchy").slot, Slot::NeedsTouch { .. }));
    assert!(find("Touchy").account.touch);
    assert!(matches!(find("Counter").slot, Slot::NeedsClick { .. }));
    assert_eq!(find("Counter").account.kind, Kind::Hotp);
    let Slot::Code { digits, truncated } = find("Sha256Acct").slot else { panic!() };
    let want = local_totp_sha256(b"12345678901234567890123456789012", data.at_unix / 30, 6);
    assert_eq!(crate::oath::render_code(truncated, digits), want);

    let Outcome::OathCode(Ok(c)) = rig.call(Cmd::OathReveal {
        raw_name: b"Touchy".to_vec(),
        kind: Kind::Totp,
        period: 30,
        touch: true,
    }) else { panic!("touch reveal") };
    assert_eq!(c.digits, 6);

    let Outcome::OathCode(Ok(h1)) = rig.call(Cmd::OathReveal {
        raw_name: b"Counter".to_vec(),
        kind: Kind::Hotp,
        period: 30,
        touch: false,
    }) else { panic!() };
    let Outcome::OathCode(Ok(h2)) = rig.call(Cmd::OathReveal {
        raw_name: b"Counter".to_vec(),
        kind: Kind::Hotp,
        period: 30,
        touch: false,
    }) else { panic!() };
    assert_ne!(
        crate::oath::render_code(h1.truncated, h1.digits),
        crate::oath::render_code(h2.truncated, h2.digits)
    );

    let Outcome::OathDeleted { result, .. } = rig.call(Cmd::OathDelete {
        raw_name: b"Plain".to_vec(),
        summary: "Plain".into(),
    }) else { panic!() };
    result.unwrap();
    let Outcome::Oath(Ok(data)) = rig.call(Cmd::OathList) else { panic!() };
    assert_eq!(data.rows.len(), 3);

    let Outcome::OathImported(res) = rig.call(Cmd::OathPutMany(vec![
        *draft("ImportA", Kind::Totp, Algo::Sha1, false),
        *draft("ImportB", Kind::Totp, Algo::Sha256, true),
    ])) else { panic!("import") };
    assert_eq!(res.len(), 2);
    assert!(res.iter().all(|(_, r)| r.is_ok()));
    let Outcome::Oath(Ok(data)) = rig.call(Cmd::OathList) else { panic!() };
    assert_eq!(data.rows.len(), 5);

    let Outcome::OathExported(Err(e)) = rig.call(Cmd::OathExport { pin: zeroize::Zeroizing::new("2468".into()) }) else { panic!("export") };
    assert_eq!(e.kind, worker::ErrKind::NoOathPin, "{}", e.msg);
    let Outcome::OathPinSet(r) = rig.call(Cmd::OathSetPin { pin: zeroize::Zeroizing::new("2468".into()) }) else { panic!() };
    r.unwrap();
    let Outcome::OathExported(Err(e)) = rig.call(Cmd::OathExport { pin: zeroize::Zeroizing::new("0000".into()) }) else { panic!() };
    assert!(e.msg.contains("wrong"), "{}", e.msg);
    let Outcome::OathExported(Ok(bundle)) = rig.call(Cmd::OathExport { pin: zeroize::Zeroizing::new("2468".into()) }) else { panic!("export ok") };
    assert!(bundle.missed.is_empty(), "{:?}", bundle.missed);
    assert_eq!(bundle.drafts.len(), 5);
    let sha256 = bundle.drafts.iter().find(|d| d.name == "Sha256Acct").unwrap();
    assert_eq!(&sha256.secret[..], b"12345678901234567890123456789012");
    assert!(matches!(sha256.algo, Algo::Sha256));
    let refs: Vec<&Draft> = bundle.drafts.iter().collect();
    let links = crate::migration::encode_links(&refs, 4, 1);
    let back = crate::migration::parse_links(&links.iter().map(|l| l.as_str()).collect::<Vec<_>>().join(" ")).unwrap();
    assert_eq!(back.len(), 5);

    let cred = |rig: &mut Rig, kind: crate::cardpin::CredKind, cur: &str, new: &str| -> Result<(), String> {
        let Outcome::CredChanged { result, .. } = rig.call(Cmd::CredChange {
            kind,
            current: zeroize::Zeroizing::new(cur.into()),
            new: zeroize::Zeroizing::new(new.into()),
        }) else { panic!("cred") };
        result.map_err(|e| e.msg)
    };
    use crate::cardpin::CredKind as K;
    cred(&mut rig, K::PivPin, "123456", "654321").unwrap();
    let e = cred(&mut rig, K::PivPin, "123456", "111111").unwrap_err();
    assert!(e.contains("2 tries left"), "{e}");
    cred(&mut rig, K::PivPin, "654321", "123456").unwrap();
    cred(&mut rig, K::PivPuk, "12345678", "87654321").unwrap();
    cred(&mut rig, K::PivUnblock, "87654321", "222222").unwrap();
    cred(&mut rig, K::PivPin, "222222", "123456").unwrap();

    cred(&mut rig, K::PgpUser, "123456", "abcdef12").unwrap();
    let e = cred(&mut rig, K::PgpUser, "123456", "zzzzzz12").unwrap_err();
    assert!(e.contains("tries left"), "{e}");
    cred(&mut rig, K::PgpAdmin, "12345678", "adminpin99").unwrap();
    let e = cred(&mut rig, K::PgpUnblockWithResetCode, "resetcode", "newpin12").unwrap_err();
    assert!(e.contains("No reset code"), "{e}");
    cred(&mut rig, K::PgpSetResetCode, "adminpin99", "resetcode1").unwrap();
    cred(&mut rig, K::PgpUnblockWithResetCode, "resetcode1", "viarc1234").unwrap();
    cred(&mut rig, K::PgpUnblockWithAdmin, "adminpin99", "viaadmin12").unwrap();
    cred(&mut rig, K::PgpUser, "viaadmin12", "123456").unwrap();

    let Outcome::PgpWritten(r) = rig.call(Cmd::PgpSetTouch {
        admin: zeroize::Zeroizing::new("adminpin99".into()),
        modes: [1, 0, 1],
    }) else { panic!() };
    r.unwrap();
    let Outcome::PgpWritten(r) = rig.call(Cmd::PgpSetUrl {
        admin: zeroize::Zeroizing::new("adminpin99".into()),
        url: "https://example.com/key.asc".into(),
    }) else { panic!() };
    r.unwrap();
    let Outcome::PgpSettings(Ok(s)) = rig.call(Cmd::PgpRead) else { panic!() };
    assert_eq!(s.touch, [Some(1), Some(0), Some(1)]);
    assert_eq!(s.url, "https://example.com/key.asc");
    let Outcome::PgpWritten(r) = rig.call(Cmd::PgpSetTouch {
        admin: zeroize::Zeroizing::new("wrongadmin".into()),
        modes: [0, 0, 0],
    }) else { panic!() };
    assert!(r.unwrap_err().msg.contains("tries left"));

    let pw = |t: &str| zeroize::Zeroizing::new(t.to_string());
    let fido = |rig: &mut Rig, kind, cur: &str, new: &str| {
        let Outcome::CredChanged { result, .. } =
            rig.call(Cmd::CredChange { kind, current: pw(cur), new: pw(new) })
        else {
            panic!("fido pin")
        };
        result
    };
    use crate::cardpin::CredKind;
    let e = fido(&mut rig, CredKind::FidoChange, "0000", "13579").unwrap_err();
    assert!(e.msg.contains("wrong"), "{}", e.msg);
    fido(&mut rig, CredKind::FidoChange, "2468", "13579").unwrap();
    let Outcome::Unlocked(Ok(())) = rig.call(Cmd::Unlock(UnlockRequest {
        pin: pw("13579"),
        scope: Scope::Passkeys,
    })) else {
        panic!("new pin should unlock")
    };
    fido(&mut rig, CredKind::FidoChange, "13579", "2468").unwrap();
    let Outcome::PgpKeys(r) = rig.call(Cmd::PgpGenerate {
        name: "Test Person".into(),
        email: "test@example.com".into(),
        admin: pw("adminpin99"),
        user: pw("123456"),
        replace: true,
    }) else { panic!("gen") };
    let made = r.unwrap_or_else(|e| panic!("generate: {}", e.msg));
    assert_eq!(made.fingerprint.len(), 40);
    let Outcome::PgpKeys(r) = rig.call(Cmd::PgpExport {
        name: "Test Person".into(),
        email: "test@example.com".into(),
        user: pw("123456"),
    }) else { panic!("export") };
    let again = r.unwrap_or_else(|e| panic!("export: {}", e.msg));
    assert_eq!(again.fingerprint, made.fingerprint);
    if let Ok(dir) = std::env::var("RSK_KEY_OUT") {
        std::fs::write(format!("{dir}/generated.asc"), &made.armored).unwrap();
        std::fs::write(format!("{dir}/exported.asc"), &again.armored).unwrap();
        std::fs::write(format!("{dir}/fingerprint.txt"), &made.fingerprint).unwrap();
    }
    let Outcome::PgpKeys(r) = rig.call(Cmd::PgpGenerate {
        name: "Test Person".into(),
        email: "test@example.com".into(),
        admin: pw("adminpin99"),
        user: pw("123456"),
        replace: false,
    }) else { panic!() };
    assert!(r.unwrap_err().msg.contains("already has keys"));

    let Outcome::Led(r) = rig.call(Cmd::LedRead) else { panic!() };
    eprintln!("led read: {:?}", r.map(|c| c.steady).map_err(|e| e.msg));
}

#[test]
#[ignore]
fn seed_running_emulator() {
    let (Ok(fido), Ok(ccid)) = (std::env::var("RSK_EMU"), std::env::var("RSK_EMU_CCID")) else {
        return;
    };
    let emu = Emu {
        child: Command::new("true").spawn().unwrap(),
        fido,
        ccid,
    };
    let mut rig = Rig::new(emu);
    let mut ctap = rig.raw_ctap();
    set_pin(&mut ctap, "2468");
    enable_audit(&mut ctap, "2468");
    for (rp, user) in [
        ("github.com", "octo-cat"),
        ("github.com", "work-account"),
        ("example.com", "alice"),
        ("accounts.google.com", "sam@example.org"),
    ] {
        make_credential(&mut ctap, "2468", rp, user);
    }
    drop(ctap);
    for (n, kind, algo, touch) in [
        ("GitHub:octo-cat", Kind::Totp, Algo::Sha1, false),
        ("Cloudflare:me@example.org", Kind::Totp, Algo::Sha256, false),
        ("Bank:savings", Kind::Totp, Algo::Sha1, true),
        ("Legacy VPN:sam", Kind::Hotp, Algo::Sha1, false),
    ] {
        let Outcome::OathAdded(r) = rig.call(Cmd::OathPut(draft(n, kind, algo, touch))) else { panic!() };
        r.unwrap();
    }
}
