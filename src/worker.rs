// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use crate::cardpin::{self, CredKind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ciborium::value::Value;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::audit::{self, AuditLog, Verified};
use crate::cbor;
use crate::ccid::{self, Card, TcpCard};
use crate::credman::{self, PasskeyList};
use crate::hid::{self, Control, Ctap, CtapErr, HidLink, Link, TcpLink};
use crate::led::{self, LedConfig, LedSetting};
use crate::model::{DeviceSnapshot, Link as ModelLink};
use crate::oath::{self, Account, Kind, OathErr, Slot};
use crate::otpauth::Draft;
use crate::pin::{self, Retries, Token};
use crate::device;

pub const IDLE_LOCK: Duration = Duration::from_secs(120);
const PRESENCE_POLL: Duration = Duration::from_millis(1500);
const TICK: Duration = Duration::from_millis(250);
pub const TOUCH_WINDOW: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub enum Backend {
    Hardware,
    Emulator { fido: String, ccid: String },
    NoDevice,
}

impl Backend {
    pub fn label(&self) -> Option<String> {
        match self {
            Backend::Hardware => None,
            Backend::Emulator { fido, .. } => Some(format!("EMULATOR {fido}")),
            Backend::NoDevice => Some("NO-DEVICE TEST MODE".to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrKind {
    Plain,
    NeedsUnlock,
    SessionExpired,
    Cancelled,
    MultipleDevices,
    NoDevice,
    Locked,
    NoOathPin,
}

#[derive(Debug, Clone)]
pub struct OpError {
    pub msg: String,
    pub kind: ErrKind,
}

impl OpError {
    fn plain(msg: impl Into<String>) -> Self {
        OpError {
            msg: msg.into(),
            kind: ErrKind::Plain,
        }
    }

    fn of(kind: ErrKind, msg: impl Into<String>) -> Self {
        OpError {
            msg: msg.into(),
            kind,
        }
    }
}

impl From<String> for OpError {
    fn from(s: String) -> Self {
        OpError::plain(s)
    }
}

impl From<OathErr> for OpError {
    fn from(e: OathErr) -> Self {
        let kind = match e {
            OathErr::Locked => ErrKind::Locked,
            OathErr::NoPin => ErrKind::NoOathPin,
            _ => ErrKind::Plain,
        };
        OpError::of(kind, e.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Passkeys,
    Audit,
}

impl Scope {
    pub fn permission(self) -> i64 {
        match self {
            Scope::Passkeys => pin::PERM_CRED_MGMT,
            Scope::Audit => pin::PERM_ACFG,
        }
    }
}

pub struct UnlockRequest {
    pub pin: Zeroizing<String>,
    pub scope: Scope,
}

pub enum Cmd {
    Snapshot,
    Identify,
    Reboot { bootsel: bool },
    Retries,
    Unlock(UnlockRequest),
    Lock,
    ListPasskeys,
    DeletePasskey { credential_id: Vec<u8>, summary: String },
    OathList,
    OathReveal { raw_name: Vec<u8>, kind: Kind, period: u32, touch: bool },
    OathPut(Box<Draft>),
    OathPutMany(Vec<Draft>),
    OathExport { pin: Zeroizing<String> },
    OathSetPin { pin: Zeroizing<String> },
    PgpRead,
    PgpGenerate { name: String, email: String, admin: Zeroizing<String>, user: Zeroizing<String>, replace: bool },
    PgpExport { name: String, email: String, user: Zeroizing<String> },
    PgpSetTouch { admin: Zeroizing<String>, modes: [u8; 3] },
    PgpSetUrl { admin: Zeroizing<String>, url: String },
    CredChange { kind: CredKind, current: Zeroizing<String>, new: Zeroizing<String> },
    OathDelete { raw_name: Vec<u8>, summary: String },
    AuditRead,
    AuditVerify,
    LedRead,
    LedSet(LedSetting),
}

pub struct Request {
    pub id: u64,
    pub cmd: Cmd,
}

#[derive(Debug, Clone)]
pub struct UnlockFailure {
    pub msg: String,
    pub retries: Option<Retries>,
}

#[derive(Debug, Clone)]
pub struct OathRow {
    pub account: Account,
    pub slot: Slot,
}

#[derive(Debug, Clone)]
pub struct OathData {
    pub locked: bool,
    pub version: Option<(u8, u8, u8)>,
    pub rows: Vec<OathRow>,
    pub at_unix: u64,
}

#[derive(Debug, Clone)]
pub struct RevealedCode {
    pub raw_name: Vec<u8>,
    pub digits: u8,
    pub truncated: u32,
    pub at_unix: u64,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub log: AuditLog,
    pub verified: Option<Verified>,
    pub unavailable: bool,
}

pub struct ExportBundle {
    pub drafts: Vec<Draft>,
    pub missed: Vec<(String, String)>,
}

pub enum Outcome {
    Snapshot(Box<DeviceSnapshot>),
    Notice(Result<String, OpError>),
    Retries(Result<Retries, OpError>),
    Unlocked(Result<(), UnlockFailure>),
    Passkeys(Result<PasskeyList, OpError>),
    PasskeyDeleted {
        summary: String,
        result: Result<(), OpError>,
        list: Option<PasskeyList>,
    },
    Oath(Result<OathData, OpError>),
    OathCode(Result<RevealedCode, OpError>),
    OathAdded(Result<String, OpError>),
    OathImported(Vec<(String, Result<(), OpError>)>),
    OathExported(Result<ExportBundle, OpError>),
    OathPinSet(Result<(), OpError>),
    CredChanged { kind: CredKind, result: Result<(), OpError> },
    PgpSettings(Result<crate::pgpcard::PgpSettings, OpError>),
    PgpWritten(Result<(), OpError>),
    PgpKeys(Result<crate::pgpgen::MadeKeys, OpError>),
    OathDeleted { summary: String, result: Result<(), OpError> },
    Audit(Result<AuditLog, OpError>),
    Verify(Result<VerifyReport, OpError>),
    Led(Result<LedConfig, OpError>),
    LedSet(Result<(), OpError>),
    Locked,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SessionInfo {
    pub scope: Option<Scope>,
    pub until: Option<Instant>,
}

pub enum Event {
    Presence { count: usize, ident: String },
    Done { id: u64, outcome: Outcome },
    NeedTouch { id: u64, cancellable: bool },
    Session(SessionInfo),
    IdleLocked,
}

struct Held {
    scope: Scope,
    token: Token,
    last_used: Instant,
}

pub struct Worker {
    backend: Backend,
    rx: Receiver<Request>,
    tx: Sender<Event>,
    repaint: Arc<dyn Fn() + Send + Sync>,
    cancel: Arc<AtomicBool>,
    held: Option<Held>,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn spawn(
    backend: Backend,
    rx: Receiver<Request>,
    tx: Sender<Event>,
    repaint: Arc<dyn Fn() + Send + Sync>,
    cancel: Arc<AtomicBool>,
) {
    std::thread::Builder::new()
        .name("device-worker".into())
        .spawn(move || {
            let mut w = Worker {
                backend,
                rx,
                tx,
                repaint,
                cancel,
                held: None,
            };
            w.run();
        })
        .expect("spawn device worker");
}

fn hid_paths() -> Result<Vec<(String, std::ffi::CString)>, String> {
    let api = hidapi::HidApi::new().map_err(|e| e.to_string())?;
    Ok(api
        .device_list()
        .filter(|d| d.usage_page() == hid::FIDO_USAGE_PAGE)
        .map(|d| (d.path().to_string_lossy().into_owned(), d.path().to_owned()))
        .collect())
}

impl Worker {
    fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        (self.repaint)();
    }

    fn done(&self, id: u64, outcome: Outcome) {
        self.send(Event::Done { id, outcome });
    }

    fn run(&mut self) {
        let mut last_poll: Option<Instant> = None;
        let mut last_ident: Option<(usize, String)> = None;
        loop {
            match self.rx.recv_timeout(TICK) {
                Ok(req) => {
                    self.cancel.store(false, Ordering::SeqCst);
                    self.handle(req);
                    last_poll = None;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.expire_idle();
            if last_poll.is_none_or(|t| t.elapsed() >= PRESENCE_POLL) {
                last_poll = Some(Instant::now());
                let now = self.probe();
                if last_ident.as_ref() != Some(&now) {
                    last_ident = Some(now.clone());
                    if now.0 == 0 {
                        self.drop_tokens();
                    }
                    self.send(Event::Presence {
                        count: now.0,
                        ident: now.1,
                    });
                }
            }
        }
    }

    fn probe(&self) -> (usize, String) {
        match &self.backend {
            Backend::NoDevice => (0, String::new()),
            Backend::Emulator { fido, .. } => (1, fido.clone()),
            Backend::Hardware => match hid_paths() {
                Ok(list) => {
                    let ident = list
                        .iter()
                        .map(|(p, _)| p.clone())
                        .collect::<Vec<_>>()
                        .join(",");
                    (list.len(), ident)
                }
                Err(_) => (0, String::new()),
            },
        }
    }

    fn session(&self) -> SessionInfo {
        SessionInfo {
            scope: self.held.as_ref().map(|h| h.scope),
            until: self.held.as_ref().map(|h| h.last_used + IDLE_LOCK),
        }
    }

    fn drop_tokens(&mut self) {
        if self.held.take().is_some() {
            self.send(Event::Session(self.session()));
        }
    }

    fn expire_idle(&mut self) {
        if self
            .held
            .as_ref()
            .is_some_and(|h| h.last_used.elapsed() >= IDLE_LOCK)
        {
            self.held = None;
            self.send(Event::Session(self.session()));
            self.send(Event::IdleLocked);
        }
    }

    fn token_for(&self, scope: Scope) -> Option<Token> {
        self.held
            .as_ref()
            .filter(|h| h.scope == scope)
            .map(|h| h.token.clone())
    }

    fn open_ctap(&self) -> Result<Ctap, OpError> {
        let link: Box<dyn Link> = match &self.backend {
            Backend::NoDevice => return Err(OpError::of(ErrKind::NoDevice, "No key is connected.")),
            Backend::Emulator { fido, .. } => {
                Box::new(TcpLink::connect(fido).map_err(|e| OpError::of(ErrKind::NoDevice, e))?)
            }
            Backend::Hardware => {
                let paths = hid_paths().map_err(|e| {
                    OpError::of(ErrKind::NoDevice, format!("Cannot enumerate USB devices: {e}"))
                })?;
                match paths.len() {
                    0 => return Err(OpError::of(ErrKind::NoDevice, "No key is connected.")),
                    1 => {}
                    n => {
                        return Err(OpError::of(
                            ErrKind::MultipleDevices,
                            format!("{n} FIDO keys are plugged in. Unplug all but one so this app cannot talk to the wrong key."),
                        ));
                    }
                }
                let api = hidapi::HidApi::new().map_err(|e| OpError::plain(e.to_string()))?;
                let dev = api.open_path(&paths[0].1).map_err(|e| {
                    OpError::plain(format!("Cannot open the key over USB HID: {e}"))
                })?;
                Box::new(HidLink(dev))
            }
        };
        Ctap::open(link).map_err(|e| self.ctap_err(e))
    }

    fn open_card(&self) -> Result<Box<dyn Card>, OpError> {
        match &self.backend {
            Backend::NoDevice => Err(OpError::of(ErrKind::NoDevice, "No key is connected.")),
            Backend::Emulator { ccid, .. } => TcpCard::connect(ccid)
                .map(|c| Box::new(c) as Box<dyn Card>)
                .map_err(|e| OpError::of(ErrKind::NoDevice, e)),
            Backend::Hardware => {
                let mut last = String::new();
                for attempt in 0..3 {
                    match ccid::open_pcsc() {
                        Ok(c) => return Ok(Box::new(c) as Box<dyn Card>),
                        Err(e) => {
                            let retry = e.contains("busy") || e.contains("not answering");
                            last = e;
                            if !retry {
                                break;
                            }
                            if attempt < 2 {
                                std::thread::sleep(Duration::from_millis(400));
                            }
                        }
                    }
                }
                Err(OpError::plain(last))
            }
        }
    }

    fn ctap_err(&self, e: CtapErr) -> OpError {
        match e {
            CtapErr::Status(0x2D) => OpError::of(ErrKind::Cancelled, "Cancelled."),
            CtapErr::Status(0x36) => OpError::of(
                ErrKind::NeedsUnlock,
                "The key needs your PIN for this. Unlock first.",
            ),
            CtapErr::Status(0x33) => OpError::of(
                ErrKind::SessionExpired,
                "The key no longer accepts the PIN session. Unlock again.",
            ),
            CtapErr::Timeout => OpError::plain(
                "The key did not answer in time. If it was waiting for a touch, press the button when it blinks.",
            ),
            other => OpError::plain(other.to_string()),
        }
    }

    fn handle(&mut self, req: Request) {
        let id = req.id;
        let outcome = match req.cmd {
            Cmd::Snapshot => Outcome::Snapshot(Box::new(self.snapshot())),
            Cmd::Identify => Outcome::Notice(device::identify().map_err(OpError::plain)),
            Cmd::Reboot { bootsel } => Outcome::Notice(device::reboot(bootsel).map_err(OpError::plain)),
            Cmd::Retries => Outcome::Retries(self.retries()),
            Cmd::Unlock(u) => Outcome::Unlocked(self.unlock(id, u)),
            Cmd::Lock => {
                self.drop_tokens();
                Outcome::Locked
            }
            Cmd::ListPasskeys => Outcome::Passkeys(self.list_passkeys(id)),
            Cmd::DeletePasskey {
                credential_id,
                summary,
            } => {
                let result = self.delete_passkey(id, &credential_id);
                let list = if result.is_ok() {
                    self.list_passkeys(id).ok()
                } else {
                    None
                };
                Outcome::PasskeyDeleted {
                    summary,
                    result,
                    list,
                }
            }
            Cmd::OathList => Outcome::Oath(self.oath_list()),
            Cmd::OathReveal {
                raw_name,
                kind,
                period,
                touch,
            } => Outcome::OathCode(self.oath_reveal(id, raw_name, kind, period, touch)),
            Cmd::OathPut(d) => Outcome::OathAdded(self.oath_put(&d)),
            Cmd::OathPutMany(ds) => Outcome::OathImported(self.oath_put_many(&ds)),
            Cmd::OathExport { pin } => Outcome::OathExported(self.oath_export(id, &pin)),
            Cmd::PgpGenerate { name, email, admin, user, replace } => Outcome::PgpKeys(
                self.open_card().and_then(|mut c| {
                    crate::pgpgen::generate(c.as_mut(), &name, &email, &admin, &user, replace)
                        .map_err(OpError::plain)
                }),
            ),
            Cmd::PgpExport { name, email, user } => Outcome::PgpKeys(
                self.open_card().and_then(|mut c| {
                    crate::pgpgen::export(c.as_mut(), &name, &email, &user).map_err(OpError::plain)
                }),
            ),
            Cmd::PgpRead => Outcome::PgpSettings(
                self.open_card()
                    .and_then(|mut c| crate::pgpcard::read_settings(c.as_mut()).map_err(OpError::plain)),
            ),
            Cmd::PgpSetTouch { admin, modes } => Outcome::PgpWritten(
                self.open_card()
                    .and_then(|mut c| crate::pgpcard::write_touch(c.as_mut(), &admin, modes).map_err(OpError::plain)),
            ),
            Cmd::PgpSetUrl { admin, url } => Outcome::PgpWritten(
                self.open_card()
                    .and_then(|mut c| crate::pgpcard::write_url(c.as_mut(), &admin, &url).map_err(OpError::plain)),
            ),
            Cmd::CredChange { kind, current, new } => Outcome::CredChanged {
                kind,
                result: if kind.is_fido() {
                    cardpin::check_new(kind, &new)
                        .map_err(OpError::plain)
                        .and_then(|()| self.fido_pin(id, kind, &current, &new))
                } else {
                    self.cred_change(kind, &current, &new)
                },
            },
            Cmd::OathSetPin { pin } => Outcome::OathPinSet(self.oath_set_pin(id, &pin)),
            Cmd::OathDelete { raw_name, summary } => Outcome::OathDeleted {
                summary,
                result: self.oath_delete(&raw_name),
            },
            Cmd::AuditRead => Outcome::Audit(self.audit_read(id)),
            Cmd::AuditVerify => Outcome::Verify(self.audit_verify(id)),
            Cmd::LedRead => Outcome::Led(self.led_read()),
            Cmd::LedSet(setting) => Outcome::LedSet(self.led_set(&setting)),
        };
        self.done(id, outcome);
    }

    fn with_ctl<R>(
        &self,
        id: u64,
        secs: u64,
        f: impl FnOnce(&mut Control<'_>) -> R,
    ) -> R {
        let tx = self.tx.clone();
        let repaint = self.repaint.clone();
        let mut asked = false;
        let mut on_keepalive = move |status: u8| {
            if status == hid::KEEPALIVE_UP_NEEDED && !asked {
                asked = true;
                let _ = tx.send(Event::NeedTouch {
                    id,
                    cancellable: true,
                });
                repaint();
            }
        };
        let mut ctl = hid::simple_control(&self.cancel, secs, &mut on_keepalive);
        f(&mut ctl)
    }

    fn retries(&mut self) -> Result<Retries, OpError> {
        let mut ctap = self.open_ctap()?;
        self.with_ctl(0, 5, |ctl| pin::retries(&mut ctap, ctl))
            .map_err(|e| self.ctap_err(e))
    }

    fn unlock(&mut self, id: u64, u: UnlockRequest) -> Result<(), UnlockFailure> {
        let fail = |msg: String, retries| UnlockFailure { msg, retries };
        if let Err(e) = pin::validate_pin_text(&u.pin) {
            return Err(fail(e, None));
        }
        let mut ctap = self.open_ctap().map_err(|e| fail(e.msg, None))?;
        match self.with_ctl(id, 10, |ctl| {
            pin::get_token(&mut ctap, ctl, &u.pin, u.scope.permission())
        }) {
            Ok(token) => {
                self.held = Some(Held {
                    scope: u.scope,
                    token,
                    last_used: Instant::now(),
                });
                self.send(Event::Session(self.session()));
                Ok(())
            }
            Err(e) => {
                let retries = self
                    .with_ctl(id, 5, |ctl| pin::retries(&mut ctap, ctl))
                    .ok();
                let msg = match &e {
                    CtapErr::Status(0x31) => "That PIN is wrong.".to_string(),
                    other => self.ctap_err(other.clone()).msg,
                };
                Err(fail(msg, retries))
            }
        }
    }

    fn bump(&mut self) {
        if let Some(h) = self.held.as_mut() {
            h.last_used = Instant::now();
        }
        self.send(Event::Session(self.session()));
    }

    fn expire_on(&mut self, e: &OpError) {
        if matches!(e.kind, ErrKind::SessionExpired | ErrKind::NeedsUnlock) {
            self.held = None;
            self.send(Event::Session(self.session()));
        }
    }

    fn list_passkeys(&mut self, id: u64) -> Result<PasskeyList, OpError> {
        let token = self.token_for(Scope::Passkeys).ok_or_else(|| {
            OpError::of(
                ErrKind::NeedsUnlock,
                "Unlock with your PIN to list passkeys.",
            )
        })?;
        let mut ctap = self.open_ctap()?;
        let r = self
            .with_ctl(id, 20, |ctl| credman::list_all(&mut ctap, ctl, &token))
            .map_err(|e| self.ctap_err(e));
        match &r {
            Ok(_) => self.bump(),
            Err(e) => self.expire_on(e),
        }
        r
    }

    fn delete_passkey(&mut self, id: u64, credential_id: &[u8]) -> Result<(), OpError> {
        let token = self
            .token_for(Scope::Passkeys)
            .ok_or_else(|| OpError::of(ErrKind::NeedsUnlock, "Unlock with your PIN first."))?;
        let mut ctap = self.open_ctap()?;
        let r = self
            .with_ctl(id, 20, |ctl| credman::delete(&mut ctap, ctl, &token, credential_id))
            .map_err(|e| self.ctap_err(e));
        match &r {
            Ok(()) => self.bump(),
            Err(e) => self.expire_on(e),
        }
        r
    }

    fn oath_card(&self) -> Result<(Box<dyn Card>, oath::Info), OpError> {
        let mut card = self.open_card()?;
        let info = oath::select(card.as_mut())?;
        Ok((card, info))
    }

    fn oath_list(&mut self) -> Result<OathData, OpError> {
        let (mut card, info) = self.oath_card()?;
        let at = now_unix();
        if info.locked {
            return Ok(OathData {
                locked: true,
                version: info.version,
                rows: Vec::new(),
                at_unix: at,
            });
        }
        let accounts = oath::list(card.as_mut(), false)?;
        let bulk = oath::calc_all(card.as_mut(), false, at)?;
        let mut rows = Vec::with_capacity(accounts.len());
        for account in accounts {
            let mut slot = bulk
                .iter()
                .find(|(n, _)| *n == account.raw_name)
                .map(|(_, s)| *s)
                .unwrap_or(Slot::Unavailable);
            if account.kind == Kind::Totp
                && account.period != oath::DEFAULT_PERIOD
                && matches!(slot, Slot::Code { .. })
            {
                let chal = oath::challenge(at, account.period);
                slot = match oath::calculate(card.as_mut(), false, &account.raw_name, &chal) {
                    Ok((digits, truncated)) => Slot::Code { digits, truncated },
                    Err(_) => Slot::Unavailable,
                };
            }
            rows.push(OathRow { account, slot });
        }
        Ok(OathData {
            locked: false,
            version: info.version,
            rows,
            at_unix: at,
        })
    }

    fn oath_reveal(
        &mut self,
        id: u64,
        raw_name: Vec<u8>,
        kind: Kind,
        period: u32,
        touch: bool,
    ) -> Result<RevealedCode, OpError> {
        let (mut card, info) = self.oath_card()?;
        let at = now_unix();
        let chal = match kind {
            Kind::Totp => oath::challenge(at, period).to_vec(),
            Kind::Hotp => vec![0u8; 8],
        };
        if touch {
            self.send(Event::NeedTouch {
                id,
                cancellable: false,
            });
        }
        let (digits, truncated) = oath::calculate(card.as_mut(), info.locked, &raw_name, &chal)?;
        Ok(RevealedCode {
            raw_name,
            digits,
            truncated,
            at_unix: at,
        })
    }

    fn oath_put(&mut self, d: &Draft) -> Result<String, OpError> {
        let (mut card, info) = self.oath_card()?;
        Ok(oath::put(card.as_mut(), info.locked, d)?)
    }

    fn oath_put_many(&mut self, drafts: &[Draft]) -> Vec<(String, Result<(), OpError>)> {
        let (mut card, info) = match self.oath_card() {
            Ok(v) => v,
            Err(e) => {
                return drafts
                    .iter()
                    .map(|d| (d.name.clone(), Err(e.clone())))
                    .collect();
            }
        };
        let mut out = Vec::with_capacity(drafts.len());
        let mut dead: Option<OpError> = None;
        for d in drafts {
            let label = oath::encode_name(d.issuer.trim(), d.name.trim(), d.kind, d.period);
            if let Some(e) = &dead {
                out.push((label, Err(e.clone())));
                continue;
            }
            match oath::put(card.as_mut(), info.locked, d) {
                Ok(_) => out.push((label, Ok(()))),
                Err(e) => {
                    let rejected = matches!(e, oath::OathErr::Rejected(_));
                    let err = OpError::from(e);
                    if !rejected {
                        dead = Some(err.clone());
                    }
                    out.push((label, Err(err)));
                }
            }
        }
        out
    }

    fn fido_pin(&mut self, id: u64, kind: CredKind, current: &str, new: &str) -> Result<(), OpError> {
        let mut ctap = self.open_ctap()?;
        let r = self.with_ctl(id, 10, |ctl| match kind {
            CredKind::FidoSet => pin::set_pin(&mut ctap, ctl, new),
            _ => pin::change_pin(&mut ctap, ctl, current, new),
        });
        match r {
            Ok(()) => {
                self.held = None;
                self.send(Event::Session(self.session()));
                Ok(())
            }
            Err(CtapErr::Status(0x31)) => {
                let left = self.with_ctl(id, 5, |ctl| pin::retries(&mut ctap, ctl)).ok();
                Err(OpError::plain(match left {
                    Some(r) => format!("That PIN is wrong. {} tries left.", r.left),
                    None => "That PIN is wrong.".to_string(),
                }))
            }
            Err(CtapErr::Status(0x32)) => Err(OpError::plain(
                "The passkey PIN is locked for good. Only a FIDO reset (which erases every passkey) recovers it.",
            )),
            Err(CtapErr::Status(0x34)) => Err(OpError::plain(
                "Too many wrong tries this time. Unplug the key, plug it back in and try again.",
            )),
            Err(CtapErr::Status(0x37)) => Err(OpError::plain(
                "The key's PIN policy refused that PIN (too short, or too simple).",
            )),
            Err(CtapErr::Status(0x35)) => Err(OpError::plain("There is no passkey PIN set yet. Use Set PIN.")),
            Err(e) => Err(self.ctap_err(e)),
        }
    }

    fn cred_change(&mut self, kind: CredKind, current: &str, new: &str) -> Result<(), OpError> {
        cardpin::check_new(kind, new).map_err(OpError::plain)?;
        let mut card = self.open_card()?;
        cardpin::change(card.as_mut(), kind, current, new).map_err(OpError::plain)
    }

    fn oath_set_pin(&mut self, id: u64, pin: &str) -> Result<(), OpError> {
        let (mut card, info) = self.oath_card()?;
        self.send(Event::NeedTouch {
            id,
            cancellable: false,
        });
        Ok(oath::set_pin(card.as_mut(), info.locked, pin)?)
    }

    fn oath_export(&mut self, id: u64, pin: &str) -> Result<ExportBundle, OpError> {
        let (mut card, info) = self.oath_card()?;
        let accounts = oath::list(card.as_mut(), info.locked)?;
        oath::verify_pin(card.as_mut(), pin)?;
        self.send(Event::NeedTouch {
            id,
            cancellable: false,
        });
        oath::export_arm(card.as_mut())?;
        let mut drafts = Vec::with_capacity(accounts.len());
        let mut missed = Vec::new();
        for a in &accounts {
            match oath::export_one(card.as_mut(), a) {
                Ok(d) => drafts.push(d),
                Err(e) => missed.push((a.full_name(), e.to_string())),
            }
        }
        Ok(ExportBundle { drafts, missed })
    }

    fn oath_delete(&mut self, raw_name: &[u8]) -> Result<(), OpError> {
        let (mut card, info) = self.oath_card()?;
        Ok(oath::delete(card.as_mut(), info.locked, raw_name)?)
    }

    fn audit_export(&mut self, id: u64, ctap: &mut Ctap) -> Result<AuditLog, OpError> {
        let token = self.token_for(Scope::Audit);
        let req = Value::Map(match audit::read_request(token.as_ref()) {
            Value::Map(m) => m,
            _ => Vec::new(),
        });
        let r = self
            .with_ctl(id, 35, |ctl| ctap.call(audit::CTAP_VENDOR, Some(&req), ctl))
            .map_err(|e| self.ctap_err(e));
        match r {
            Ok(Some(v)) => {
                if token.is_some() {
                    self.bump();
                }
                let mut log = audit::parse_export(&v).map_err(OpError::plain)?;
                let status = audit::status_request();
                log.enabled = self
                    .with_ctl(id, 5, |ctl| ctap.call(audit::CTAP_VENDOR, Some(&status), ctl))
                    .ok()
                    .flatten()
                    .and_then(|v| audit::parse_status(&v));
                Ok(log)
            }
            Ok(None) => Err(OpError::plain("The key returned an empty journal reply.")),
            Err(e) => {
                self.expire_on(&e);
                Err(e)
            }
        }
    }

    fn audit_read(&mut self, id: u64) -> Result<AuditLog, OpError> {
        let mut ctap = self.open_ctap()?;
        self.audit_export(id, &mut ctap)
    }

    fn audit_verify(&mut self, id: u64) -> Result<VerifyReport, OpError> {
        let mut ctap = self.open_ctap()?;
        let log = self.audit_export(id, &mut ctap)?;
        let token = self.token_for(Scope::Audit);
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let req = audit::checkpoint_request(&nonce, token.as_ref());
        let r = self.with_ctl(id, 35, |ctl| ctap.call(audit::CTAP_VENDOR, Some(&req), ctl));
        match r {
            Ok(Some(v)) => {
                let verified = audit::verify_checkpoint(&v, &nonce, &log).map_err(OpError::plain)?;
                if token.is_some() {
                    self.bump();
                }
                Ok(VerifyReport {
                    log,
                    verified: Some(verified),
                    unavailable: false,
                })
            }
            Ok(None) => Err(OpError::plain("The key returned an empty checkpoint reply.")),
            Err(CtapErr::Status(audit::STATUS_NOT_ALLOWED)) => Ok(VerifyReport {
                log,
                verified: None,
                unavailable: true,
            }),
            Err(e) => {
                let e = self.ctap_err(e);
                self.expire_on(&e);
                Err(e)
            }
        }
    }

    fn led_read(&mut self) -> Result<LedConfig, OpError> {
        let mut card = self.open_card()?;
        Ok(led::read(card.as_mut())?)
    }

    fn led_set(&mut self, setting: &LedSetting) -> Result<(), OpError> {
        let mut card = self.open_card()?;
        Ok(led::set(card.as_mut(), setting)?)
    }

    fn snapshot(&mut self) -> DeviceSnapshot {
        match &self.backend {
            Backend::NoDevice => DeviceSnapshot::default(),
            Backend::Hardware => {
                let mut snap = device::snapshot();
                for _ in 0..2 {
                    if !snap.fido.present || snap.transport.ccid == ModelLink::Present {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                    snap = device::snapshot();
                }
                snap
            }
            Backend::Emulator { .. } => self.emulator_snapshot(),
        }
    }

    fn emulator_snapshot(&mut self) -> DeviceSnapshot {
        let mut snap = DeviceSnapshot::default();
        if let Ok(mut ctap) = self.open_ctap() {
            snap.transport.hid = ModelLink::Present;
            snap.fido.present = true;
            let cancel = AtomicBool::new(false);
            let mut ka = |_: u8| {};
            let mut ctl = hid::simple_control(&cancel, 5, &mut ka);
            if let Ok(Some(v)) = ctap.call(0x04, None, &mut ctl) {
                if let Some(Value::Array(a)) = cbor::get(&v, 1) {
                    snap.fido.versions = a
                        .iter()
                        .filter_map(|x| x.as_text().map(String::from))
                        .collect();
                }
                if let Some(b) = cbor::get(&v, 3).and_then(cbor::as_bytes) {
                    snap.identity.aaguid = Some(cbor::hex(b));
                }
                if let Some(Value::Map(opts)) = cbor::get(&v, 4) {
                    for (k, val) in opts {
                        if let Some(name) = k.as_text() {
                            if name == "clientPin" {
                                snap.fido.client_pin = val.as_bool();
                            }
                            if val.as_bool() == Some(true) {
                                snap.fido.options.push(name.to_string());
                            }
                        }
                    }
                    snap.fido.options.sort();
                }
            }
        }
        snap.identity.product = Some("RS-Key emulator".to_string());
        snap.identity.serial = Some("emulator".to_string());
        if let Ok(mut card) = self.open_card() {
            snap.transport.pcsc = ModelLink::Present;
            snap.transport.ccid = ModelLink::Present;
            let probe = |card: &mut dyn Card, aid: &[u8]| {
                ccid::exchange(card, &ccid::select_apdu(aid))
                    .map(|r| r.ok())
                    .unwrap_or(false)
            };
            snap.applets.oath = Some(probe(card.as_mut(), oath::OATH_AID));
            snap.applets.piv = Some(probe(
                card.as_mut(),
                &[0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00],
            ));
            snap.applets.openpgp = Some(probe(card.as_mut(), &[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01]));
            snap.applets.otp = Some(probe(
                card.as_mut(),
                &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01],
            ));
        }
        snap
    }
}
