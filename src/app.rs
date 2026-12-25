// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use eframe::egui::{self, Key, Modifiers};
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{AuditLog, SiteMap, site_key};
use crate::credman::PasskeyList;
use crate::led::{LedConfig, LedSetting};
use crate::model::DeviceSnapshot;
use crate::oath::{Algo, Kind};
use crate::otpauth::Draft;
use crate::pin::Retries;
use crate::ui::theme::{self, Tone};
use crate::worker::{
    self, Backend, Cmd, ErrKind, Event, OathData, OpError, Outcome, Request, SessionInfo,
    UnlockRequest, VerifyReport, Scope,
};

const AUTO_REFRESH: Duration = Duration::from_secs(10);
const TOAST_LIFETIME: Duration = Duration::from_secs(5);
const KEY_PAGE: &str = "page";
const KEY_AUTO: &str = "auto_refresh";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Overview,
    Security,
    Passkeys,
    Oath,
    Audit,
    Cards,
    Led,
}

impl Page {
    pub const ALL: [Page; 7] = [
        Page::Overview,
        Page::Security,
        Page::Passkeys,
        Page::Oath,
        Page::Audit,
        Page::Cards,
        Page::Led,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Page::Overview => "Overview",
            Page::Security => "Security",
            Page::Passkeys => "Passkeys",
            Page::Oath => "Authenticator codes",
            Page::Audit => "Audit log",
            Page::Cards => "PIV and OpenPGP",
            Page::Led => "LED",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Page::Overview => "Overview",
            Page::Security => "Security",
            Page::Passkeys => "Passkeys",
            Page::Oath => "OATH codes",
            Page::Audit => "Audit log",
            Page::Cards => "PIV / OpenPGP",
            Page::Led => "LED",
        }
    }

    pub fn index(self) -> usize {
        Page::ALL.iter().position(|p| *p == self).unwrap_or(0)
    }
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub text: String,
    pub tone: Tone,
    pub at: Instant,
}

pub struct Inflight {
    pub id: u64,
    pub label: String,
    pub started: Instant,
}

pub struct TouchPrompt {
    pub id: u64,
    pub since: Instant,
    pub cancellable: bool,
    pub label: String,
}

pub enum Action {
    DeletePasskey { credential_id: Vec<u8>, summary: String },
    OathDelete { raw_name: Vec<u8>, summary: String },
    OathPut(Box<Draft>),
    OathImport(Vec<Draft>),
    OathGenerate { raw_name: Vec<u8>, kind: Kind, period: u32, touch: bool },
    LedSet(LedSetting),
    RebootBootsel,
}

pub struct Confirm {
    pub title: String,
    pub lines: Vec<(String, String)>,
    pub warning: Option<String>,
    pub confirm_label: String,
    pub danger: bool,
    pub action: Option<Action>,
}

pub struct UnlockDialog {
    pub pin: Zeroizing<String>,
    pub scope: Scope,
    pub ack: bool,
    pub error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AddMode {
    Uri,
    Manual,
    Migrate,
}

pub struct AddForm {
    pub mode: AddMode,
    pub uri: Zeroizing<String>,
    pub migration: Zeroizing<String>,
    pub scan: Option<std::sync::mpsc::Receiver<Result<Vec<Zeroizing<String>>, String>>>,
    pub notice: Option<String>,
    pub issuer: String,
    pub name: String,
    pub secret: Zeroizing<String>,
    pub show_secret: bool,
    pub kind: Kind,
    pub algo: Algo,
    pub digits: u8,
    pub period: u32,
    pub counter: u32,
    pub touch: bool,
    pub error: Option<String>,
}

impl AddForm {
    pub fn new() -> Self {
        AddForm {
            mode: AddMode::Uri,
            uri: Zeroizing::new(String::new()),
            migration: Zeroizing::new(String::new()),
            scan: None,
            notice: None,
            issuer: String::new(),
            name: String::new(),
            secret: Zeroizing::new(String::new()),
            show_secret: false,
            kind: Kind::Totp,
            algo: Algo::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            touch: false,
            error: None,
        }
    }

    pub fn scrub(&mut self) {
        self.uri.zeroize();
        self.migration.zeroize();
        self.secret.zeroize();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ExportPhase {
    Form,
    SetPin,
    Showing,
}

pub struct ExportState {
    pub phase: ExportPhase,
    pub pin: Zeroizing<String>,
    pub pin2: Zeroizing<String>,
    pub error: Option<String>,
    pub codes: Vec<Zeroizing<String>>,
    pub textures: Vec<egui::TextureHandle>,
    pub index: usize,
    pub notes: Vec<String>,
    pub count: usize,
    pub shown_at: Instant,
}

impl ExportState {
    pub fn new() -> Self {
        ExportState {
            phase: ExportPhase::Form,
            pin: Zeroizing::new(String::new()),
            pin2: Zeroizing::new(String::new()),
            error: None,
            codes: Vec::new(),
            textures: Vec::new(),
            index: 0,
            notes: Vec::new(),
            count: 0,
            shown_at: Instant::now(),
        }
    }

    pub fn scrub(&mut self) {
        self.pin.zeroize();
        self.pin2.zeroize();
        self.codes.clear();
        self.textures.clear();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyMode {
    Generate,
    Export,
}

pub struct PgpKeyDialog {
    pub mode: KeyMode,
    pub name: String,
    pub email: String,
    pub admin: Zeroizing<String>,
    pub user: Zeroizing<String>,
    pub replace_ack: bool,
    pub has_keys: bool,
    pub error: Option<String>,
    pub result: Option<crate::pgpgen::MadeKeys>,
    pub saved: Option<String>,
}

impl PgpKeyDialog {
    pub fn new(mode: KeyMode, has_keys: bool) -> Self {
        PgpKeyDialog {
            mode,
            name: String::new(),
            email: String::new(),
            admin: Zeroizing::new(String::new()),
            user: Zeroizing::new(String::new()),
            replace_ack: false,
            has_keys,
            error: None,
            result: None,
            saved: None,
        }
    }
}

pub struct PgpDialog {
    pub loaded: Option<crate::pgpcard::PgpSettings>,
    pub touch: [u8; 3],
    pub url: String,
    pub admin: Zeroizing<String>,
    pub error: Option<String>,
    pub info: Option<String>,
}

impl PgpDialog {
    pub fn new() -> Self {
        PgpDialog {
            loaded: None,
            touch: [0; 3],
            url: String::new(),
            admin: Zeroizing::new(String::new()),
            error: None,
            info: None,
        }
    }
}

pub struct CredForm {
    pub kind: crate::cardpin::CredKind,
    pub current: Zeroizing<String>,
    pub new: Zeroizing<String>,
    pub confirm: Zeroizing<String>,
    pub error: Option<String>,
}

impl CredForm {
    pub fn new(kind: crate::cardpin::CredKind) -> Self {
        CredForm {
            kind,
            current: Zeroizing::new(String::new()),
            new: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            error: None,
        }
    }

    pub fn scrub(&mut self) {
        self.current.zeroize();
        self.new.zeroize();
        self.confirm.zeroize();
    }
}

pub struct ImportRow {
    pub draft: Draft,
    pub skip: Option<String>,
    pub selected: bool,
    pub replaces: bool,
    pub fixable: bool,
}

pub struct ImportState {
    pub rows: Vec<ImportRow>,
    pub touch_all: bool,
    pub missing_codes: usize,
}

pub struct Revealed {
    pub text: String,
    pub valid_until: Option<u64>,
}

#[derive(Default)]
pub struct PasskeyView {
    pub list: Option<PasskeyList>,
    pub error: Option<String>,
    pub filter: String,
}

#[derive(Default)]
pub struct OathView {
    pub data: Option<OathData>,
    pub error: Option<String>,
    pub filter: String,
    pub revealed: HashMap<Vec<u8>, Revealed>,
    pub add: Option<AddForm>,
    pub import: Option<ImportState>,
    pub export: Option<ExportState>,
    pub loaded_at: Option<Instant>,
}

#[derive(Default)]
pub struct AuditView {
    pub log: Option<AuditLog>,
    pub verify: Option<VerifyReport>,
    pub error: Option<String>,
    pub filter: String,
    pub only_notable: bool,
}

#[derive(Default)]
pub struct LedView {
    pub config: Option<LedConfig>,
    pub error: Option<String>,
    pub status: u8,
    pub color: u8,
    pub brightness: u8,
    pub effect: u8,
    pub speed: u8,
    pub steady: bool,
    pub seeded: bool,
}

pub struct App {
    pub tx: Sender<Request>,
    pub rx: Receiver<Event>,
    pub cancel: Arc<AtomicBool>,
    pub backend_label: Option<String>,
    next_id: u64,
    pub page: Page,
    pub snapshot: Option<DeviceSnapshot>,
    pub attached: Option<usize>,
    pub ident: String,
    pub inflight: Vec<Inflight>,
    pub touch: Option<TouchPrompt>,
    pub session: SessionInfo,
    pub retries: Option<Result<Retries, String>>,
    pub wrong_this_plug: u8,
    pub unlock: Option<UnlockDialog>,
    pub confirm: Option<Confirm>,
    pub cred: Option<CredForm>,
    pub pgp: Option<PgpDialog>,
    pub pgp_keys: Option<PgpKeyDialog>,
    pub passkeys: PasskeyView,
    pub oath: OathView,
    pub audit: AuditView,
    pub led: LedView,
    pub sites: SiteMap,
    pub toasts: Vec<Toast>,
    pub auto_refresh: bool,
    pub last_snapshot: Option<Instant>,
    pub focus_search: bool,
    pub snapshot_pending: bool,
    last_title: String,
    pub started: Instant,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, backend: Backend) -> Self {
        theme::install(&cc.egui_ctx);
        let (req_tx, req_rx) = channel();
        let (ev_tx, ev_rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = cc.egui_ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx.request_repaint());
        let label = backend.label();
        worker::spawn(backend, req_rx, ev_tx, repaint, cancel.clone());
        let mut page = Page::Overview;
        let mut auto_refresh = false;
        if let Some(s) = cc.storage {
            if let Some(i) = s.get_string(KEY_PAGE).and_then(|v| v.parse::<usize>().ok()) {
                page = Page::ALL.get(i).copied().unwrap_or(Page::Overview);
            }
            auto_refresh = s.get_string(KEY_AUTO).as_deref() == Some("1");
        }
        App {
            tx: req_tx,
            rx: ev_rx,
            cancel,
            backend_label: label,
            next_id: 1,
            page,
            snapshot: None,
            attached: None,
            ident: String::new(),
            inflight: Vec::new(),
            touch: None,
            session: SessionInfo::default(),
            retries: None,
            wrong_this_plug: 0,
            unlock: None,
            confirm: None,
            cred: None,
            pgp: None,
            pgp_keys: None,
            passkeys: PasskeyView::default(),
            oath: OathView::default(),
            audit: AuditView::default(),
            led: LedView::default(),
            sites: SiteMap::new(),
            toasts: Vec::new(),
            auto_refresh,
            last_snapshot: None,
            focus_search: false,
            snapshot_pending: false,
            last_title: String::new(),
            started: Instant::now(),
        }
    }

    pub fn busy(&self) -> bool {
        !self.inflight.is_empty()
    }

    pub fn busy_label(&self) -> Option<&str> {
        self.inflight.first().map(|i| i.label.as_str())
    }

    pub fn toast(&mut self, text: impl Into<String>, tone: Tone) {
        self.toasts.push(Toast {
            text: text.into(),
            tone,
            at: Instant::now(),
        });
        if self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
    }

    pub fn copy(&mut self, ctx: &egui::Context, text: &str, what: &str) {
        ctx.copy_text(text.to_string());
        self.toast(format!("{what} copied"), Tone::Info);
    }

    pub fn send(&mut self, cmd: Cmd, label: &str) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.inflight.push(Inflight {
            id,
            label: label.to_string(),
            started: Instant::now(),
        });
        let _ = self.tx.send(Request { id, cmd });
        id
    }

    pub fn pgp_keys_submit(&mut self) {
        let Some(d) = self.pgp_keys.as_mut() else { return };
        d.error = None;
        let (name, email, user) = (d.name.clone(), d.email.clone(), d.user.clone());
        let cmd = match d.mode {
            KeyMode::Generate => Cmd::PgpGenerate {
                name,
                email,
                admin: d.admin.clone(),
                user,
                replace: d.replace_ack,
            },
            KeyMode::Export => Cmd::PgpExport { name, email, user },
        };
        let label = match d.mode {
            KeyMode::Generate => "Making keys on the card",
            KeyMode::Export => "Rebuilding the public key",
        };
        self.send(cmd, label);
    }

    pub fn pgp_open(&mut self) {
        self.pgp = Some(PgpDialog::new());
        self.send(Cmd::PgpRead, "Reading OpenPGP settings");
    }

    pub fn pgp_save_touch(&mut self) {
        let Some(d) = self.pgp.as_mut() else { return };
        d.error = None;
        d.info = None;
        let (admin, modes) = (d.admin.clone(), d.touch);
        self.send(Cmd::PgpSetTouch { admin, modes }, "Saving touch policy");
    }

    pub fn pgp_save_url(&mut self) {
        let Some(d) = self.pgp.as_mut() else { return };
        d.error = None;
        d.info = None;
        let (admin, url) = (d.admin.clone(), d.url.clone());
        self.send(Cmd::PgpSetUrl { admin, url }, "Saving the public key address");
    }

    pub fn cred_submit(&mut self) {
        let Some(f) = self.cred.as_mut() else { return };
        f.error = None;
        if *f.new != *f.confirm {
            f.error = Some("The two new values don't match.".into());
            return;
        }
        if let Err(e) = crate::cardpin::check_new(f.kind, &f.new) {
            f.error = Some(e);
            return;
        }
        let (kind, current, new) = (f.kind, f.current.clone(), f.new.clone());
        self.send(Cmd::CredChange { kind, current, new }, "Changing the PIN");
    }

    pub fn export_start(&mut self) {
        let Some(st) = self.oath.export.as_mut() else { return };
        st.error = None;
        let pin = st.pin.clone();
        self.send(Cmd::OathExport { pin }, "Exporting accounts");
    }

    pub fn export_set_pin(&mut self) {
        let Some(st) = self.oath.export.as_mut() else { return };
        st.error = None;
        if *st.pin != *st.pin2 {
            st.error = Some("The two PINs don't match.".into());
            return;
        }
        let pin = st.pin.clone();
        self.send(Cmd::OathSetPin { pin }, "Setting the OATH PIN");
    }

    pub fn pin_set(&self) -> bool {
        self.snapshot.as_ref().is_some_and(|s| s.pin_set())
    }

    fn unlocked_as(&self, scope: Scope) -> bool {
        self.session.scope == Some(scope) && self.session.until.is_some_and(|t| t > Instant::now())
    }

    pub fn passkeys_unlocked(&self) -> bool {
        self.unlocked_as(Scope::Passkeys)
    }

    pub fn audit_unlocked(&self) -> bool {
        self.unlocked_as(Scope::Audit)
    }

    pub fn any_unlocked(&self) -> bool {
        self.session.scope.is_some() && self.session.until.is_some_and(|t| t > Instant::now())
    }

    pub fn device_ready(&self) -> bool {
        self.attached == Some(1) && self.snapshot.as_ref().is_some_and(|s| s.any_device())
    }

    pub fn refresh_snapshot(&mut self) {
        if self.attached == Some(1) && !self.snapshot_pending {
            self.snapshot_pending = true;
            self.send(Cmd::Snapshot, "Reading the key");
        }
    }

    pub fn refresh_page(&mut self) {
        self.refresh_snapshot();
        match self.page {
            Page::Passkeys if self.passkeys_unlocked() => {
                self.send(Cmd::ListPasskeys, "Reading passkeys");
            }
            Page::Oath => self.load_oath(),
            Page::Led => {
                self.send(Cmd::LedRead, "Reading LED settings");
            }
            _ => {}
        }
    }

    pub fn load_oath(&mut self) {
        if self.attached == Some(1) && !self.inflight.iter().any(|i| i.label == "Reading accounts")
        {
            self.send(Cmd::OathList, "Reading accounts");
        }
    }

    pub fn go(&mut self, page: Page) {
        if self.page == page {
            return;
        }
        self.page = page;
        self.on_enter_page();
    }

    fn on_enter_page(&mut self) {
        if self.attached != Some(1) {
            return;
        }
        match self.page {
            Page::Oath => self.load_oath(),
            Page::Led => {
                if self.led.config.is_none() {
                    self.send(Cmd::LedRead, "Reading LED settings");
                }
            }
            Page::Passkeys => {
                if self.passkeys_unlocked() && self.passkeys.list.is_none() {
                    self.send(Cmd::ListPasskeys, "Reading passkeys");
                }
            }
            _ => {}
        }
    }

    pub fn open_unlock(&mut self, scope: Scope) {
        self.unlock = Some(UnlockDialog {
            pin: Zeroizing::new(String::new()),
            scope,
            ack: false,
            error: None,
        });
        self.retries = None;
        self.send(Cmd::Retries, "Checking PIN attempts");
    }

    pub fn close_unlock(&mut self, ctx: &egui::Context) {
        if let Some(mut u) = self.unlock.take() {
            u.pin.zeroize();
        }
        ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(egui::Id::unique("pin_field")));
    }

    pub fn submit_unlock(&mut self, ctx: &egui::Context) {
        let Some(u) = self.unlock.as_mut() else { return };
        let req = UnlockRequest {
            pin: Zeroizing::new(u.pin.to_string()),
            scope: u.scope,
        };
        u.pin.zeroize();
        u.error = None;
        ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(egui::Id::unique("pin_field")));
        self.send(Cmd::Unlock(req), "Checking your PIN");
    }

    pub fn lock_now(&mut self) {
        self.send(Cmd::Lock, "Locking");
        self.passkeys.list = None;
        self.audit.verify = None;
    }

    pub fn ask(&mut self, c: Confirm) {
        self.confirm = Some(c);
    }

    pub fn run_action(&mut self, action: Action) {
        match action {
            Action::RebootBootsel => {
                self.send(Cmd::Reboot { bootsel: true }, "Rebooting into BOOTSEL");
            }
            Action::DeletePasskey {
                credential_id,
                summary,
            } => {
                self.send(
                    Cmd::DeletePasskey {
                        credential_id,
                        summary,
                    },
                    "Deleting passkey",
                );
            }
            Action::OathDelete { raw_name, summary } => {
                self.send(Cmd::OathDelete { raw_name, summary }, "Deleting account");
            }
            Action::OathPut(d) => {
                self.send(Cmd::OathPut(d), "Adding account");
            }
            Action::OathImport(drafts) => {
                self.send(Cmd::OathPutMany(drafts), "Importing accounts");
            }
            Action::OathGenerate {
                raw_name,
                kind,
                period,
                touch,
            } => {
                self.send(
                    Cmd::OathReveal {
                        raw_name,
                        kind,
                        period,
                        touch,
                    },
                    if touch { "Waiting for touch" } else { "Generating code" },
                );
            }
            Action::LedSet(setting) => {
                self.send(Cmd::LedSet(setting), "Changing LED");
            }
        }
    }

    pub fn cancel_touch(&mut self) {
        if let Some(t) = &self.touch {
            if t.cancellable {
                self.cancel.store(true, Ordering::SeqCst);
            }
        }
        self.touch = None;
    }

    fn reset_device_state(&mut self) {
        self.snapshot = None;
        self.passkeys = PasskeyView::default();
        self.oath.data = None;
        self.oath.error = None;
        self.oath.revealed.clear();
        self.audit = AuditView::default();
        self.led.config = None;
        self.led.seeded = false;
        self.session = SessionInfo::default();
        self.retries = None;
        self.wrong_this_plug = 0;
        self.sites.clear();
        self.snapshot_pending = false;
    }

    fn sync_sites(&mut self) {
        self.sites.clear();
        if let Some(l) = &self.passkeys.list {
            for p in &l.passkeys {
                self.sites.insert(site_key(&p.rp_id), p.rp_id.clone());
            }
        }
    }

    fn fail(&mut self, e: &OpError) {
        match e.kind {
            ErrKind::Cancelled => self.toast("Cancelled", Tone::Muted),
            ErrKind::SessionExpired | ErrKind::NeedsUnlock => {
                self.toast(e.msg.clone(), Tone::Warn)
            }
            _ => self.toast(e.msg.clone(), Tone::Bad),
        }
    }

    pub fn pump(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Event::Presence { count, ident } => self.on_presence(count, ident),
                Event::Session(s) => self.session = s,
                Event::IdleLocked => {
                    self.passkeys.list = None;
                    self.toast("Locked after 2 minutes of inactivity", Tone::Info);
                }
                Event::NeedTouch { id, cancellable } => {
                    let label = self
                        .inflight
                        .iter()
                        .find(|i| i.id == id)
                        .map(|i| i.label.clone())
                        .unwrap_or_else(|| "The key".to_string());
                    self.touch = Some(TouchPrompt {
                        id,
                        since: Instant::now(),
                        cancellable,
                        label,
                    });
                }
                Event::Done { id, outcome } => {
                    self.inflight.retain(|i| i.id != id);
                    if self.touch.as_ref().is_some_and(|t| t.id == id) {
                        self.touch = None;
                    }
                    self.on_outcome(ctx, outcome);
                }
            }
        }
    }

    fn on_presence(&mut self, count: usize, ident: String) {
        let was = self.attached;
        let changed = ident != self.ident;
        self.attached = Some(count);
        self.ident = ident;
        match count {
            0 => {
                if matches!(was, Some(n) if n > 0) {
                    self.toast("Key unplugged", Tone::Muted);
                }
                self.reset_device_state();
                self.unlock = None;
                self.touch = None;
            }
            1 => {
                if changed || was != Some(1) {
                    if matches!(was, Some(0)) || was.is_none() || changed {
                        if was == Some(0) {
                            self.toast("Key connected", Tone::Good);
                        }
                    }
                    self.reset_device_state();
                    self.refresh_snapshot();
                    self.on_enter_page();
                }
            }
            _ => {
                self.reset_device_state();
            }
        }
    }

    fn on_outcome(&mut self, ctx: &egui::Context, outcome: Outcome) {
        match outcome {
            Outcome::Snapshot(s) => {
                self.snapshot_pending = false;
                self.last_snapshot = Some(Instant::now());
                self.snapshot = Some(*s);
            }
            Outcome::Retries(r) => {
                self.retries = Some(match r {
                    Ok(r) => Ok(r),
                    Err(e) => Err(e.msg),
                });
            }
            Outcome::Unlocked(Ok(())) => {
                self.close_unlock(ctx);
                self.wrong_this_plug = 0;
                self.toast("Unlocked", Tone::Good);
                if self.page == Page::Passkeys && self.passkeys_unlocked() {
                    self.send(Cmd::ListPasskeys, "Reading passkeys");
                }
            }
            Outcome::Unlocked(Err(f)) => {
                self.wrong_this_plug = self.wrong_this_plug.saturating_add(1);
                if let Some(r) = f.retries {
                    self.retries = Some(Ok(r));
                }
                if let Some(u) = self.unlock.as_mut() {
                    u.error = Some(f.msg);
                    u.ack = false;
                }
            }
            Outcome::Notice(Ok(msg)) => self.toast(msg, Tone::Good),
            Outcome::Notice(Err(e)) => self.fail(&e),
            Outcome::Locked => {
                self.toast("Locked", Tone::Info);
            }
            Outcome::Passkeys(Ok(list)) => {
                self.passkeys.error = None;
                self.passkeys.list = Some(list);
                self.sync_sites();
            }
            Outcome::Passkeys(Err(e)) => {
                if matches!(e.kind, ErrKind::SessionExpired | ErrKind::NeedsUnlock) {
                    self.passkeys.list = None;
                }
                self.passkeys.error = Some(e.msg);
            }
            Outcome::PasskeyDeleted {
                summary,
                result,
                list,
            } => match result {
                Ok(()) => {
                    self.toast(format!("Deleted passkey: {summary}"), Tone::Good);
                    if let Some(l) = list {
                        self.passkeys.list = Some(l);
                        self.sync_sites();
                    }
                }
                Err(e) => self.fail(&e),
            },
            Outcome::Oath(Ok(data)) => {
                self.oath.error = None;
                self.oath.loaded_at = Some(Instant::now());
                let now = data.at_unix;
                self.oath
                    .revealed
                    .retain(|_, r| r.valid_until.is_none_or(|v| v > now));
                self.oath.data = Some(data);
            }
            Outcome::Oath(Err(e)) => {
                self.oath.loaded_at = Some(Instant::now());
                self.oath.error = Some(e.msg);
            }
            Outcome::OathCode(Ok(code)) => {
                let name = code.raw_name.clone();
                let period = self
                    .oath
                    .data
                    .as_ref()
                    .and_then(|d| d.rows.iter().find(|r| r.account.raw_name == name))
                    .map(|r| (r.account.kind, r.account.period));
                let valid_until = match period {
                    Some((Kind::Totp, p)) => {
                        let p = u64::from(p.max(1));
                        Some((code.at_unix / p + 1) * p)
                    }
                    _ => None,
                };
                self.oath.revealed.insert(
                    code.raw_name,
                    Revealed {
                        text: crate::oath::render_code(code.truncated, code.digits),
                        valid_until,
                    },
                );
            }
            Outcome::OathCode(Err(e)) => self.fail(&e),
            Outcome::OathAdded(Ok(name)) => {
                if let Some(mut f) = self.oath.add.take() {
                    f.scrub();
                }
                self.toast(format!("Added {name}"), Tone::Good);
                self.load_oath();
            }
            Outcome::OathAdded(Err(e)) => {
                if let Some(f) = self.oath.add.as_mut() {
                    f.error = Some(e.msg.clone());
                }
                self.fail(&e);
            }
            Outcome::CredChanged { kind, result } => match result {
                Ok(()) => {
                    if let Some(mut f) = self.cred.take() {
                        f.scrub();
                    }
                    self.toast(format!("{} done", kind.title()), Tone::Good);
                    self.refresh_snapshot();
                }
                Err(e) => {
                    if let Some(f) = self.cred.as_mut() {
                        f.current.zeroize();
                        f.error = Some(e.msg.clone());
                    }
                    self.refresh_snapshot();
                }
            },
            Outcome::PgpSettings(result) => {
                if let Some(d) = self.pgp.as_mut() {
                    match result {
                        Ok(s) => {
                            for i in 0..3 {
                                d.touch[i] = match s.touch[i] {
                                    Some(m) if crate::pgpcard::PgpSettings::touch_editable(Some(m)) => m,
                                    _ => 0,
                                };
                            }
                            d.url = s.url.clone();
                            d.loaded = Some(s);
                        }
                        Err(e) => d.error = Some(e.msg),
                    }
                }
            }
            Outcome::PgpKeys(result) => {
                if let Some(d) = self.pgp_keys.as_mut() {
                    d.admin.zeroize();
                    d.user.zeroize();
                    match result {
                        Ok(m) => {
                            d.result = Some(m);
                            d.error = None;
                        }
                        Err(e) => d.error = Some(e.msg),
                    }
                }
                self.refresh_snapshot();
            }
            Outcome::PgpWritten(result) => {
                if let Some(d) = self.pgp.as_mut() {
                    match result {
                        Ok(()) => {
                            d.admin.zeroize();
                            d.info = Some("Saved.".into());
                        }
                        Err(e) => {
                            d.admin.zeroize();
                            d.error = Some(e.msg);
                        }
                    }
                }
                self.send(Cmd::PgpRead, "Reading OpenPGP settings");
            }
            Outcome::OathExported(result) => match result {
                Ok(bundle) => {
                    let mut notes: Vec<String> = bundle
                        .missed
                        .iter()
                        .map(|(n, e)| format!("{n}: could not be read ({e})"))
                        .collect();
                    let mut ok = Vec::new();
                    for d in &bundle.drafts {
                        let label = crate::oath::encode_name(&d.issuer, &d.name, d.kind, d.period);
                        match crate::migration::exportable(d) {
                            Err(why) => notes.push(format!("{label}: left out, {why}")),
                            Ok(()) => {
                                if d.kind == Kind::Totp && d.period != 30 {
                                    notes.push(format!(
                                        "{label}: uses a {} s period, which Google's format can't carry, so the importer will assume 30 s",
                                        d.period
                                    ));
                                }
                                ok.push(d);
                            }
                        }
                    }
                    let batch_id = (worker::now_unix() & 0x7fff_ffff) as u32;
                    let codes = crate::migration::encode_links(&ok, 4, batch_id);
                    let count = ok.len();
                    if let Some(st) = self.oath.export.as_mut() {
                        st.pin.zeroize();
                        st.pin2.zeroize();
                        st.codes = codes;
                        st.notes = notes;
                        st.count = count;
                        st.index = 0;
                        st.textures.clear();
                        st.shown_at = Instant::now();
                        st.phase = ExportPhase::Showing;
                    }
                }
                Err(e) => {
                    if let Some(st) = self.oath.export.as_mut() {
                        st.pin.zeroize();
                        if e.kind == ErrKind::NoOathPin {
                            st.phase = ExportPhase::SetPin;
                            st.error = Some("This key has no OATH PIN yet. Choose one now.".into());
                        } else {
                            st.error = Some(e.msg.clone());
                        }
                    }
                }
            },
            Outcome::OathPinSet(result) => match result {
                Ok(()) => {
                    if let Some(st) = self.oath.export.as_mut() {
                        st.phase = ExportPhase::Form;
                        st.pin.zeroize();
                        st.pin2.zeroize();
                        st.error = None;
                    }
                    self.toast("OATH PIN set. Enter it to continue the export.", Tone::Good);
                }
                Err(e) => {
                    if let Some(st) = self.oath.export.as_mut() {
                        st.error = Some(e.msg.clone());
                    }
                }
            },
            Outcome::OathImported(results) => {
                self.oath.import = None;
                let total = results.len();
                let failed: Vec<_> = results.iter().filter(|(_, r)| r.is_err()).collect();
                if failed.is_empty() {
                    self.toast(format!("Imported {total} accounts"), Tone::Good);
                } else {
                    self.toast(
                        format!("Imported {} of {total} accounts, {} failed", total - failed.len(), failed.len()),
                        Tone::Warn,
                    );
                    if let Some((name, Err(e))) = failed.first() {
                        self.toast(format!("{name}: {}", e.msg), Tone::Bad);
                    }
                }
                self.load_oath();
            }
            Outcome::OathDeleted { summary, result } => match result {
                Ok(()) => {
                    self.toast(format!("Deleted {summary}"), Tone::Good);
                    self.load_oath();
                }
                Err(e) => self.fail(&e),
            },
            Outcome::Audit(Ok(log)) => {
                self.audit.error = None;
                self.audit.verify = None;
                self.audit.log = Some(log);
            }
            Outcome::Audit(Err(e)) => {
                self.audit.error = Some(e.msg.clone());
                self.fail(&e);
            }
            Outcome::Verify(Ok(report)) => {
                self.audit.error = None;
                self.audit.log = Some(report.log.clone());
                self.audit.verify = Some(report);
            }
            Outcome::Verify(Err(e)) => {
                self.audit.error = Some(e.msg.clone());
                self.fail(&e);
            }
            Outcome::Led(Ok(cfg)) => {
                self.led.error = None;
                self.led.config = Some(cfg);
                if !self.led.seeded {
                    self.led.seeded = true;
                    self.led.steady = cfg.steady;
                    self.seed_led_edit();
                }
            }
            Outcome::Led(Err(e)) => self.led.error = Some(e.msg),
            Outcome::LedSet(Ok(())) => {
                self.toast("LED updated", Tone::Good);
                self.send(Cmd::LedRead, "Reading LED settings");
            }
            Outcome::LedSet(Err(e)) => self.fail(&e),
        }
    }

    pub fn seed_led_edit(&mut self) {
        if let Some(cfg) = &self.led.config {
            let s = cfg.statuses[usize::from(self.led.status.min(3))];
            self.led.color = s.color;
            self.led.brightness = s.brightness;
            self.led.effect = s.effect.unwrap_or(0);
            self.led.speed = s.speed.unwrap_or(0);
        }
    }

    fn window_title(&self) -> String {
        let serial = self
            .snapshot
            .as_ref()
            .and_then(|s| s.identity.serial.clone());
        match (&serial, self.attached) {
            (Some(s), Some(1)) => format!("RS-Key {} - rsk-gui", &s[..s.len().min(16)]),
            (_, Some(1)) => "RS-Key - rsk-gui".to_string(),
            _ => "rsk-gui - no key".to_string(),
        }
    }

    pub fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let typing = ctx.egui_wants_keyboard_input();
        let mut go = None;
        let mut refresh = false;
        let mut lock = false;
        let mut search = false;
        ctx.input_mut(|i| {
            if i.consume_key(Modifiers::NONE, Key::F5) || i.consume_key(Modifiers::COMMAND, Key::R) {
                refresh = true;
            }
            if i.consume_key(Modifiers::COMMAND, Key::L) {
                lock = true;
            }
            if i.consume_key(Modifiers::COMMAND, Key::F) {
                search = true;
            }
            let keys = [
                Key::Num1,
                Key::Num2,
                Key::Num3,
                Key::Num4,
                Key::Num5,
                Key::Num6,
                Key::Num7,
            ];
            for (n, k) in keys.iter().enumerate() {
                if i.consume_key(Modifiers::COMMAND, *k) {
                    go = Page::ALL.get(n).copied();
                }
            }
        });
        let _ = typing;
        if let Some(p) = go {
            self.go(p);
        }
        if refresh {
            self.refresh_page();
        }
        if lock && self.any_unlocked() {
            self.lock_now();
        }
        if search {
            self.focus_search = true;
        }
    }

    pub fn tick(&mut self, ctx: &egui::Context) {
        self.pump(ctx);
        self.toasts.retain(|t| t.at.elapsed() < TOAST_LIFETIME);
        self.handle_shortcuts(ctx);
        let title = self.window_title();
        if title != self.last_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.last_title = title;
        }
        if self.auto_refresh
            && self.attached == Some(1)
            && !self.busy()
            && matches!(self.page, Page::Overview | Page::Security | Page::Cards)
            && self.last_snapshot.is_none_or(|t| t.elapsed() >= AUTO_REFRESH)
        {
            self.refresh_snapshot();
        }
        self.oath_auto_refresh();
        let animating = self.touch.is_some()
            || !self.toasts.is_empty()
            || self.busy()
            || self.session.scope.is_some()
            || (self.page == Page::Oath && self.oath.data.is_some())
            || self.auto_refresh
            || self.attached.is_none();
        if animating {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn oath_auto_refresh(&mut self) {
        if self.page != Page::Oath || self.busy() || self.attached != Some(1) {
            return;
        }
        let Some(data) = &self.oath.data else { return };
        if data.locked {
            return;
        }
        let now = worker::now_unix();
        let due = data
            .rows
            .iter()
            .filter(|r| {
                r.account.kind == Kind::Totp && matches!(r.slot, crate::oath::Slot::Code { .. })
            })
            .map(|r| {
                let p = u64::from(r.account.period.max(1));
                (data.at_unix / p + 1) * p
            })
            .min();
        if let Some(d) = due
            && now >= d
        {
            self.load_oath();
        }
    }

    pub fn save_state(&self, storage: &mut dyn eframe::Storage) {
        storage.set_string(KEY_PAGE, self.page.index().to_string());
        storage.set_string(KEY_AUTO, if self.auto_refresh { "1" } else { "0" }.to_string());
    }
}
