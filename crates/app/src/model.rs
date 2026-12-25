use serde::Serialize;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use sync_engine::{self as engine, Status, time};
use wallet_keys::{Account, Psbt};
use wallet_state::{
    Creation, Session, Source,
    fiat::{Currency, Fiat},
    settings::{Settings, Traffic},
};
use wallet_view::{Page, action};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error("{0}")]
    Airgap(#[from] airgap::Error),
    #[error("{0}")]
    Shared(#[from] multisig::Error),
    #[error("{0}")]
    Wallet(#[from] wallet_state::Error),
    #[error("{0}")]
    Key(#[from] wallet_keys::WalletError),
    #[error("{0}")]
    Sync(#[from] engine::Error),
    #[error("{0}")]
    Snapshot(#[from] bootstrap::Error),
    #[error("{0}")]
    Input(&'static str),
}
pub(crate) type Result<T> = std::result::Result<T, Failure>;
pub(crate) use Failure::Input as Invalid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Screen {
    Welcome,
    Locked,
    RevealWarning,
    Reveal,
    Backup,
    Password,
    ElectrumSeed,
    MultisigIntro,
    Towers,
    TowerReview,
    TowerInfo,
    TowerIntent,
    TowerApproval,
    PrivateRoute,
    PersonalBitcoin,
    PeerData,
    Friends,
    FriendEdit,
    PrivateHome,
    VaultReview,
    SharedHome,
    SharedKeys,
    SharedConfirm,
    SharedReceive,
    SharedPay,
    SharedReview,
    QrExport,
    Home,
    Receive,
    Send,
    Review,
    Signed,
    Coins,
    Coin,
    Settings,
    Fiat,
    Account,
    Network,
    Mobile,
    Usage,
    Backend,
    Switch,
    Provider,
    Lookup,
    Publish,
    Checkpoint,
    Trust,
    Overnight,
    Detail,
    Raw,
    Release,
    Contacts,
    Restore,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Prompt {
    Unlock,
    RevealPassword,
    EnrollBiometry,
    Recovery,
    Passphrase,
    NewPassword,
    RepeatPassword,
    ConfirmWord,
    Watch,
    BackupPassword,
    Destination,
    Amount,
    Rate,
    FiatRate(Currency),
    Sign,
    Txid,
    Peer,
    FilterA,
    FilterB,
    Electrum,
    Broadcast,
    Provider,
    BlockApi,
    ProofApi,
    CheckpointKey,
    Label,
    Height,
    RawHex,
    TowerPaste,
    TowerJoin,
    TowerStatus,
    TowerChallenge,
    TowerAuthorize,
    TowerHardwareSignature,
    TowerCancel,
    TowerRemove,
    PrivateCode,
    PrivateLabel,
    PrivateAmount,
    PrivatePassword,
    PasteRoute,
    ApproveRoute,
    ApproveRelay,
    ApproveI2p,
    ApprovePublic,
    ApproveWireguard,
    ForgetRoute,
    PersonalIpv4,
    PersonalI2p,
    PersonalSave,
    PersonalClear,
    PersonalStart,
    PeerRead(wallet_state::friend::Action),
    Friend(crate::friends::Confirm),
    VaultRegister,
    ShareKey,
    ShareMember,
    ShareThreshold,
    ShareDescriptor,
    ShareCompare,
    ShareConfirm,
    ShareTo,
    ShareAmount,
    ShareFee,
    ShareSign,
    SharePaste,
}
impl Prompt {
    fn uses_wallet_password(self) -> bool {
        use Prompt::*;
        matches!(
            self,
            Unlock
                | RevealPassword
                | Sign
                | TowerJoin
                | TowerStatus
                | TowerChallenge
                | TowerAuthorize
                | TowerCancel
                | TowerRemove
                | VaultRegister
                | PrivatePassword
                | ApproveRoute
                | ApproveRelay
                | ApproveI2p
                | ApprovePublic
                | ApproveWireguard
                | ForgetRoute
                | PersonalStart
                | PersonalSave
                | PersonalClear
                | PeerRead(_)
                | Friend(_)
                | ShareKey
                | ShareConfirm
                | ShareSign
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Import {
    Invitation,
    Vault,
    SharedDescriptor,
    SharedPsbt,
    Wallet,
    Checkpoint,
    Psbt,
    Descriptor,
    Raw,
    OpReturn,
    Coins,
    PersonalRoute,
}
#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Effect {
    #[default]
    None,
    Prompt {
        title: String,
        detail: String,
        field: String,
        initial: String,
        biometric: bool,
    },
    Copy {
        value: String,
    },
    Save {
        name: String,
    },
    Load {
        max: usize,
    },
    Run {
        job: String,
        data: String,
    },
    Stop {
        enabled: bool,
        mobile: bool,
    },
    Schedule {
        enabled: bool,
        mobile: bool,
    },
    /// Return to the unified APK's chain selector. Each chain is a separate
    /// Android process and native library, so switching profiles must cross
    /// the Android Activity boundary rather than mutating the live process.
    SelectNetwork,
    Exit,
    Scan {
        seen: usize,
    },
    Biometric {
        op: String,
    },
}
#[derive(Default)]
pub(crate) struct Setup {
    pub words: Zeroizing<String>,
    pub pass: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub descriptor: String,
    pub challenge: usize,
    pub remaining: u8,
    pub extended: bool,
    pub generated: bool,
    pub electrum: bool,
}
#[derive(Default)]
pub(crate) struct Transfer {
    pub destination: String,
    pub amount: u64,
    pub rate: u64,
    pub inputs: BTreeSet<String>,
    /// The draft is funded only by locally matched BIP352 Taproot receipts and
    /// must use the receipt-key signing path after review.
    pub receipt_spend: bool,
    pub data_scripts: Vec<Zeroizing<Vec<u8>>>,
    pub draft: Option<Psbt>,
    pub reviewed: Option<[u8; 32]>,
    pub signed: Vec<u8>,
    pub cost: Option<crate::cost::Cost>,
    pub raw: Vec<u8>,
}
pub(crate) enum DataDraft {
    Raw(Zeroizing<Vec<u8>>),
    Payment(Box<Transfer>),
}

pub struct Controller {
    pub(crate) risk_acknowledged: bool,
    pub(crate) root: PathBuf,
    pub(crate) screen: Screen,
    pub(crate) wallet: Option<Session>,
    pub(crate) prefs: Settings,
    pub(crate) fiat: Fiat,
    pub(crate) status: Status,
    pub(crate) traffic: Traffic,
    pub(crate) message: String,
    pub(crate) warning: String,
    pub(crate) setup: Setup,
    pub(crate) transfer: Transfer,
    pub(crate) shared: crate::shared::Shared,
    pub(crate) optical: crate::optical::Optical,
    pub(crate) towers: crate::towers::Towers,
    pub(crate) private: crate::private::Private,
    pub(crate) personal_route: crate::personal_route::PersonalRouteState,
    pub(crate) friends: crate::friends::Friends,
    pub(crate) route_card: Option<transport::mesh::Route>,
    pub(crate) pending: Option<Prompt>,
    pub(crate) importing: Option<Import>,
    pub(crate) outgoing: Zeroizing<Vec<u8>>,
    pub(crate) incoming: Zeroizing<Vec<u8>>,
    pub(crate) picker_draft: Option<DataDraft>,
    pub(crate) focus: String,
    pub(crate) txid: String,
    pub(crate) checkpoint_key: String,
    pub(crate) proposed: Option<Source>,
    pub(crate) busy: bool,
    pub(crate) page_number: usize,
    pub(crate) bio: bool,
    pub(crate) bio_full: bool,
    pub(crate) resume_import: Option<Import>,
}
impl Controller {
    pub fn new(root: &Path) -> Self {
        let _ = std::fs::create_dir_all(root);
        let screen = if Session::exists(root) {
            Screen::Locked
        } else {
            Screen::Welcome
        };
        let prefs = Settings::load(root);
        let warning = if prefs.is_err() {
            "Invalid network settings. Network disabled.".into()
        } else {
            String::new()
        };
        Self {
            root: root.into(),
            risk_acknowledged: !harbor_net::MAINNET,
            screen,
            wallet: None,
            prefs: prefs.unwrap_or_default(),
            fiat: Fiat::load(root).unwrap_or_default(),
            status: Status::load(root).unwrap_or_default(),
            traffic: Traffic::load(root).unwrap_or_default(),
            message: String::new(),
            warning,
            setup: Setup::default(),
            shared: Default::default(),
            optical: Default::default(),
            towers: Default::default(),
            private: Default::default(),
            personal_route: Default::default(),
            friends: Default::default(),
            route_card: None,
            transfer: Transfer {
                rate: 1,
                ..Default::default()
            },
            pending: None,
            importing: None,
            outgoing: Zeroizing::new(Vec::new()),
            incoming: Zeroizing::new(Vec::new()),
            picker_draft: None,
            focus: String::new(),
            txid: String::new(),
            checkpoint_key: String::new(),
            proposed: None,
            busy: false,
            page_number: 0,
            bio: root.join("biometric.grant").is_file() || root.join("biometric.wallet").is_file(),
            bio_full: root.join("biometric.wallet").is_file(),
            resume_import: None,
        }
    }
    pub(crate) fn session(&self) -> Result<&Session> {
        self.wallet
            .as_ref()
            .ok_or(Invalid("Unlock the wallet first."))
    }
    pub(crate) fn session_mut(&mut self) -> Result<&mut Session> {
        self.wallet
            .as_mut()
            .ok_or(Invalid("Unlock the wallet first."))
    }
    pub fn foreground(&mut self) {
        self.status = Status::load(&self.root).unwrap_or_default();
        self.traffic = Traffic::load(&self.root).unwrap_or_default();
        self.prefs = Settings::load(&self.root).unwrap_or_default();
        self.fiat = Fiat::load(&self.root).unwrap_or_default();
        let worker_idle = !self.status.running;
        if let Some(wallet) = self.wallet.as_mut() {
            let responses = wallet.consume_tower_responses(time());
            match engine::consume(wallet) {
                Ok(n) if n > 0 => {
                    self.message = "Scan results accepted.".into();
                    if worker_idle && let Err(error) = engine::prepare(wallet) {
                        self.warning = error.to_string();
                    }
                }
                Err(e) => self.warning = e.to_string(),
                _ => (),
            }
            match responses {
                Ok(responses) if !responses.is_empty() => self.accept_tower_receipts(responses),
                Err(e) => self.warning = e.to_string(),
                _ => (),
            }
        }
    }
    pub fn lock(&mut self) {
        self.wallet = None;
        self.shared = Default::default();
        self.optical = Default::default();
        self.towers = Default::default();
        self.friends = Default::default();
        self.clear_private_pending();
        self.personal_route = Default::default();
        self.route_card = None;
        self.resume_import = None;
        self.pending = None;
        self.setup = Setup::default();
        self.transfer = Transfer {
            rate: 1,
            ..Default::default()
        };
        self.focus.zeroize();
        self.txid.zeroize();
        self.incoming.zeroize();
        self.outgoing.zeroize();
        self.picker_draft = None;
        self.importing = None;
        self.checkpoint_key.clear();
        self.proposed = None;
        self.busy = false;
        self.go(if Session::exists(&self.root) {
            Screen::Locked
        } else {
            Screen::Welcome
        });
    }
    /// Lock even for the Android file picker. Retain only the explicitly
    /// requested export, import identity, unsigned data-output draft, and
    /// selected public route path.
    pub fn pause_for_picker(&mut self) {
        let kind = self.importing.take();
        let export = std::mem::take(&mut self.outgoing);
        let pin = std::mem::take(&mut self.checkpoint_key);
        let outer_path = self.personal_route.outer_path;
        let draft = if kind == Some(Import::OpReturn) {
            std::mem::take(&mut self.picker_draft)
        } else {
            None
        };
        self.lock();
        self.picker_draft = draft;
        self.personal_route.outer_path = outer_path;
        self.outgoing = export;
        self.checkpoint_key = pin;
        self.importing = kind;
    }
    pub fn biometric(&mut self, data: &[u8]) -> Effect {
        if !self.risk_acknowledged || self.screen != Screen::Locked || !self.bio {
            return Effect::None;
        }
        let r = match Session::open_grant(&self.root, data) {
            Ok(wallet) => self.open(wallet),
            Err(_) => Err(Invalid(
                "Quick unlock unavailable. Use your wallet password.",
            )),
        };
        self.finish(r)
    }
    pub fn biometric_answer(&mut self, data: &[u8]) -> Effect {
        let Some(prompt) = self.pending else {
            return Effect::None;
        };
        if !prompt.uses_wallet_password() || !self.bio_full {
            return Effect::None;
        }
        if prompt == Prompt::Unlock && self.wallet.is_none() {
            return match Session::open_grant(&self.root, data) {
                Ok(wallet) => {
                    self.pending = None;
                    let result = self.open(wallet);
                    self.finish(result)
                }
                Err(_) => {
                    self.warning =
                        "Biometric authorization did not match this wallet. Enter the wallet password."
                            .into();
                    Effect::None
                }
            };
        }
        let password = match self
            .wallet
            .as_ref()
            .and_then(|session| session.password_from_grant(data).ok())
        {
            Some(password) => password,
            None => {
                self.warning =
                    "Biometric authorization did not match this wallet. Enter the wallet password."
                        .into();
                return Effect::None;
            }
        };
        self.answer(&password)
    }
    pub fn biometric_state(&mut self, success: bool) {
        self.bio = self.root.join("biometric.grant").is_file()
            || self.root.join("biometric.wallet").is_file();
        self.bio_full = self.root.join("biometric.wallet").is_file();
        self.outgoing.zeroize();
        if success {
            self.message = if self.bio {
                "Quick unlock enabled."
            } else {
                "Quick unlock disabled."
            }
            .into();
        } else {
            self.warning =
                "Quick unlock unavailable or canceled. Password unlock still works.".into();
        }
    }
    pub fn take_output(&mut self) -> Zeroizing<Vec<u8>> {
        std::mem::take(&mut self.outgoing)
    }
    pub fn sensitive(&self) -> bool {
        matches!(
            self.screen,
            Screen::Reveal | Screen::Backup | Screen::Password | Screen::TowerReview
        ) || self.personal_route.pending.is_some()
            || self.private_qr()
    }
    pub fn idle(&self) -> bool {
        self.wallet.is_none() && self.pending.is_none() && self.screen != Screen::Backup
    }
    pub(crate) fn go(&mut self, next: Screen) {
        if self.screen == Screen::Reveal && next != Screen::Reveal {
            self.setup = Setup::default();
        }
        if next != Screen::PrivateHome {
            self.clear_private_pending();
        }
        if next != Screen::PersonalBitcoin {
            self.personal_route.pending = None;
        }
        if !matches!(
            next,
            Screen::Friends | Screen::FriendEdit | Screen::QrExport
        ) {
            self.friends = Default::default();
        } else if next == Screen::Friends {
            self.friends.edit = None;
        }
        if next != Screen::PrivateRoute {
            self.route_card = None;
        }
        if self.screen == Screen::TowerApproval && next != Screen::TowerApproval {
            self.clear_approval();
        }
        if self.screen == Screen::TowerReview && next != Screen::TowerReview {
            self.towers.invite = None;
        }
        if matches!(
            self.screen,
            Screen::VaultReview | Screen::TowerIntent | Screen::TowerApproval
        ) && !matches!(
            next,
            Screen::VaultReview | Screen::TowerIntent | Screen::TowerApproval
        ) {
            self.towers.vault = None;
        }
        if self.screen != next {
            self.optical.scan = None;
        }
        if self.screen == Screen::QrExport && next != Screen::QrExport {
            self.optical = Default::default();
        }
        self.screen = next;
        self.page_number = 0;
        self.message.clear();
        self.warning.clear();
    }
    pub fn page(&self) -> Page {
        if !self.risk_acknowledged {
            return Page {
                mode:wallet_view::Mode::Warning,
                heading:"Mainnet".into(),
                intro:"This build uses real bitcoin. Payments are irreversible.".into(),
                value:"You could lose the entire balance.".into(),
                banner:"Harbor has not had an independent security audit. Its node, signing and recovery code may contain errors. Never import a funded seed or deposit your savings. Use Testnet4 for testing.".into(),
                primary:"I understand the risk".into(),
                secondary:"Exit Harbor".into(),
                ..Page::default()
            };
        }
        match self.render() {
            Ok(mut page) => {
                if harbor_net::MAINNET {
                    let risk = match self.screen {
                        Screen::Receive | Screen::SharedReceive => {
                            "MAINNET · Deposits are real bitcoin. Verify this address independently."
                        }
                        Screen::Review
                        | Screen::PrivateHome
                        | Screen::SharedReview
                        | Screen::Publish
                        | Screen::Signed
                        | Screen::Raw
                        | Screen::QrExport => {
                            "MAINNET · A signed payment can spend real bitcoin. Check every output and the fee."
                        }
                        Screen::Restore
                        | Screen::Backup
                        | Screen::Password
                        | Screen::ElectrumSeed => {
                            "MAINNET · Use a separate, dedicated wallet. Never enter your savings seed."
                        }
                        _ => "",
                    };
                    if !risk.is_empty() {
                        if !page.banner.is_empty() {
                            page.banner.push('\n');
                        }
                        page.banner.push_str(risk);
                    }
                }
                if !self.warning.is_empty() {
                    if !page.banner.is_empty() {
                        page.banner.push('\n');
                    }
                    page.banner.push_str(&self.warning);
                }
                if !self.message.is_empty() {
                    page.message = self.message.clone();
                }
                page.busy = self.busy;
                page
            }
            Err(error) => Page {
                heading: "Wallet paused".into(),
                banner: error.to_string(),
                back: true,
                unlocked: self.wallet.is_some(),
                ..Default::default()
            },
        }
    }
    pub(crate) fn finish(&mut self, result: Result<Effect>) -> Effect {
        match result {
            Ok(e) => e,
            Err(e) => {
                self.warning = e.to_string();
                Effect::None
            }
        }
    }
    pub fn act(&mut self, id: i32) -> Effect {
        if !self.risk_acknowledged {
            return match id {
                action::PRIMARY => {
                    self.risk_acknowledged = true;
                    Effect::None
                }
                action::BACK | action::SECONDARY => Effect::Exit,
                _ => Effect::None,
            };
        }
        if id == action::LOCK {
            self.lock();
            return Effect::None;
        }
        if self.busy || self.pending.is_some() {
            return Effect::None;
        }
        self.message.clear();
        self.warning.clear();
        let result = self.action(id);
        self.finish(result)
    }
    pub fn cancel(&mut self) {
        self.optical.scan = None;
        if matches!(
            self.pending,
            Some(Prompt::NewPassword | Prompt::RepeatPassword | Prompt::Passphrase)
        ) || (self.screen == Screen::Welcome && self.pending.is_some())
        {
            if self.screen == Screen::Password {
                if !self.setup.generated {
                    self.setup.password.zeroize();
                }
            } else if self.screen == Screen::Backup {
                self.lock();
            } else {
                self.setup = Setup::default();
            }
        }
        self.pending = None;
        self.clear_private_pending();
        self.personal_route.pending = None;
        self.importing = None;
        self.resume_import = None;
        self.incoming.zeroize();
        self.outgoing.zeroize();
        self.picker_draft = None;
    }
    pub fn answer(&mut self, value: &str) -> Effect {
        let Some(prompt) = self.pending.take() else {
            return Effect::None;
        };
        self.message.clear();
        self.warning.clear();
        let result = self.respond(prompt, value);
        if result.is_err() && matches!(self.screen, Screen::Welcome | Screen::Restore) {
            self.setup = Setup::default();
            self.incoming.zeroize();
        }
        self.finish(result)
    }
    pub fn imported(&mut self, bytes: Vec<u8>) -> Effect {
        let Some(kind) = self.importing.take() else {
            return Effect::None;
        };
        if self.wallet.is_none()
            && Session::exists(&self.root)
            && !matches!(kind, Import::Wallet | Import::Descriptor)
        {
            self.resume_import = Some(kind);
            self.incoming = Zeroizing::new(bytes);
            self.message = "Unlock to finish importing this file.".into();
            return Effect::None;
        }
        let result = self.import(kind, bytes);
        self.finish(result)
    }
    pub(crate) fn ask(
        &mut self,
        which: Prompt,
        title: &str,
        detail: &str,
        field: &str,
        initial: &str,
    ) -> Effect {
        self.pending = Some(which);
        Effect::Prompt {
            title: if harbor_net::MAINNET {
                format!("Mainnet · {title}")
            } else {
                title.into()
            },
            detail: detail.into(),
            field: field.into(),
            initial: initial.into(),
            biometric: self.bio_full && field == "password" && which.uses_wallet_password(),
        }
    }
    pub(crate) fn load(&mut self, kind: Import) -> Effect {
        self.importing = Some(kind);
        let max = match kind {
            Import::Invitation => wallet_state::towers::MAX_INVITE,
            Import::Vault => wallet_state::towers::MAX_RESPONSE,
            Import::Wallet => 32 << 20,
            Import::Checkpoint => bootstrap::MAX_FILE,
            Import::Descriptor | Import::SharedDescriptor => 8192,
            Import::SharedPsbt => 1_500_000,
            Import::Psbt | Import::Raw => 8_000_000,
            Import::OpReturn => 1_000_000,
            Import::PersonalRoute => 16_384,
            Import::Coins => 0,
        };
        Effect::Load { max }
    }
    pub(crate) fn save(&mut self, name: &str, bytes: Vec<u8>) -> Effect {
        self.outgoing = Zeroizing::new(bytes);
        Effect::Save {
            name: name.replace("testnet4", harbor_net::NAME),
        }
    }
    fn action(&mut self, id: i32) -> Result<Effect> {
        use Screen::*;
        if id == action::BACK {
            if matches!(self.screen, Welcome | Locked) {
                return Ok(Effect::Exit);
            }
            if matches!(self.screen, Backup | Password) {
                self.lock();
                return Ok(Effect::None);
            }
            let next = match self.screen {
                Home => {
                    self.lock();
                    return Ok(Effect::None);
                }
                QrExport => self.optical_return(),
                Reveal | RevealWarning => Account,
                PrivateHome => Home,
                Mobile | Backend | Provider | Overnight => Network,
                Switch => Backend,
                Trust => Checkpoint,
                Lookup => Provider,
                Publish => Signed,
                TowerReview | TowerInfo => Towers,
                TowerApproval => TowerIntent,
                VaultReview | PrivateRoute | PeerData | Friends | TowerIntent => TowerInfo,
                PersonalBitcoin => Backend,
                FriendEdit => Friends,
                Usage | Account | Network | Checkpoint | SharedHome | Towers | Fiat => Settings,
                SharedKeys | SharedReceive | SharedPay | SharedReview => SharedHome,
                SharedConfirm
                    if self
                        .wallet
                        .as_ref()
                        .is_some_and(|s| s.book().shared.is_none())
                        && !self.shared.members.is_empty() =>
                {
                    SharedKeys
                }
                SharedConfirm => SharedHome,
                Review | Raw => Send,
                Coin => Coins,
                Release => Coin,
                Contacts => Receive,
                Restore | ElectrumSeed | MultisigIntro => Welcome,
                _ => Home,
            };
            self.go(next);
            return Ok(Effect::None);
        }
        if self.wallet.is_none() {
            return self.setup_action(id);
        }
        if (10..=14).contains(&id) {
            self.go([Home, Receive, Send, Coins, Settings][(id - 10) as usize]);
            self.foreground();
            return Ok(Effect::None);
        }
        if id == 90 {
            self.page_number = self.page_number.saturating_add(1);
            return Ok(Effect::None);
        }
        if id == 91 {
            self.page_number = self.page_number.saturating_sub(1);
            return Ok(Effect::None);
        }
        match self.screen {
            QrExport => return self.optical_action(id),
            Fiat => return self.fiat_action(id),
            Review | SharedReview if id == 204 => return self.optical_open(airgap::Format::Ur),
            Review | SharedReview if id == 205 => return self.optical_open(airgap::Format::Bbqr),
            Review | SharedReview | Send | SharedHome if id == 203 => {
                return Ok(self.scan(airgap::Kind::Psbt));
            }
            Send if id == 202 => return Ok(self.scan(airgap::Kind::Payment)),
            PeerData => return self.peer_data_action(id),
            Friends | FriendEdit => return self.friend_action(id),
            PrivateRoute => return self.route_action(id),
            PersonalBitcoin => return self.personal_route_action(id),
            PrivateHome => return self.private_action(id),
            Towers | TowerReview | TowerInfo | TowerIntent | TowerApproval | VaultReview => {
                return self.tower_action(id);
            }
            SharedHome | SharedKeys | SharedConfirm | SharedReceive | SharedPay | SharedReview => {
                return self.shared_action(id);
            }
            Home => match id {
                139 => self.go(SharedHome),
                250 => self.go(PrivateHome),
                35 => return self.start_sync(),
                36 => self.go(Network),
                x if x >= 1000 => {
                    self.txid = self
                        .session()?
                        .book()
                        .activity
                        .iter()
                        .rev()
                        .nth((x - 1000) as usize)
                        .ok_or(Invalid("Transaction no longer available."))?
                        .txid
                        .clone();
                    self.go(Detail);
                }
                _ => (),
            },
            Detail => match id {
                3 => {
                    return Ok(Effect::Copy {
                        value: self.txid.clone(),
                    });
                }
                4 => self.go(Lookup),
                _ => (),
            },
            Receive => match id {
                3 => {
                    return Ok(Effect::Copy {
                        value: self.session()?.book().address(self.session()?.account())?,
                    });
                }
                4 => {
                    self.session_mut()?.edit(|b| b.next_receive())?;
                    self.refresh_watch()?;
                    self.message = "New address reserved.".into();
                }
                39 => self.go(Contacts),
                _ => (),
            },
            Contacts => {
                if id >= 1000 {
                    let address = self.session()?.account().address(0, (id - 1000) as u32)?;
                    return Ok(Effect::Copy { value: address });
                }
            }
            Send | Review | Signed | Coins | Coin | Release | Raw | Publish => {
                return self.transfer_action(id);
            }
            _ => return self.settings_action(id),
        }
        Ok(Effect::None)
    }
    fn setup_action(&mut self, id: i32) -> Result<Effect> {
        use Screen::*;
        if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY
            && matches!(
                (self.screen, id),
                (Welcome, 20 | 26 | 27)
                    | (ElectrumSeed, 3 | 4)
                    | (MultisigIntro, 3)
                    | (Restore, 23 | 28)
            )
        {
            return Err(Invalid(
                "This Mainnet profile requires an external hardware signer; local recovery phrases are disabled.",
            ));
        }
        match (self.screen,id){
            (Locked,4) if self.bio=>Ok(Effect::Biometric{op:"unlock".into()}),
            (Locked,3)=>Ok(self.ask(Prompt::Unlock,"Unlock Harbor","Wallet password","password","")),
            (Locked,5)=>Ok(self.scan(airgap::Kind::WalletPassword)),
            (Restore,201)=>Ok(self.scan(airgap::Kind::Account)),
            (Welcome,26)=>{self.go(ElectrumSeed);Ok(Effect::None)}
            (Welcome,27)=>{self.go(MultisigIntro);Ok(Effect::None)}
            (MultisigIntro,3)=>{self.go(ElectrumSeed);Ok(Effect::None)}
            (MultisigIntro,4)=>{self.go(Restore);Ok(Effect::None)}
            (ElectrumSeed,3)=>{
                self.setup=Setup{words:Zeroizing::new(wallet_keys::generate_electrum_mnemonic()?),electrum:true,..Default::default()};
                self.go(Backup);
                Ok(Effect::None)
            }
            (ElectrumSeed,4)|(Restore,28)=>{
                self.setup=Setup{electrum:true,..Default::default()};
                Ok(self.ask(Prompt::Recovery,"Electrum recovery phrase","Native Electrum SegWit words. Never reuse a funded seed.","words",""))
            }
            (Welcome,20)=>{
                self.setup=Setup{words:Zeroizing::new(wallet_keys::generate_mnemonic()?),..Default::default()};
                self.go(Backup);
                Ok(Effect::None)
            }
            (Welcome,21)=>{self.go(Restore);Ok(Effect::None)}
            (Welcome,22)=>Ok(self.ask(Prompt::Watch,"Hardware or watch-only","Paste a BIP84 wpkh descriptor with checksum or an account extended public key for this network. Keep private keys on the signer.","long","")),
            (Password,3) if self.setup.generated=>Ok(self.ask(Prompt::RepeatPassword,"Confirm generated password","Enter the saved password exactly as shown. The QR and text are the same credential.","password","")),
            (Password,4)=>{self.setup.generated=false; self.setup.password.zeroize();Ok(self.ask(Prompt::NewPassword,"Choose your password","Use at least 12 characters. If you forget it, you need your recovery backup.","password",""))}
            (Password,29)=>self.password(),
            (Backup,3)=>{
                self.setup.remaining=2;
                self.challenge()
            }
            (Restore,23)=>{self.setup=Setup::default();Ok(self.ask(Prompt::Recovery,"BIP39 recovery phrase","Use a dedicated wallet. Never enter a recovery phrase from a funded wallet.","words",""))},
            (Restore,24)=>Ok(self.load(Import::Wallet)),
            (Restore,25)=>Ok(self.load(Import::Descriptor)),
            _=>Ok(Effect::None)
        }
    }
    fn challenge(&mut self) -> Result<Effect> {
        let count = self.setup.words.split_whitespace().count();
        if count < 2 {
            return Err(Invalid("Create a new recovery phrase."));
        }
        let mut index =
            getrandom::u32().map_err(|_| Invalid("Entropy unavailable."))? as usize % count;
        if index == self.setup.challenge {
            index = (index + 1) % count;
        }
        self.setup.challenge = index;
        Ok(self.ask(
            Prompt::ConfirmWord,
            &format!("Enter word {}", index + 1),
            "Check the copy you wrote down.",
            "words",
            "",
        ))
    }
    fn password(&mut self) -> Result<Effect> {
        self.setup.password =
            crate::password::generate().ok_or(Invalid("Secure password generation failed."))?;
        self.setup.generated = true;
        self.go(Screen::Password);
        Ok(Effect::None)
    }
    fn open(&mut self, wallet: Session) -> Result<Effect> {
        self.setup = Setup::default();
        self.wallet = Some(wallet);
        self.go(Screen::Home);
        self.foreground();
        if self.session()?.book().source != self.prefs.source {
            self.prefs.source = self.session()?.book().source;
            self.prefs.save(&self.root)?;
        }
        self.refresh_watch()?;
        if let Some(kind) = self.resume_import.take() {
            let wire = std::mem::take(&mut *self.incoming);
            if kind == Import::Coins {
                self.importing = Some(kind);
                return Ok(Effect::Biometric { op: "coins".into() });
            }
            return self.import(kind, wire);
        }
        Ok(Effect::None)
    }
    pub(crate) fn watch_input(&mut self, input: &str) -> Result<Effect> {
        let s = input.trim();
        if s.len() > 2048 {
            return Err(Invalid("Descriptor too long."));
        }
        let account = if s.starts_with(harbor_net::XPUB_TEXT) {
            Account::from_tpub(s)?
        } else {
            Account::from_descriptor(s)?
        };
        self.setup = Setup {
            descriptor: account.descriptor(0)?,
            ..Default::default()
        };
        self.password()
    }
    fn respond(&mut self, p: Prompt, value: &str) -> Result<Effect> {
        use Prompt::*;
        match p {
            EnrollBiometry => {
                self.outgoing = self.session()?.wallet_password_grant(value)?;
                Ok(Effect::Biometric {
                    op: "enroll".into(),
                })
            }
            RevealPassword => {
                let (words, extended) = self.session()?.recovery_words(value)?;
                self.setup = Setup {
                    words,
                    extended,
                    ..Default::default()
                };
                self.go(Screen::Reveal);
                Ok(Effect::None)
            }
            Unlock => self.open(Session::open(&self.root, value)?),
            ConfirmWord => {
                if self
                    .setup
                    .words
                    .split_whitespace()
                    .nth(self.setup.challenge)
                    != Some(value.trim())
                {
                    return Err(Invalid(
                        "Word did not match. Check your written copy and try again.",
                    ));
                }
                self.setup.remaining = self.setup.remaining.saturating_sub(1);
                if self.setup.remaining > 0 {
                    return self.challenge();
                }
                self.password()
            }
            Recovery => {
                if value.len() > 1024 {
                    return Err(Invalid("Invalid recovery phrase."));
                }
                self.setup = Setup {
                    words: Zeroizing::new(value.trim().into()),
                    electrum: self.setup.electrum,
                    ..Default::default()
                };
                Ok(self.ask(Passphrase,if self.setup.electrum{"Electrum seed extension"}else{"BIP39 passphrase"},"Leave blank if this wallet had no additional passphrase. A different entry opens a different wallet.","password",""))
            }
            Passphrase => {
                if value.len() > 512 {
                    return Err(Invalid("Passphrase too long."));
                }
                if self.setup.electrum {
                    wallet_keys::restore_electrum_mnemonic(&self.setup.words, value)?;
                } else {
                    wallet_keys::restore_mnemonic(&self.setup.words, value)?;
                }
                self.setup.pass = Zeroizing::new(value.into());
                self.password()
            }
            Watch => self.watch_input(value),
            NewPassword => {
                if value.chars().count() < 12
                    || value.len() > wallet_keys::MAX_WALLET_PASSWORD_BYTES
                {
                    return Err(Invalid(
                        "Use at least 12 characters and at most 65,535 UTF-8 bytes.",
                    ));
                }
                self.setup.password = Zeroizing::new(value.into());
                Ok(self.ask(
                    RepeatPassword,
                    "Confirm password",
                    "Enter the same wallet password again.",
                    "password",
                    "",
                ))
            }
            RepeatPassword => {
                if value.is_empty() || value != self.setup.password.as_str() {
                    if !self.setup.generated {
                        self.setup.password.zeroize();
                    }
                    return Err(Invalid("Passwords did not match. Try again."));
                }
                let kind = if self.setup.electrum {
                    Creation::Electrum {
                        words: &self.setup.words,
                        passphrase: &self.setup.pass,
                    }
                } else if self.setup.descriptor.is_empty() {
                    Creation::Software {
                        words: &self.setup.words,
                        passphrase: &self.setup.pass,
                    }
                } else {
                    Creation::Watch {
                        descriptor_or_tpub: &self.setup.descriptor,
                    }
                };
                let wallet = Session::create(&self.root, kind, value)?;
                self.open(wallet)
            }
            BackupPassword => {
                let backup = std::mem::take(&mut self.incoming);
                self.open(Session::import_backup(&self.root, &backup, value)?)
            }
            Destination | Amount | Rate | Sign | Label | RawHex => self.transfer_input(p, value),
            FiatRate(currency) => self.fiat_input(currency, value),
            PeerRead(task) => self.peer_data_input(task, value),
            Friend(which) => self.friend_input(which, value),
            PasteRoute | ApproveRoute | ApproveRelay | ApproveI2p | ApprovePublic
            | ApproveWireguard | ForgetRoute => self.route_input(p, value),
            PersonalIpv4 | PersonalI2p | PersonalSave | PersonalClear | PersonalStart => {
                self.personal_route_input(p, value)
            }
            TowerPaste
            | TowerJoin
            | TowerStatus
            | TowerRemove
            | TowerChallenge
            | TowerHardwareSignature
            | TowerAuthorize
            | TowerCancel
            | VaultRegister => self.tower_input(p, value),
            ShareKey | ShareMember | ShareThreshold | ShareDescriptor | ShareCompare
            | ShareConfirm | ShareTo | ShareAmount | ShareFee | ShareSign | SharePaste => {
                self.shared_input(p, value)
            }
            PrivateCode | PrivateLabel | PrivateAmount | PrivatePassword => {
                self.private_input(p, value)
            }
            _ => self.settings_input(p, value),
        }
    }
    fn import(&mut self, kind: Import, bytes: Vec<u8>) -> Result<Effect> {
        match kind {
            Import::Invitation => self.preview_invite(&Zeroizing::new(bytes)),
            Import::Vault => self.preview_vault(&Zeroizing::new(bytes)),
            Import::Wallet => {
                self.incoming = Zeroizing::new(bytes);
                Ok(self.ask(
                    Prompt::BackupPassword,
                    "Unlock backup",
                    "Enter the password used when saving the encrypted file.",
                    "password",
                    "",
                ))
            }
            Import::Descriptor => self.watch_input(
                std::str::from_utf8(&bytes)
                    .map_err(|_| Invalid("Descriptor must be text."))?
                    .lines()
                    .next()
                    .unwrap_or_default(),
            ),
            Import::SharedDescriptor => {
                self.shared_descriptor(&bytes)?;
                Ok(Effect::None)
            }
            Import::SharedPsbt => {
                self.shared_import(&bytes)?;
                Ok(Effect::None)
            }
            Import::Psbt => self.import_psbt(&bytes),
            Import::Raw => self.import_raw(bytes),
            Import::OpReturn => self.import_op_return(&Zeroizing::new(bytes)),
            Import::Checkpoint => self.preview_checkpoint(bytes),
            Import::Coins => Err(Invalid("Select a streamed UTXO file.")),
            Import::PersonalRoute => self.personal_route_import(&Zeroizing::new(bytes)),
        }
    }
    pub(crate) fn refresh_watch(&self) -> Result<()> {
        if self.prefs.overnight && self.prefs.online && !self.running() {
            engine::prepare(self.session()?)?;
        }
        Ok(())
    }
    pub(crate) fn running(&self) -> bool {
        self.status.running && time().saturating_sub(self.status.updated) < 600
    }
}
