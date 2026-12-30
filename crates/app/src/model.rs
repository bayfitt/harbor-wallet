use serde::Serialize;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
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
    MessageMenu,
    MessageAddresses,
    MessageReview,
    MessageSigned,
    MessageVerified,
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
    AccountIndex,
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
    MessageAddress,
    MessageText,
    MessageSignature,
    MessageSign,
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
    ShareBsmsToken,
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
                | MessageSign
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
enum BiometricPurpose {
    Unlock,
    Enroll {
        screen: Screen,
    },
    WalletPassword {
        prompt: Prompt,
        prompt_id: i64,
        screen: Screen,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingBiometric {
    request_id: i64,
    purpose: BiometricPurpose,
}

const BIOMETRIC_REQUEST_HEADER_LEN: usize = std::mem::size_of::<i64>();
const BIOMETRIC_WALLET_GRANT_HEADER_LEN: usize = 4 + 32 + std::mem::size_of::<u16>();
pub(crate) const BIOMETRIC_WALLET_GRANT_MIN_LEN: usize =
    BIOMETRIC_WALLET_GRANT_HEADER_LEN + 12 + 16;
const BIOMETRIC_WALLET_GRANT_MAX_LEN: usize =
    BIOMETRIC_WALLET_GRANT_HEADER_LEN + wallet_keys::MAX_WALLET_PASSWORD_BYTES + 12 + 16;

/// Only a strictly newer Rust-issued request may replace an installed
/// Android callback. Equal IDs belong to the same logical request and must
/// still be checked with JNI object identity by the Android caller.
pub(crate) fn biometric_callback_can_replace(current: Option<i64>, candidate: i64) -> bool {
    candidate > 0
        && match current {
            Some(current) => candidate > current,
            None => true,
        }
}

/// A queued Android start may proceed only while its exact controller-issued
/// reservation is still installed. Cancellation clears the slot; replacement
/// installs a different ID.
pub(crate) fn biometric_callback_is_current(current: Option<i64>, candidate: i64) -> bool {
    candidate > 0 && current == Some(candidate)
}

/// Prefix an Android Keystore result with the Rust-issued one-shot request id.
/// The id is not secret; it binds an async callback to the exact controller
/// request that initiated it.
pub(crate) fn biometric_response(request_id: i64, payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut response = Zeroizing::new(Vec::with_capacity(
        BIOMETRIC_REQUEST_HEADER_LEN.saturating_add(payload.len()),
    ));
    response.extend_from_slice(&request_id.to_le_bytes());
    response.extend_from_slice(payload);
    response
}

pub(crate) fn split_biometric_response(response: &[u8]) -> Option<(i64, &[u8])> {
    let header: [u8; BIOMETRIC_REQUEST_HEADER_LEN] = response
        .get(..BIOMETRIC_REQUEST_HEADER_LEN)?
        .try_into()
        .ok()?;
    let request_id = i64::from_le_bytes(header);
    (request_id > 0).then_some((request_id, &response[BIOMETRIC_REQUEST_HEADER_LEN..]))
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
        biometric_request: Option<i64>,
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
    BiometricRequest {
        op: String,
        request_id: i64,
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
    pub account_index: u32,
}
#[derive(Default)]
pub(crate) struct Transfer {
    pub destination: String,
    pub amount: u64,
    pub rate: u64,
    pub inputs: BTreeSet<String>,
    /// Marks the explicit import-and-replace-by-fee flow until review is left
    /// or the replacement is signed. It is never persisted to the wallet.
    pub rbf_replacement: bool,
    /// Exact predecessor PSBT whose input set this replacement must preserve.
    pub rbf_original: Option<Psbt>,
    /// CPFP workflow state. The parent and child are public transaction data;
    /// parent membership in any mempool is never implied by these fields.
    pub cpfp_mode: bool,
    pub cpfp_parent: Option<Psbt>,
    pub cpfp_parent_output_index: Option<usize>,
    pub cpfp_expected_parent_txid: Option<String>,
    /// Fresh user confirmation that they checked the parent txid in the
    /// chosen server. Harbor cannot verify this external status itself.
    pub cpfp_server_checked: bool,
    /// Set as soon as a PSBT export is requested. If the user later cancels,
    /// the persistent reservation remains because the package may have left
    /// the device.
    pub cpfp_exported: bool,
    /// Last accepted fully signed ordinary payment, retained only in memory so
    /// a user can start CPFP without re-importing the parent PSBT.
    pub last_signed_psbt: Option<Psbt>,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MessageMode {
    Sign,
    Verify,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MessageOutcome {
    Valid,
    Invalid,
    CannotVerify(String),
}

#[derive(Default)]
pub(crate) struct MessageFlow {
    pub mode: Option<MessageMode>,
    pub branch: u32,
    pub index: u32,
    pub address: String,
    pub message: Zeroizing<String>,
    pub signature: String,
    pub approval: Option<wallet_keys::MessageApproval>,
    pub outcome: Option<MessageOutcome>,
}

fn is_message_screen(screen: Screen) -> bool {
    matches!(
        screen,
        Screen::MessageMenu
            | Screen::MessageAddresses
            | Screen::MessageReview
            | Screen::MessageSigned
            | Screen::MessageVerified
    )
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
    pub(crate) message_flow: MessageFlow,
    pub(crate) shared: crate::shared::Shared,
    pub(crate) optical: crate::optical::Optical,
    pub(crate) towers: crate::towers::Towers,
    pub(crate) private: crate::private::Private,
    pub(crate) personal_route: crate::personal_route::PersonalRouteState,
    pub(crate) friends: crate::friends::Friends,
    pub(crate) route_card: Option<transport::mesh::Route>,
    pub(crate) pending: Option<Prompt>,
    pending_prompt_id: Option<i64>,
    pending_biometric: Option<PendingBiometric>,
    biometric_start_token: Arc<AtomicI64>,
    next_biometric_id: i64,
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
            message_flow: MessageFlow::default(),
            pending: None,
            pending_prompt_id: None,
            pending_biometric: None,
            biometric_start_token: Arc::new(AtomicI64::new(0)),
            next_biometric_id: 0,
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
    fn allocate_biometric_id(&mut self) -> i64 {
        self.next_biometric_id = self.next_biometric_id.wrapping_add(1).max(1);
        self.next_biometric_id
    }
    fn clear_pending_biometric(&mut self) {
        self.pending_biometric = None;
        self.biometric_start_token.store(0, Ordering::Release);
    }
    fn request_biometric(&mut self, purpose: BiometricPurpose) -> i64 {
        let request_id = self.allocate_biometric_id();
        self.pending_biometric = Some(PendingBiometric {
            request_id,
            purpose,
        });
        self.biometric_start_token
            .store(request_id, Ordering::Release);
        request_id
    }
    pub(crate) fn biometric_start_reservation(&self) -> Arc<AtomicI64> {
        Arc::clone(&self.biometric_start_token)
    }
    /// Claim the exact live request once before the Android main handler
    /// installs its prompt. Invalidation stores zero; replacing a request
    /// stores its new positive id, so stale queued handlers cannot start it.
    pub(crate) fn claim_biometric_start(token: &AtomicI64, request_id: i64) -> bool {
        request_id > 0
            && token
                .compare_exchange(request_id, -request_id, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }
    /// Validate a JNI callback's start request on the controller thread.
    /// Wallet-password requests carry the prompt id captured by the button;
    /// direct unlock/enrollment carry the one-shot id in their Effect.
    pub(crate) fn begin_biometric(&mut self, op: &str, request: Option<i64>) -> Option<i64> {
        match op {
            "disable" => {
                self.clear_pending_biometric();
                None
            }
            "approve" => {
                let prompt_id = request?;
                if self.pending_prompt_id != Some(prompt_id) || !self.bio_full {
                    return None;
                }
                let prompt = self.pending?;
                if !prompt.uses_wallet_password() {
                    return None;
                }
                let request_id = self.allocate_biometric_id();
                self.pending_biometric = Some(PendingBiometric {
                    request_id,
                    purpose: BiometricPurpose::WalletPassword {
                        prompt,
                        prompt_id,
                        screen: self.screen,
                    },
                });
                self.biometric_start_token
                    .store(request_id, Ordering::Release);
                Some(request_id)
            }
            "unlock" | "enroll" => {
                let request_id = request?;
                let pending = self
                    .pending_biometric
                    .filter(|pending| pending.request_id == request_id)?;
                if op == "unlock" {
                    if pending.purpose != BiometricPurpose::Unlock {
                        return None;
                    }
                    if self.screen != Screen::Locked || !self.risk_acknowledged || !self.bio {
                        self.clear_pending_biometric();
                        return None;
                    }
                } else {
                    let BiometricPurpose::Enroll { screen } = pending.purpose else {
                        return None;
                    };
                    if screen != self.screen || self.root.join("biometric.wallet").is_file() {
                        self.clear_pending_biometric();
                        self.outgoing.zeroize();
                        return None;
                    }
                }
                Some(pending.request_id)
            }
            _ => None,
        }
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
        self.pending_prompt_id = None;
        self.clear_pending_biometric();
        self.setup = Setup::default();
        self.transfer = Transfer {
            rate: 1,
            ..Default::default()
        };
        self.message_flow = MessageFlow::default();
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
        let mut cpfp_transfer = self
            .transfer
            .cpfp_mode
            .then(|| std::mem::take(&mut self.transfer));
        self.lock();
        if let Some(transfer) = cpfp_transfer.as_mut() {
            transfer.reviewed = None;
            transfer.cpfp_server_checked = false;
            self.transfer = std::mem::take(transfer);
        }
        self.picker_draft = draft;
        self.personal_route.outer_path = outer_path;
        self.outgoing = export;
        self.checkpoint_key = pin;
        self.importing = kind;
    }
    pub fn biometric(&mut self, data: &[u8]) -> Effect {
        let Some((request_id, grant)) = split_biometric_response(data) else {
            return Effect::None;
        };
        let Some(request) = self.pending_biometric else {
            return Effect::None;
        };
        if request.request_id != request_id {
            return Effect::None;
        }
        // A matching callback consumes this request even when its UI context
        // has changed. Otherwise navigating away and back could revive a
        // response that was already delivered to a stale screen.
        self.clear_pending_biometric();
        if request.purpose != BiometricPurpose::Unlock
            || !self.risk_acknowledged
            || self.screen != Screen::Locked
            || !self.bio
        {
            return Effect::None;
        }
        let r = match Session::open_grant(&self.root, grant) {
            Ok(wallet) => self.open(wallet),
            Err(_) => Err(Invalid(
                "Quick unlock unavailable. Use your wallet password.",
            )),
        };
        self.finish(r)
    }
    pub fn biometric_answer(&mut self, data: &[u8]) -> Effect {
        let Some((request_id, grant)) = split_biometric_response(data) else {
            return Effect::None;
        };
        let Some(request) = self.pending_biometric else {
            return Effect::None;
        };
        if request.request_id != request_id {
            return Effect::None;
        }
        self.clear_pending_biometric();
        let BiometricPurpose::WalletPassword {
            prompt,
            prompt_id,
            screen,
        } = request.purpose
        else {
            return Effect::None;
        };
        if self.pending != Some(prompt)
            || self.pending_prompt_id != Some(prompt_id)
            || self.screen != screen
            || !prompt.uses_wallet_password()
            || !self.bio_full
        {
            return Effect::None;
        }
        if prompt == Prompt::Unlock && self.wallet.is_none() {
            return match Session::open_grant(&self.root, grant) {
                Ok(wallet) => {
                    self.pending = None;
                    self.pending_prompt_id = None;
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
            .and_then(|session| session.password_from_grant(grant).ok())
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
    pub fn biometric_state(&mut self, data: &[u8], success: bool) {
        let request = if data.is_empty() {
            None
        } else {
            let Some((request_id, payload)) = split_biometric_response(data) else {
                return;
            };
            let Some(request) = self.pending_biometric else {
                return;
            };
            if request.request_id != request_id {
                return;
            }
            self.clear_pending_biometric();
            Some((request, payload))
        };
        if let Some((request, payload)) = request {
            match (request.purpose, success) {
                (BiometricPurpose::Enroll { screen }, true) => {
                    if screen != self.screen
                        || !(BIOMETRIC_WALLET_GRANT_MIN_LEN..=BIOMETRIC_WALLET_GRANT_MAX_LEN)
                            .contains(&payload.len())
                    {
                        return;
                    }
                    if wallet_state::files::atomic(
                        &self.root.join("biometric.wallet"),
                        payload,
                        true,
                    )
                    .is_err()
                    {
                        self.warning =
                            "Quick unlock enrollment could not be saved. Password unlock still works."
                                .into();
                        self.outgoing.zeroize();
                        return;
                    }
                }
                (BiometricPurpose::Enroll { screen }, false) if screen != self.screen => return,
                (_, false) if payload.is_empty() => {}
                _ => return,
            }
        } else if self.pending_biometric.is_some() {
            // An untagged result is reserved for the synchronous disable path.
            return;
        }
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
            Screen::Reveal
                | Screen::Backup
                | Screen::Password
                | Screen::TowerReview
                | Screen::MessageReview
                | Screen::MessageSigned
        ) || self.personal_route.pending.is_some()
            || self.private_qr()
    }
    pub fn idle(&self) -> bool {
        self.wallet.is_none() && self.pending.is_none() && self.screen != Screen::Backup
    }
    pub(crate) fn go(&mut self, next: Screen) {
        let stale_enrollment = next != self.screen
            && self.pending_biometric.is_some_and(|pending| {
                matches!(pending.purpose, BiometricPurpose::Enroll { screen } if next != screen)
            });
        if stale_enrollment {
            self.outgoing.zeroize();
        }
        if next != self.screen
            && self
                .pending_biometric
                .is_some_and(|pending| match pending.purpose {
                    BiometricPurpose::Unlock => next != Screen::Locked,
                    BiometricPurpose::Enroll { screen } => next != screen,
                    BiometricPurpose::WalletPassword { screen, .. } => next != screen,
                })
        {
            self.clear_pending_biometric();
        }
        if is_message_screen(self.screen) && !is_message_screen(next) {
            self.message_flow = MessageFlow::default();
        }
        if next == Screen::MessageMenu && self.screen != Screen::MessageMenu {
            self.message_flow = MessageFlow::default();
        }
        if (self.transfer.rbf_replacement || self.transfer.rbf_original.is_some())
            && next != Screen::Review
            && next != Screen::QrExport
        {
            self.clear_rbf();
        }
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
                        Screen::MessageReview | Screen::MessageSigned => {
                            "MAINNET · A message signature is not a payment. It proves control of this address for the exact text."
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
        if self.pending == Some(Prompt::MessageSign) {
            self.message_flow.approval = None;
            self.message_flow.signature.clear();
        } else if matches!(
            self.pending,
            Some(Prompt::MessageAddress | Prompt::MessageText | Prompt::MessageSignature)
        ) {
            self.message_flow = MessageFlow::default();
        }
        let cancel_rbf = self.transfer.rbf_replacement || self.transfer.rbf_original.is_some();
        let cancel_cpfp = self.transfer.cpfp_mode;
        let return_to_send =
            (cancel_rbf || cancel_cpfp) && matches!(self.screen, Screen::Review | Screen::QrExport);
        if cancel_rbf {
            self.clear_rbf();
        }
        if cancel_cpfp {
            self.clear_cpfp();
        }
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
        let cancel_bsms = self.pending == Some(Prompt::ShareBsmsToken);
        self.pending = None;
        self.pending_prompt_id = None;
        self.clear_pending_biometric();
        if cancel_bsms {
            self.shared.pending_bsms_dat = None;
        }
        self.clear_private_pending();
        self.personal_route.pending = None;
        self.importing = None;
        self.resume_import = None;
        self.incoming.zeroize();
        self.outgoing.zeroize();
        self.picker_draft = None;
        if return_to_send {
            self.go(Screen::Send);
        }
    }
    pub fn answer(&mut self, value: &str) -> Effect {
        let Some(prompt) = self.pending.take() else {
            return Effect::None;
        };
        self.pending_prompt_id = None;
        self.clear_pending_biometric();
        let failed_rbf_rate = prompt == Prompt::Rate && self.transfer.rbf_replacement;
        let failed_cpfp_rate = prompt == Prompt::Rate && self.transfer.cpfp_mode;
        self.message.clear();
        self.warning.clear();
        let result = self.respond(prompt, value);
        if failed_rbf_rate && result.is_err() {
            self.clear_rbf();
        }
        if failed_cpfp_rate && result.is_err() {
            self.clear_cpfp();
        }
        if result.is_err()
            && prompt != Prompt::AccountIndex
            && matches!(self.screen, Screen::Welcome | Screen::Restore)
        {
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
    pub(crate) fn clear_rbf(&mut self) {
        let was_rbf = self.transfer.rbf_replacement || self.transfer.rbf_original.is_some();
        self.transfer.rbf_replacement = false;
        self.transfer.rbf_original = None;
        if was_rbf {
            self.transfer.draft = None;
            self.transfer.reviewed = None;
        }
    }
    pub(crate) fn clear_cpfp(&mut self) {
        let active = self.transfer.cpfp_mode
            || self.transfer.cpfp_parent.is_some()
            || self.transfer.cpfp_parent_output_index.is_some()
            || self.transfer.cpfp_expected_parent_txid.is_some()
            || self.transfer.cpfp_server_checked
            || self.transfer.cpfp_exported;
        if !active {
            return;
        }
        if !self.transfer.cpfp_exported
            && let (Some(parent), Some(index), Some(child)) = (
                self.transfer.cpfp_parent.as_ref(),
                self.transfer.cpfp_parent_output_index,
                self.transfer.draft.as_ref(),
            )
            && let Some(session) = self.wallet.as_mut()
            && let Ok(details) = parent.transaction_details()
            && let Some(output) = details.outputs.get(index)
        {
            let _ = session.release_cpfp_reservation(
                &format!("{}:{}", parent.transaction_id(), output.index),
                &child.transaction_id(),
            );
        }
        self.transfer.cpfp_mode = false;
        self.transfer.cpfp_parent = None;
        self.transfer.cpfp_parent_output_index = None;
        self.transfer.cpfp_expected_parent_txid = None;
        self.transfer.cpfp_server_checked = false;
        self.transfer.cpfp_exported = false;
        self.transfer.draft = None;
        self.transfer.reviewed = None;
        self.transfer.destination.clear();
        self.transfer.amount = 0;
        self.transfer.inputs.clear();
        self.transfer.data_scripts.clear();
        self.transfer.rbf_replacement = false;
        self.transfer.rbf_original = None;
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
        self.clear_pending_biometric();
        let biometric_request =
            (self.bio_full && field == "password" && which.uses_wallet_password())
                .then(|| self.allocate_biometric_id());
        self.pending_prompt_id = biometric_request;
        Effect::Prompt {
            title: if harbor_net::MAINNET {
                format!("Mainnet · {title}")
            } else {
                title.into()
            },
            detail: detail.into(),
            field: field.into(),
            initial: initial.into(),
            biometric: biometric_request.is_some(),
            biometric_request,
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
            if self.screen == Review
                && (self.transfer.rbf_replacement || self.transfer.rbf_original.is_some())
            {
                self.clear_rbf();
            }
            if self.screen == Review && self.transfer.cpfp_mode {
                self.clear_cpfp();
            }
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
                MessageMenu => Home,
                MessageSigned | MessageVerified => MessageMenu,
                MessageReview => MessageMenu,
                MessageAddresses => MessageReview,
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
            if self.screen == Review
                && (self.transfer.rbf_replacement || self.transfer.rbf_original.is_some())
            {
                self.clear_rbf();
            }
            if self.screen == Review && self.transfer.cpfp_mode {
                self.clear_cpfp();
            }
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
            Review | SharedReview if id == 204 => {
                if self.transfer.cpfp_mode {
                    self.transfer.cpfp_exported = true;
                }
                return self.optical_open(airgap::Format::Ur);
            }
            Review | SharedReview if id == 205 => {
                if self.transfer.cpfp_mode {
                    self.transfer.cpfp_exported = true;
                }
                return self.optical_open(airgap::Format::Bbqr);
            }
            Send if id == 202 => {
                self.clear_rbf();
                return Ok(self.scan(airgap::Kind::Payment));
            }
            Review | SharedReview | Send | SharedHome if id == 203 => {
                return Ok(self.scan(airgap::Kind::Psbt));
            }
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
                251 => self.go(MessageMenu),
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
            MessageMenu | MessageAddresses | MessageReview | MessageSigned | MessageVerified => {
                return self.message_action(id);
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
                (Welcome, 20 | 26 | 27 | 30)
                    | (ElectrumSeed, 3 | 4)
                    | (MultisigIntro, 3)
                    | (Restore, 23 | 26 | 28)
            )
        {
            return Err(Invalid(
                "This Mainnet profile requires an external hardware signer; local recovery phrases are disabled.",
            ));
        }
        match (self.screen,id){
            (Locked,4) if self.bio => {
                let request_id = self.request_biometric(BiometricPurpose::Unlock);
                Ok(Effect::BiometricRequest {
                    op: "unlock".into(),
                    request_id,
                })
            }
            (Locked,3)=>Ok(self.ask(Prompt::Unlock,"Unlock Harbor","Wallet password","password","")),
            (Locked,5)=>Ok(self.scan(airgap::Kind::WalletPassword)),
            (Restore,201)=>Ok(self.scan(airgap::Kind::Account)),
            (Welcome,30)|(Restore,26)=>Ok(self.ask(
                Prompt::AccountIndex,
                "BIP84 account index",
                "Enter an account index from 0 through 2,147,483,647. Harbor hardens it in m/84'/<coin type>'/<index>'. Account 0 is the default.",
                "number",
                &self.setup.account_index.to_string(),
            )),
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
                let account_index = self.setup.account_index;
                self.setup=Setup{words:Zeroizing::new(wallet_keys::generate_mnemonic()?),account_index,..Default::default()};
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
            (Restore,23)=>{
                let account_index = self.setup.account_index;
                self.setup=Setup{account_index,..Default::default()};
                Ok(self.ask(Prompt::Recovery,"BIP39 recovery phrase","Use a dedicated wallet. Never enter a recovery phrase from a funded wallet.","words",""))
            },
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
        if self.transfer.cpfp_mode {
            self.go(if self.transfer.draft.is_some() {
                Screen::Review
            } else {
                Screen::Send
            });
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
                let request_id = self.request_biometric(BiometricPurpose::Enroll {
                    screen: self.screen,
                });
                Ok(Effect::BiometricRequest {
                    op: "enroll".into(),
                    request_id,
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
                    account_index: self.setup.account_index,
                    ..Default::default()
                };
                Ok(self.ask(Passphrase,if self.setup.electrum{"Electrum seed extension"}else{"BIP39 passphrase"},"Leave blank if this wallet had no additional passphrase. A different entry opens a different wallet.","password",""))
            }
            AccountIndex => {
                let account_index = value.trim().parse::<u32>().map_err(|_| {
                    Invalid("Enter a BIP84 account index from 0 through 2,147,483,647.")
                })?;
                if account_index & (1 << 31) != 0 {
                    return Err(Invalid(
                        "Enter a BIP84 account index from 0 through 2,147,483,647.",
                    ));
                }
                self.setup.account_index = account_index;
                Ok(Effect::None)
            }
            Passphrase => {
                if value.len() > 512 {
                    return Err(Invalid("Passphrase too long."));
                }
                if self.setup.electrum {
                    wallet_keys::restore_electrum_mnemonic(&self.setup.words, value)?;
                } else {
                    wallet_keys::restore_mnemonic(&self.setup.words, value)?
                        .account_at(self.setup.account_index)?;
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
                    Creation::SoftwareAt {
                        words: &self.setup.words,
                        passphrase: &self.setup.pass,
                        account_index: self.setup.account_index,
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
            Txid if self.transfer.cpfp_mode => self.transfer_input(p, value),
            MessageAddress => self.message_address_input(value),
            MessageText => self.message_text_input(value),
            MessageSignature => self.message_signature_input(value),
            MessageSign => self.message_sign_input(value),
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
            ShareKey | ShareMember | ShareBsmsToken | ShareThreshold | ShareDescriptor
            | ShareCompare | ShareConfirm | ShareTo | ShareAmount | ShareFee | ShareSign
            | SharePaste => self.shared_input(p, value),
            PrivateCode | PrivateLabel | PrivateAmount | PrivatePassword => {
                self.private_input(p, value)
            }
            _ => self.settings_input(p, value),
        }
    }

    fn message_action(&mut self, id: i32) -> Result<Effect> {
        use Screen::*;
        match (self.screen, id) {
            (MessageMenu, 252) => self.begin_message_sign(),
            (MessageMenu, 253) => self.begin_message_verify(),
            (MessageReview, 254) => {
                self.page_number = 0;
                self.go(MessageAddresses);
                Ok(Effect::None)
            }
            (MessageReview, action::PRIMARY) => {
                let approval = wallet_keys::approve_bip322_message(
                    &self.message_flow.address,
                    self.message_flow.message.as_bytes(),
                    true,
                )?;
                self.message_flow.approval = Some(approval);
                Ok(self.ask(
                    Prompt::MessageSign,
                    "Sign this message",
                    "After confirming the exact address and message, enter your wallet password to sign on this phone.",
                    "password",
                    "",
                ))
            }
            (MessageAddresses, 2198) => {
                self.message_flow.branch = 1 - self.message_flow.branch;
                self.page_number = 0;
                Ok(Effect::None)
            }
            (MessageAddresses, 2200..=2219) => {
                let session = self.session()?;
                let last = if self.message_flow.branch == 0 {
                    session.book().receive
                } else {
                    session.book().change
                };
                let page_offset = self
                    .page_number
                    .checked_mul(20)
                    .and_then(|offset| offset.checked_add((id - 2200) as usize))
                    .and_then(|offset| u32::try_from(offset).ok())
                    .ok_or(Invalid("Address is no longer available."))?;
                let index = last
                    .checked_sub(page_offset)
                    .ok_or(Invalid("Address is no longer available."))?;
                let branch = self.message_flow.branch;
                let address = session.account().address(branch, index)?;
                self.message_flow.index = index;
                self.message_flow.address = address;
                self.go(MessageReview);
                Ok(Effect::None)
            }
            (MessageSigned, action::PRIMARY) => Ok(Effect::Copy {
                value: self.message_flow.signature.clone(),
            }),
            (MessageSigned, action::SECONDARY) => Ok(self.save(
                "harbor-bip322-signature.txt",
                self.message_flow.signature.as_bytes().to_vec(),
            )),
            (MessageVerified, action::PRIMARY) => {
                self.go(MessageMenu);
                Ok(Effect::None)
            }
            _ => Ok(Effect::None),
        }
    }

    fn begin_message_sign(&mut self) -> Result<Effect> {
        if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Invalid(
                "This Mainnet profile uses an external signer; phone message signing is unavailable.",
            ));
        }
        let (address, index) = {
            let session = self.session()?;
            if !session.book().local {
                return Err(Invalid(
                    "This wallet is watch-only. Import a signing device’s message proof to verify it.",
                ));
            }
            let index = session.book().receive;
            (session.account().address(0, index)?, index)
        };
        self.message_flow = MessageFlow {
            mode: Some(MessageMode::Sign),
            branch: 0,
            index,
            address,
            ..Default::default()
        };
        Ok(self.ask(
            Prompt::MessageText,
            "Message to sign",
            "Enter the exact UTF-8 text. Harbor will show the address and message for review before signing.",
            "long",
            "",
        ))
    }

    fn begin_message_verify(&mut self) -> Result<Effect> {
        self.message_flow = MessageFlow {
            mode: Some(MessageMode::Verify),
            ..Default::default()
        };
        Ok(self.ask(
            Prompt::MessageAddress,
            "Address to verify",
            "Paste a Bitcoin address for the active network. BIP322 simple supports native P2WPKH and Taproot key-path addresses.",
            "text",
            "",
        ))
    }

    fn message_address_input(&mut self, value: &str) -> Result<Effect> {
        if self.message_flow.mode != Some(MessageMode::Verify) {
            return Err(Invalid("Start a message verification first."));
        }
        let address = value.trim();
        if address.is_empty() || address.len() > 90 {
            return Err(Invalid("Enter a valid address for the active network."));
        }
        wallet_keys::address_to_script_pubkey(address)
            .map_err(|_| Invalid("Address is invalid for the active network."))?;
        self.message_flow.address = address.to_owned();
        Ok(self.ask(
            Prompt::MessageText,
            "Message to verify",
            "Paste the exact original UTF-8 message. Whitespace and line breaks are part of the message.",
            "long",
            "",
        ))
    }

    fn message_text_input(&mut self, value: &str) -> Result<Effect> {
        if value.len() > 16 * 1024 {
            return Err(Invalid("Message is over Harbor’s 16 KiB review limit."));
        }
        self.message_flow.message = Zeroizing::new(value.to_owned());
        match self.message_flow.mode {
            Some(MessageMode::Sign) => {
                self.go(Screen::MessageReview);
                Ok(Effect::None)
            }
            Some(MessageMode::Verify) => Ok(self.ask(
                Prompt::MessageSignature,
                "BIP322 signature",
                "Paste the complete `smp` signature. Legacy prefixless simple signatures are also accepted.",
                "long",
                "",
            )),
            None => Err(Invalid("Start a message signing or verification flow first.")),
        }
    }

    fn message_signature_input(&mut self, value: &str) -> Result<Effect> {
        if self.message_flow.mode != Some(MessageMode::Verify) {
            return Err(Invalid("Start a message verification first."));
        }
        let signature = value.trim();
        if signature.len() > 8192 {
            return Err(Invalid(
                "BIP322 signature is over the supported size limit.",
            ));
        }
        self.message_flow.signature = signature.to_owned();
        self.message_flow.outcome = Some(
            match wallet_keys::verify_bip322_simple(
                &self.message_flow.address,
                self.message_flow.message.as_bytes(),
                &self.message_flow.signature,
            ) {
                Ok(true) => MessageOutcome::Valid,
                Ok(false) => MessageOutcome::Invalid,
                Err(error) => MessageOutcome::CannotVerify(error.to_string()),
            },
        );
        self.go(Screen::MessageVerified);
        Ok(Effect::None)
    }

    fn message_sign_input(&mut self, password: &str) -> Result<Effect> {
        if self.message_flow.mode != Some(MessageMode::Sign) {
            return Err(Invalid("Start a message signing flow first."));
        }
        let approval = self
            .message_flow
            .approval
            .as_ref()
            .ok_or(Invalid("Review the address and message before signing."))?;
        let signature = self.session()?.sign_bip322_message(
            &self.message_flow.address,
            self.message_flow.branch,
            self.message_flow.index,
            self.message_flow.message.as_bytes(),
            approval,
            password,
        )?;
        self.message_flow.signature = signature;
        self.go(Screen::MessageSigned);
        Ok(Effect::None)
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
