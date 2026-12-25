//! Small, deterministic rules shared by the phone, companion and Kani proofs.
//! No IO, cryptography, network requests, or global state belong in this crate.
#![no_std]
#![forbid(unsafe_code)]

mod rules;
pub use rules::{MAX_MONEY, available_change};

/// Reject zero or high S before verifying a public, compact ECDSA signature.
/// The cryptographic verifier must still parse the scalars and check ECDSA.
pub fn canonical_signature_s(signature: &[u8]) -> bool {
    let Ok(compact) = <&[u8; 64]>::try_from(signature) else {
        return false;
    };
    let limbs = compact.as_chunks::<8>().0;
    rules::canonical_s(
        u64::from_be_bytes(limbs[4]),
        u64::from_be_bytes(limbs[5]),
        u64::from_be_bytes(limbs[6]),
        u64::from_be_bytes(limbs[7]),
    )
}
pub const GIB: u64 = 1 << 30;
pub const STEADY_BUDGET: u64 = 2 * GIB;
pub const PEAK_BUDGET: u64 = 3 * GIB;
pub const RESERVE: u64 = 128 << 20;

/// Testnet4 also shares address encodings with older test networks. Address
/// syntax is insufficient evidence of the chain, so check the genesis too.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Assurance {
    #[default]
    Unknown,
    Electrum,
    Filters,
    /// A root alone proves neither transaction validity nor wallet discovery.
    AccumulatorOnly,
    /// Every block after an explicitly trusted base was checked locally.
    TrustedReplay,
    /// Genesis replay using inclusion proofs for historical coins.
    ProofReplay,
    FullReplay,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub assurance: Assurance,
    pub genesis_matches: bool,
    pub header_height: u32,
    pub verified_height: u32,
    pub wallet_height: u32,
    pub reported_tip: u32,
    pub gap: bool,
    pub stale: bool,
}

impl Progress {
    pub const fn current(self) -> bool {
        rules::current(
            self.genesis_matches,
            self.stale,
            self.gap,
            self.reported_tip,
            self.header_height,
            self.verified_height,
            self.wallet_height,
        )
    }

    pub const fn fully_validated(self) -> bool {
        self.current()
            && matches!(
                self.assurance,
                Assurance::FullReplay | Assurance::ProofReplay
            )
    }

    pub const fn may_spend(self) -> bool {
        self.current()
            && matches!(
                self.assurance,
                Assurance::FullReplay
                    | Assurance::ProofReplay
                    | Assurance::TrustedReplay
                    | Assurance::Filters
                    | Assurance::Electrum
            )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub matches_account: bool,
    pub confirmed: bool,
    pub frozen: bool,
    pub spent: bool,
    pub notification: bool,
    pub reserved: bool,
}

impl Candidate {
    pub const fn selectable(self) -> bool {
        rules::selectable(
            self.matches_account,
            self.confirmed,
            self.frozen,
            self.spent,
            self.notification,
            self.reserved,
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Link {
    #[default]
    Offline,
    Wifi,
    MeteredWifi,
    Mobile,
    VpnWifi,
    VpnMeteredWifi,
    VpnMobile,
    /// Includes ambiguous VPN underlays and unclassified transports.
    Unknown,
}

impl Link {
    pub const fn is_vpn(self) -> bool {
        matches!(self, Self::VpnWifi | Self::VpnMeteredWifi | Self::VpnMobile)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetworkPolicy {
    pub mobile: bool,
    pub metered_wifi: bool,
}

impl NetworkPolicy {
    pub const fn can_connect(self, link: Link) -> bool {
        match link {
            Link::Wifi | Link::VpnWifi => true,
            Link::Mobile | Link::VpnMobile => self.mobile,
            Link::MeteredWifi | Link::VpnMeteredWifi => self.metered_wifi,
            Link::Unknown | Link::Offline => false,
        }
    }

    /// The affirmative warning action is the sole transition from disabled to enabled.
    pub const fn set_mobile(self, requested: bool, acknowledged: bool) -> Self {
        Self {
            mobile: rules::mobile_after(self.mobile, requested, acknowledged),
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Conditions {
    pub link: Link,
    pub charging: bool,
    pub hot: bool,
    pub storage_low: bool,
    pub hour_local: u8,
}

impl Conditions {
    pub const fn may_run(self, policy: NetworkPolicy, manual: bool) -> bool {
        self.hour_local < 24
            && !self.hot
            && !self.storage_low
            && policy.can_connect(self.link)
            && (manual || (self.charging && (self.hour_local >= 22 || self.hour_local < 7)))
    }
}

pub fn can_stage(used: u64, free: u64, bytes: u64) -> bool {
    matches!(used.checked_add(bytes), Some(n) if n <= PEAK_BUDGET)
        && matches!(free.checked_sub(bytes), Some(m) if m >= RESERVE)
}

/// Android counters can be reset on reboot and can be unavailable. A new
/// baseline is safer than assigning unknown traffic to either connection.
pub const fn counter_delta(previous: u64, now: u64) -> u64 {
    now.saturating_sub(previous)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub rx: u64,
    pub tx: u64,
}

impl Usage {
    pub const fn plus(self, other: Self) -> Self {
        Self {
            rx: self.rx.saturating_add(other.rx),
            tx: self.tx.saturating_add(other.tx),
        }
    }

    pub const fn total(self) -> u64 {
        self.rx.saturating_add(self.tx)
    }
}

/// BIP68 block-based relative lock. The first eligible spending block is
/// confirmation height plus the delay. A mempool candidate targets tip+1.
pub fn blocks_remaining(confirmed: u32, delay: u16, tip: u32) -> Option<u32> {
    if confirmed == 0 || confirmed > tip || delay == 0 {
        return None;
    }
    Some(
        confirmed
            .checked_add(delay as u32)?
            .saturating_sub(tip.checked_add(1)?),
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultKeys {
    PhoneHardware,
    PhoneServer,
    All,
}

impl VaultKeys {
    pub const fn satisfied(self, phone: bool, hardware: bool, server: bool) -> bool {
        phone
            && match self {
                Self::PhoneHardware => hardware,
                Self::PhoneServer => server,
                Self::All => hardware && server,
            }
    }
}

pub fn valid_range(offset: usize, len: usize, input: usize, cap: usize) -> bool {
    len <= cap && matches!(offset.checked_add(len), Some(end) if end <= input)
}

#[cfg(kani)]
mod proofs;

/// 32 distinct easy-to-transcribe ASCII symbols. Each symbol uses exactly
/// five independent bits. The caller supplies 28 independent random bytes.
pub const PASSWORD_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
pub const fn password_symbol(random_byte: u8) -> u8 {
    PASSWORD_ALPHABET[(random_byte & 31) as usize]
}

/// The owner replaces the complete grant set against an exact revision.
/// A stale write or counter exhaustion cannot create a usable revision.
pub const fn next_grant_revision(current: u64, expected: u64) -> Option<u64> {
    if current == expected {
        current.checked_add(1)
    } else {
        None
    }
}
pub const LEASE_SECONDS: u64 = 900;
pub const PEER_CHUNK: u32 = 256 * 1024;
/// Public-file capability check. The caller must also verify the authenticated
/// account, the signed transcript and its current server-side grant.
pub const fn lease_covers(
    mask: u8,
    asset: u8,
    revision: u64,
    current: u64,
    issued: u64,
    now: u64,
) -> bool {
    asset < 7
        && mask & 0x80 == 0
        && mask & (1u8 << asset) != 0
        && revision == current
        && issued <= now.saturating_add(30)
        && now.saturating_sub(issued) < LEASE_SECONDS
}
/// Shared by the encoder, parser and final authorization decision.
pub const fn peer_range(offset: u64, count: u32) -> bool {
    count != 0 && count <= PEER_CHUNK && offset.checked_add(count as u64).is_some()
}
/// Check a new session's creation time and replay-set membership. Callers
/// authenticate the header and enforce a bounded table before recording it.
pub const fn new_datagram_session(now: u64, created: u64, seen: bool) -> Option<u64> {
    if seen || created.abs_diff(now) > 180 {
        None
    } else {
        Some(created.saturating_add(180))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cash_and_space_boundaries() {
        assert_eq!(available_change(MAX_MONEY, MAX_MONEY, 0, 0), Some(0));
        assert_eq!(available_change(100, 100, 1, 1), None);
        assert_eq!(available_change(10, 1, 3, 2), None);
        assert!(!can_stage(u64::MAX, u64::MAX, 5));
        assert!(can_stage(PEAK_BUDGET - 1, RESERVE + 1, 1));
        assert!(!can_stage(0, RESERVE, 1));
        assert!(!valid_range(usize::MAX, 2, usize::MAX, 5));
    }

    #[test]
    fn a_pause_never_authorizes_new_mobile_traffic() {
        let policy = NetworkPolicy::default();
        let mut c = Conditions {
            charging: true,
            hour_local: 23,
            link: Link::Wifi,
            ..Default::default()
        };
        assert!(c.may_run(policy, false));
        c.link = Link::Mobile;
        assert!(!c.may_run(policy, true));
        assert!(!c.may_run(policy.set_mobile(true, false), true));
        let p = policy.set_mobile(true, true);
        assert!(c.may_run(p, false));
        assert!(!c.may_run(p.set_mobile(false, true), true));
        c.hour_local = 7;
        assert!(!c.may_run(p, false));
        c.hot = true;
        assert!(!c.may_run(p, true));
    }

    #[test]
    fn a_snapshot_cannot_upgrade_its_own_assurance() {
        let mut p = Progress {
            assurance: Assurance::AccumulatorOnly,
            genesis_matches: true,
            header_height: 100,
            verified_height: 100,
            wallet_height: 100,
            reported_tip: 100,
            gap: false,
            stale: false,
        };
        assert!(p.current());
        assert!(!p.fully_validated());
        assert!(!p.may_spend());
        p.assurance = Assurance::TrustedReplay;
        assert!(p.may_spend());
        assert!(!p.fully_validated());
        p.assurance = Assurance::ProofReplay;
        assert!(p.may_spend() && p.fully_validated());
        p.assurance = Assurance::Electrum;
        assert!(!p.fully_validated());
        assert!(p.may_spend());
        p.stale = true;
        assert!(!p.may_spend());
    }

    #[test]
    fn maturity_and_usage_are_exact() {
        assert_eq!(blocks_remaining(100, 144, 100), Some(143));
        assert_eq!(blocks_remaining(100, 144, 242), Some(1));
        assert_eq!(blocks_remaining(100, 144, 243), Some(0));
        assert_eq!(blocks_remaining(u32::MAX, 1, u32::MAX), None);
        assert_eq!(counter_delta(200, 3), 0);
        assert_eq!(
            Usage {
                rx: u64::MAX,
                tx: 1
            }
            .total(),
            u64::MAX
        );
    }
}
