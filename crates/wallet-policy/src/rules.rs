//! These are the exact functions extracted by Charon and Aeneas. Keep this
//! module self-contained, allocation-free and free of platform intrinsics.

pub const MAX_MONEY: u64 = 2_100_000_000_000_000;

/// Amount left after paying exactly this recipient and fee. No wrapping.
pub fn available_change(inputs: u64, payment: u64, fee: u64, max_fee: u64) -> Option<u64> {
    if payment == 0 || inputs > MAX_MONEY || fee > max_fee || payment > inputs {
        return None;
    }
    let rest = inputs - payment;
    if fee > rest { None } else { Some(rest - fee) }
}

/// A disabled link needs an explicit acknowledgement to be enabled.
pub const fn mobile_after(enabled: bool, requested: bool, acknowledged: bool) -> bool {
    requested && (enabled || acknowledged)
}

pub const fn selectable(
    ours: bool,
    confirmed: bool,
    frozen: bool,
    spent: bool,
    notification: bool,
    reserved: bool,
) -> bool {
    ours && confirmed && !frozen && !spent && !notification && !reserved
}

/// Distinguish progress from assurance. Reaching a peer's advertised tip
/// does not by itself establish full validation or truthful peer behavior.
pub const fn current(
    correct_genesis: bool,
    stale: bool,
    gap: bool,
    tip: u32,
    headers: u32,
    verified: u32,
    scanned: u32,
) -> bool {
    correct_genesis
        && !stale
        && !gap
        && tip != 0
        && headers == tip
        && verified == tip
        && scanned == tip
}

/// Canonical form for Harbor checkpoint and cosigner signatures. This checks
/// a PUBLIC value, most significant limb first. It may branch on its input.
/// It is not a rule to apply to historical Bitcoin consensus signatures.
pub const fn canonical_s(a: u64, b: u64, c: u64, d: u64) -> bool {
    if a == 0 && b == 0 && c == 0 && d == 0 {
        return false;
    }
    if a != 0x7fff_ffff_ffff_ffff {
        return a < 0x7fff_ffff_ffff_ffff;
    }
    if b != 0xffff_ffff_ffff_ffff {
        return true;
    }
    if c != 0x5d57_6e73_57a4_501d {
        return c < 0x5d57_6e73_57a4_501d;
    }
    d <= 0xdfe9_2f46_681b_20a0
}
