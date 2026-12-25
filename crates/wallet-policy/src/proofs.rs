use super::*;

#[kani::proof]
fn change_conserves_value() {
    let (input, amount, fee, cap): (u64, u64, u64, u64) = kani::any();
    if let Some(left) = available_change(input, amount, fee, cap) {
        assert!(input <= MAX_MONEY && amount > 0 && fee <= cap);
        assert_eq!(left + fee + amount, input);
    }
}

#[kani::proof]
fn storage_never_overcommits() {
    let (used, free, bytes) = kani::any();
    if can_stage(used, free, bytes) {
        assert!(used + bytes <= PEAK_BUDGET);
        assert!(free - bytes >= RESERVE);
    }
}

#[kani::proof]
fn malicious_lengths_cannot_escape_input() {
    let (offset, length, input, cap) = kani::any();
    if valid_range(offset, length, input, cap) {
        assert!(offset <= input && length <= cap && offset + length <= input);
    }
}

#[kani::proof]
fn explicit_consent_only() {
    let before = NetworkPolicy {
        mobile: kani::any(),
        metered_wifi: kani::any(),
    };
    let (requested, clicked) = kani::any();
    let p = before.set_mobile(requested, clicked);
    assert_eq!(
        p.can_connect(Link::Mobile),
        requested && (before.mobile || clicked)
    );
    assert_eq!(p.can_connect(Link::Mobile), p.can_connect(Link::VpnMobile));
    assert_eq!(p.can_connect(Link::Wifi), p.can_connect(Link::VpnWifi));
    assert_eq!(
        p.can_connect(Link::MeteredWifi),
        p.can_connect(Link::VpnMeteredWifi)
    );
    assert!(!p.can_connect(Link::Offline) && !p.can_connect(Link::Unknown));
    let c = Conditions {
        link: Link::Mobile,
        charging: kani::any(),
        hot: kani::any(),
        storage_low: kani::any(),
        hour_local: kani::any(),
    };
    if c.may_run(p, false) {
        assert!(p.mobile && c.charging && !c.hot && !c.storage_low);
        assert!(c.hour_local < 7 || (22..24).contains(&c.hour_local));
    }
}

#[kani::proof]
fn counters_are_monotone_and_reset_safe() {
    let (a, b, x, y) = kani::any();
    let sum = Usage { rx: a, tx: b }.plus(Usage { rx: x, tx: y });
    assert!(sum.rx >= a && sum.tx >= b && sum.total() >= sum.tx && sum.total() >= sum.rx);
    if x < a {
        assert_eq!(counter_delta(a, x), 0);
    }
}

#[kani::proof]
fn excludes_ineligible_coins() {
    let c = Candidate {
        matches_account: kani::any(),
        confirmed: kani::any(),
        frozen: kani::any(),
        spent: kani::any(),
        notification: kani::any(),
        reserved: kani::any(),
    };
    if c.selectable() {
        assert!(c.confirmed && c.matches_account);
        assert!(!c.frozen && !c.spent && !c.notification && !c.reserved);
    }
}

#[kani::proof]
fn cannot_skip_validation() {
    let kind: u8 = kani::any();
    let p = Progress {
        assurance: match kind {
            0 => Assurance::Electrum,
            1 => Assurance::Filters,
            2 => Assurance::AccumulatorOnly,
            3 => Assurance::FullReplay,
            4 => Assurance::TrustedReplay,
            5 => Assurance::ProofReplay,
            _ => Assurance::Unknown,
        },
        genesis_matches: kani::any(),
        header_height: kani::any(),
        verified_height: kani::any(),
        wallet_height: kani::any(),
        reported_tip: kani::any(),
        gap: kani::any(),
        stale: kani::any(),
    };
    if p.fully_validated() {
        assert!(kind == 3 || kind == 5);
    }
    if p.may_spend() {
        assert!(matches!(kind, 0 | 1 | 3 | 4 | 5));
        assert!(p.genesis_matches && !p.gap && !p.stale);
        assert!(
            p.header_height == p.reported_tip
                && p.wallet_height == p.reported_tip
                && p.verified_height == p.reported_tip
                && p.reported_tip > 0
        );
    }
}

#[kani::proof]
fn vault_requires_every_selected_party() {
    let (p, h, s) = kani::any();
    assert_eq!(VaultKeys::All.satisfied(p, h, s), p && h && s);
    assert_eq!(VaultKeys::PhoneServer.satisfied(p, h, s), p && s);
    assert_eq!(VaultKeys::PhoneHardware.satisfied(p, h, s), p && h);
}

#[kani::proof]
fn no_early_recovery() {
    let (start, delay, tip) = kani::any();
    if let Some(left) = blocks_remaining(start, delay, tip) {
        assert!(start > 0 && start <= tip && delay > 0);
        assert_eq!(left == 0, (tip as u64 + 1) >= (start as u64 + delay as u64));
    }
}

#[kani::proof]
fn generated_password_alphabet_is_uniform_and_unambiguous() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let c = crate::password_symbol(a);
    assert!((c >= b'A' && c <= b'Z') || (c >= b'2' && c <= b'9'));
    assert!(c != b'I' && c != b'O');
    // Every character has exactly eight byte preimages, one per upper
    // three-bit value. This says nothing about the operating system RNG.
    assert_eq!(c == crate::password_symbol(b), a & 31 == b & 31);
}

/// Independent bytewise comparison against floor(secp256k1.n / 2).
#[kani::proof]
#[kani::unwind(34)]
fn compact_signature_checks_the_unsigned_big_endian_boundary() {
    let half: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b,
        0x20, 0xa0,
    ];
    let sig: [u8; 64] = kani::any();
    let mut nonzero = false;
    let mut less = false;
    let mut equal = true;
    for index in 0..32 {
        let byte = sig[32 + index];
        nonzero |= byte != 0;
        less |= equal && byte < half[index];
        equal &= byte == half[index];
    }
    assert_eq!(canonical_signature_s(&sig), nonzero && (equal || less));
}
#[kani::proof]
fn change_acceptance_is_exact() {
    let (inputs, amount, fee, limit): (u64, u64, u64, u64) = kani::any();
    let required = u128::from(amount) + u128::from(fee);
    let allowed =
        amount > 0 && inputs <= MAX_MONEY && fee <= limit && required <= u128::from(inputs);
    assert_eq!(
        available_change(inputs, amount, fee, limit).is_some(),
        allowed
    );
}

#[kani::proof]
fn stale_or_wrapping_revisions_cannot_change_grants() {
    let (current, expected): (u64, u64) = kani::any();
    match next_grant_revision(current, expected) {
        Some(new) => {
            assert_eq!(expected, current);
            assert!(new > current);
            assert_eq!(new - 1, current);
        }
        None => assert!(current != expected || current == u64::MAX),
    }
}
#[kani::proof]
fn signed_lease_has_one_exact_scope_and_lifetime() {
    let (mask, asset, revision, current, issued, now): (u8, u8, u64, u64, u64, u64) = kani::any();
    let allowed = lease_covers(mask, asset, revision, current, issued, now);
    let fresh = if issued > now {
        issued - now <= 30
    } else {
        now - issued < 900
    };
    let bit = match asset {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        4 => 16,
        5 => 32,
        6 => 64,
        _ => 0,
    };
    assert_eq!(
        allowed,
        revision == current && fresh && mask <= 127 && (mask & bit) != 0
    );
}
#[kani::proof]
fn every_admitted_peer_range_is_nonempty_bounded_and_representable() {
    let (offset, count): (u64, u32) = kani::any();
    if peer_range(offset, count) {
        assert!(offset + count as u64 > offset);
        assert!(count <= 262144);
    } else {
        assert!(count == 0 || count > 262144 || offset > u64::MAX - count as u64);
    }
}
#[kani::proof]
fn duplicate_or_out_of_window_initial_packets_never_create_sessions() {
    let (now, created, seen): (u64, u64, bool) = kani::any();
    let delta = if now > created {
        now - created
    } else {
        created - now
    };
    if let Some(until) = new_datagram_session(now, created, seen) {
        assert!(!seen && delta <= 180 && until >= now && until >= created);
        assert!(until - created == 180 || until == u64::MAX);
        assert!(new_datagram_session(now, created, true).is_none());
    } else {
        assert!(seen || delta > 180);
    }
}
