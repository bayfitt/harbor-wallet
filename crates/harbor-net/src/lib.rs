//! The single build-time authority for network and storage identity.
//!
//! A wallet cannot switch chains in response to a URI, server or backup.
//! Testnet4 and Signet share an address encoding. Check the genesis separately.
//! Parameters follow Bitcoin Core v32.1 src/kernel/chainparams.cpp.
#![no_std]
#![forbid(unsafe_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    Testnet4,
    Regtest,
    Signet,
    Mainnet,
}

impl Profile {
    pub const ALL: [Self; 4] = [Self::Testnet4, Self::Regtest, Self::Signet, Self::Mainnet];

    /// Profile selected at build time. Conflicting network features fail
    /// closed to Testnet4, including Cargo's `--all-features` mode.
    pub const fn active() -> Self {
        ACTIVE
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Testnet4 => "testnet4",
            Self::Regtest => "regtest",
            Self::Signet => "signet",
            Self::Mainnet => "mainnet",
        }
    }

    pub const fn genesis(self) -> &'static str {
        match self {
            Self::Testnet4 => "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
            Self::Regtest => "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
            Self::Signet => "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
            Self::Mainnet => "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        }
    }
}

pub const fn select(testnet4: bool, mainnet: bool, signet: bool, regtest: bool) -> Profile {
    match (testnet4, mainnet, signet, regtest) {
        (true, false, false, false) => Profile::Testnet4,
        (false, true, false, false) => Profile::Mainnet,
        (false, false, true, false) => Profile::Signet,
        (false, false, false, true) => Profile::Regtest,
        // An empty feature set and a union of network features both select
        // the non-live default. Mainnet requires an explicit single profile.
        _ => Profile::Testnet4,
    }
}
pub const ACTIVE: Profile = select(
    cfg!(feature = "testnet4"),
    cfg!(feature = "mainnet"),
    cfg!(feature = "signet"),
    cfg!(feature = "regtest"),
);
pub const fn active() -> Profile {
    Profile::active()
}
pub const MAINNET: bool = matches!(ACTIVE, Profile::Mainnet);
pub const NAME: &str = ACTIVE.name();
pub const LABEL: &str = match ACTIVE {
    Profile::Testnet4 => "Testnet4",
    Profile::Regtest => "Regtest",
    Profile::Signet => "Signet",
    Profile::Mainnet => "Mainnet",
};
pub const BADGE: &str = match ACTIVE {
    Profile::Testnet4 => "TESTNET4",
    Profile::Regtest => "REGTEST",
    Profile::Signet => "SIGNET",
    Profile::Mainnet => "MAINNET",
};
pub const GENESIS: &str = ACTIVE.genesis();
/// Bitcoin Core's built-in BIP325 default Signet challenge script.
pub const SIGNET_DEFAULT_CHALLENGE: &[u8] = &[
    0x51, 0x21, 0x03, 0xad, 0x5e, 0x0e, 0xda, 0xd1, 0x8c, 0xb1, 0xf0, 0xfc, 0x0d, 0x28, 0xa3, 0xd4,
    0xf1, 0xf3, 0xe4, 0x45, 0x64, 0x03, 0x37, 0x48, 0x9a, 0xbb, 0x10, 0x40, 0x4f, 0x2d, 0x1e, 0x08,
    0x6b, 0xe4, 0x30, 0x21, 0x03, 0x59, 0xef, 0x50, 0x21, 0x96, 0x4f, 0xe2, 0x2d, 0x6f, 0x8e, 0x05,
    0xb2, 0x46, 0x3c, 0x95, 0x40, 0xce, 0x96, 0x88, 0x3f, 0xe3, 0xb2, 0x78, 0x76, 0x0f, 0x04, 0x8f,
    0x51, 0x89, 0xf2, 0xe6, 0xc4, 0x52, 0xae,
];
pub const MAGIC: [u8; 4] = match ACTIVE {
    Profile::Testnet4 => [0x1c, 0x16, 0x3f, 0x28],
    Profile::Regtest => [0xfa, 0xbf, 0xb5, 0xda],
    Profile::Signet => [0x0a, 0x03, 0xcf, 0x40],
    Profile::Mainnet => [0xf9, 0xbe, 0xb4, 0xd9],
};
pub const PORT: u16 = match ACTIVE {
    Profile::Testnet4 => 48333,
    Profile::Regtest => 18444,
    Profile::Signet => 38333,
    Profile::Mainnet => 8333,
};
pub const HRP: &str = match ACTIVE {
    Profile::Mainnet => "bc",
    Profile::Regtest => "bcrt",
    _ => "tb",
};
pub const COIN_TYPE: u32 = if MAINNET { 0 } else { 1 };
pub const P2PKH: u8 = if MAINNET { 0 } else { 111 };
pub const P2SH: u8 = if MAINNET { 5 } else { 196 };
pub const XPUB: [u8; 4] = if MAINNET {
    [0x04, 0x88, 0xb2, 0x1e]
} else {
    [0x04, 0x35, 0x87, 0xcf]
};
pub const XPUB_TEXT: &str = if MAINNET { "xpub" } else { "tpub" };
pub const ESPLORA_BASE: &str = match ACTIVE {
    Profile::Testnet4 => "/testnet4/api",
    Profile::Signet => "/signet/api",
    Profile::Mainnet => "/api",
    Profile::Regtest => "/regtest/api",
};

/// Domain-separate encrypted files and proof frames. Preserve the original
/// Testnet4 byte, including for existing backups. Authenticated payloads cover
/// the whole header, so editing the network byte cannot convert a wallet.
pub const fn file_magic(mut template: [u8; 8], index: usize) -> [u8; 8] {
    assert!(template[index] == b'4');
    template[index] = match ACTIVE {
        Profile::Testnet4 => b'4',
        Profile::Regtest => b'R',
        Profile::Signet => b'S',
        Profile::Mainnet => b'M',
    };
    template
}

/// Static network-specific constants for file names, URL paths and AEAD
/// contexts. Mainnet and test networks never share an encryption domain.
#[macro_export]
macro_rules! scoped {
    ($prefix:literal, $suffix:literal) => {
        match $crate::ACTIVE {
            $crate::Profile::Testnet4 => concat!($prefix, "Testnet4", $suffix),
            $crate::Profile::Regtest => concat!($prefix, "Regtest", $suffix),
            $crate::Profile::Signet => concat!($prefix, "Signet", $suffix),
            $crate::Profile::Mainnet => concat!($prefix, "Mainnet", $suffix),
        }
    };
}
pub const CHAIN_DIR: &str = match ACTIVE {
    Profile::Testnet4 => "chain4",
    Profile::Regtest => "chain-regtest",
    Profile::Signet => "chain-signet",
    Profile::Mainnet => "chain-mainnet",
};
pub const APPLICATION_ID: &str = match ACTIVE {
    Profile::Testnet4 => "org.harbor.testnet",
    Profile::Regtest => "org.harbor.regtest",
    Profile::Signet => "org.harbor.signet",
    Profile::Mainnet => "org.harbor.mainnet",
};
// Use the production Harbor package identity for the unified Android app.
pub const ANDROID_UNIFIED_ID: &str = "org.harbor.wallet";
pub const PROOF_PATH: &str = match ACTIVE {
    Profile::Testnet4 => "/testnet4/proofs",
    Profile::Regtest => "/regtest/proofs",
    Profile::Signet => "/signet/proofs",
    Profile::Mainnet => "/mainnet/proofs",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_android_uses_the_production_package_identity() {
        assert_eq!(ANDROID_UNIFIED_ID, "org.harbor.wallet");
        assert!(!ANDROID_UNIFIED_ID.contains("alpha"));
    }

    #[test]
    fn live_money_is_never_selected_by_default_or_feature_union() {
        for mask in 0..16 {
            let p = select(mask & 1 != 0, mask & 2 != 0, mask & 4 != 0, mask & 8 != 0);
            assert_eq!(matches!(p, Profile::Mainnet), mask == 2);
            assert_eq!(matches!(p, Profile::Signet), mask == 4);
            assert_eq!(matches!(p, Profile::Regtest), mask == 8);
            assert_eq!(matches!(p, Profile::Testnet4), ![2, 4, 8].contains(&mask));
        }
        assert!(NAME.eq_ignore_ascii_case(LABEL));
        assert_eq!(GENESIS.len(), 64);
        assert_eq!(MAINNET, HRP == "bc");
        assert_eq!(MAINNET, COIN_TYPE == 0);
        assert_eq!(MAINNET, BADGE == "MAINNET");
    }

    #[test]
    fn signet_default_challenge_matches_the_protocol_message_start() {
        assert_eq!(SIGNET_DEFAULT_CHALLENGE.len(), 71);
        use sha2::{Digest, Sha256};
        let first = Sha256::new()
            .chain_update([71])
            .chain_update(SIGNET_DEFAULT_CHALLENGE)
            .finalize();
        let hash = Sha256::digest(first);
        assert_eq!(hash[..4], [0x0a, 0x03, 0xcf, 0x40]);
        let expected: [u8; 4] = match ACTIVE {
            Profile::Signet => hash[..4].try_into().unwrap(),
            Profile::Regtest => [0xfa, 0xbf, 0xb5, 0xda],
            Profile::Testnet4 => [0x1c, 0x16, 0x3f, 0x28],
            Profile::Mainnet => [0xf9, 0xbe, 0xb4, 0xd9],
        };
        assert_eq!(MAGIC, expected);
    }
}
