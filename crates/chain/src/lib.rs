//! Bitcoin chain primitives, Neutrino filters, and Electrum transport.
//!
//! This crate deliberately does not claim to validate Bitcoin scripts or all
//! block/transaction consensus rules. Electrum history and heights are remote
//! claims; use verified headers, merkle proofs, and compact-filter commitments
//! before treating them as confirmed. Raw transaction parsing checks structure,
//! txid, and selected payment scripts only.

pub mod block;
pub mod electrum;
mod error;
pub mod filter;
pub mod hash;
pub mod headers;
pub mod p2p;
pub mod transaction;
#[cfg(feature = "utreexo")]
pub mod utreexo;
pub mod utxo;

pub use block::Block;
pub use error::{Error, Result};
pub use hash::{Hash256, Txid, sha256d};
pub use transaction::{OutPoint, Transaction, TxInput, TxOutput};
pub use utxo::{Coin, UtxoLookup};

/// A Bitcoin chain profile selected by the build or requested by a caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    /// Bitcoin Testnet4 (BIP94), message start `1c163f28`, port 48333.
    Testnet4,
    /// Bitcoin's default BIP325 Signet, including its block challenge.
    Signet,
    /// Local regression-test chain.
    Regtest,
    /// Bitcoin mainnet.
    Mainnet,
}

impl Network {
    /// Build-selected profile. Conflicting Cargo network features fail closed
    /// to Testnet4 in `harbor-net`.
    pub const fn active() -> Self {
        match harbor_net::Profile::active() {
            harbor_net::Profile::Testnet4 => Self::Testnet4,
            harbor_net::Profile::Signet => Self::Signet,
            harbor_net::Profile::Regtest => Self::Regtest,
            harbor_net::Profile::Mainnet => Self::Mainnet,
        }
    }

    pub const fn from_profile(profile: harbor_net::Profile) -> Self {
        match profile {
            harbor_net::Profile::Testnet4 => Self::Testnet4,
            harbor_net::Profile::Signet => Self::Signet,
            harbor_net::Profile::Regtest => Self::Regtest,
            harbor_net::Profile::Mainnet => Self::Mainnet,
        }
    }

    pub const fn profile(self) -> harbor_net::Profile {
        match self {
            Self::Testnet4 => harbor_net::Profile::Testnet4,
            Self::Signet => harbor_net::Profile::Signet,
            Self::Regtest => harbor_net::Profile::Regtest,
            Self::Mainnet => harbor_net::Profile::Mainnet,
        }
    }

    pub const fn params(self) -> &'static NetworkParams {
        match self {
            Self::Testnet4 => &TESTNET4,
            Self::Signet => &SIGNET,
            Self::Regtest => &REGTEST,
            Self::Mainnet => &MAINNET,
        }
    }
}

/// Parameters pinned for Bitcoin Testnet4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkParams {
    pub network: Network,
    pub magic: [u8; 4],
    pub default_port: u16,
    pub genesis_hash: Hash256,
    pub genesis_merkle_root: Hash256,
    pub genesis_time: u32,
    pub genesis_bits: u32,
    pub genesis_nonce: u32,
    pub pow_limit_bits: u32,
    pub pow_limit: [u8; 32],
    pub allow_min_difficulty: bool,
    pub no_retargeting: bool,
    pub bip94: bool,
    pub bip34_height: u32,
    pub bip65_height: u32,
    pub bip66_height: u32,
    pub csv_height: u32,
    pub segwit_height: u32,
    /// Taproot is active from genesis on these profiles; mainnet activation
    /// is height 709632 (BIP9's minimum activation height).
    pub taproot_height: u32,
}

/// Bitcoin Core's Testnet4 genesis parameters.
pub const TESTNET4: NetworkParams = NetworkParams {
    network: Network::Testnet4,
    magic: [0x1c, 0x16, 0x3f, 0x28],
    default_port: 48333,
    genesis_hash: Hash256([
        0x43, 0xf0, 0x8b, 0xda, 0xb0, 0x50, 0xe3, 0x5b, 0x56, 0x7c, 0x86, 0x4b, 0x91, 0xf4, 0x7f,
        0x50, 0xae, 0x72, 0x5a, 0xe2, 0xde, 0x53, 0xbc, 0xfb, 0xba, 0xf2, 0x84, 0xda, 0x00, 0x00,
        0x00, 0x00,
    ]),
    genesis_merkle_root: Hash256([
        0x4e, 0x7b, 0x2b, 0x91, 0x28, 0xfe, 0x02, 0x91, 0xdb, 0x06, 0x93, 0xaf, 0x2a, 0xe4, 0x18,
        0xb7, 0x67, 0xe6, 0x57, 0xcd, 0x40, 0x7e, 0x80, 0xcb, 0x14, 0x34, 0x22, 0x1e, 0xae, 0xa7,
        0xa0, 0x7a,
    ]),
    genesis_time: 1_714_777_860,
    genesis_bits: 0x1d00ffff,
    genesis_nonce: 393_743_547,
    pow_limit_bits: 0x1d00ffff,
    pow_limit: {
        let mut limit = [0; 32];
        limit[26] = 0xff;
        limit[27] = 0xff;
        limit
    },
    allow_min_difficulty: true,
    no_retargeting: false,
    bip94: true,
    bip34_height: 1,
    bip65_height: 1,
    bip66_height: 1,
    csv_height: 1,
    segwit_height: 1,
    taproot_height: 0,
};

pub const SIGNET: NetworkParams = NetworkParams {
    network: Network::Signet,
    magic: [0x0a, 0x03, 0xcf, 0x40],
    default_port: 38_333,
    genesis_hash: Hash256([
        0xf6, 0x1e, 0xee, 0x3b, 0x63, 0xa3, 0x80, 0xa4, 0x77, 0xa0, 0x63, 0xaf, 0x32, 0xb2, 0xbb,
        0xc9, 0x7c, 0x9f, 0xf9, 0xf0, 0x1f, 0x2c, 0x42, 0x25, 0xe9, 0x73, 0x98, 0x81, 0x08, 0x00,
        0x00, 0x00,
    ]),
    genesis_merkle_root: Hash256([
        0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76, 0x8f,
        0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32, 0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e,
        0x5e, 0x4a,
    ]),
    genesis_time: 1_598_918_400,
    genesis_bits: 0x1e03_77ae,
    genesis_nonce: 52_613_770,
    pow_limit_bits: 0x1e03_77ae,
    pow_limit: {
        let mut limit = [0; 32];
        limit[27] = 0xae;
        limit[28] = 0x77;
        limit[29] = 0x03;
        limit
    },
    allow_min_difficulty: false,
    no_retargeting: false,
    bip94: false,
    bip34_height: 1,
    bip65_height: 1,
    bip66_height: 1,
    csv_height: 1,
    segwit_height: 1,
    taproot_height: 0,
};

pub const REGTEST: NetworkParams = NetworkParams {
    network: Network::Regtest,
    magic: [0xfa, 0xbf, 0xb5, 0xda],
    default_port: 18_444,
    genesis_hash: Hash256([
        0x06, 0x22, 0x6e, 0x46, 0x11, 0x1a, 0x0b, 0x59, 0xca, 0xaf, 0x12, 0x60, 0x43, 0xeb, 0x5b,
        0xbf, 0x28, 0xc3, 0x4f, 0x3a, 0x5e, 0x33, 0x2a, 0x1f, 0xc7, 0xb2, 0xb7, 0x3c, 0xf1, 0x88,
        0x91, 0x0f,
    ]),
    genesis_merkle_root: Hash256([
        0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76, 0x8f,
        0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32, 0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e,
        0x5e, 0x4a,
    ]),
    genesis_time: 1_296_688_602,
    genesis_bits: 0x207f_ffff,
    genesis_nonce: 2,
    pow_limit_bits: 0x207f_ffff,
    pow_limit: {
        let mut limit = [0; 32];
        limit[29] = 0xff;
        limit[30] = 0xff;
        limit[31] = 0x7f;
        limit
    },
    allow_min_difficulty: true,
    no_retargeting: true,
    bip94: false,
    bip34_height: 1,
    bip65_height: 1,
    bip66_height: 1,
    csv_height: 1,
    segwit_height: 0,
    taproot_height: 0,
};

pub const MAINNET: NetworkParams = NetworkParams {
    network: Network::Mainnet,
    magic: [0xf9, 0xbe, 0xb4, 0xd9],
    default_port: 8_333,
    genesis_hash: Hash256([
        0x6f, 0xe2, 0x8c, 0x0a, 0xb6, 0xf1, 0xb3, 0x72, 0xc1, 0xa6, 0xa2, 0x46, 0xae, 0x63, 0xf7,
        0x4f, 0x93, 0x1e, 0x83, 0x65, 0xe1, 0x5a, 0x08, 0x9c, 0x68, 0xd6, 0x19, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]),
    genesis_merkle_root: Hash256([
        0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76, 0x8f,
        0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32, 0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e,
        0x5e, 0x4a,
    ]),
    genesis_time: 1_231_006_505,
    genesis_bits: 0x1d00_ffff,
    genesis_nonce: 2_083_236_893,
    pow_limit_bits: 0x1d00_ffff,
    pow_limit: {
        let mut limit = [0; 32];
        limit[26] = 0xff;
        limit[27] = 0xff;
        limit
    },
    allow_min_difficulty: false,
    no_retargeting: false,
    bip94: false,
    bip34_height: 227_931,
    bip65_height: 388_381,
    bip66_height: 363_725,
    csv_height: 419_328,
    segwit_height: 481_824,
    taproot_height: 709_632,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testnet4_genesis_header_and_hash_are_pinned() {
        let genesis = headers::BlockHeader::testnet4_genesis();
        assert_eq!(genesis.hash(), TESTNET4.genesis_hash);
        assert_eq!(genesis.merkle_root(), TESTNET4.genesis_merkle_root);
    }

    #[test]
    fn active_profile_and_all_core_genesis_parameters_are_self_consistent() {
        assert_eq!(Network::active().profile(), harbor_net::Profile::active());
        assert_eq!(
            headers::BlockHeader::active_genesis().hash(),
            Network::active().params().genesis_hash
        );
        assert_eq!(
            headers::HeaderChain::active().unwrap().network(),
            Network::active()
        );

        for network in [
            Network::Testnet4,
            Network::Regtest,
            Network::Signet,
            Network::Mainnet,
        ] {
            let params = network.params();
            let chain = headers::HeaderChain::for_network(network).unwrap();
            assert_eq!(chain.tip().height, 0);
            assert_eq!(chain.tip().hash, params.genesis_hash);
            assert!(
                headers::BlockHeader::for_network(network).has_valid_proof_of_work_for(network)
            );
        }
    }

    #[test]
    fn buried_activation_heights_match_bitcoin_core_v32_1_profiles() {
        assert_eq!(
            (
                TESTNET4.bip34_height,
                TESTNET4.bip65_height,
                TESTNET4.bip66_height,
                TESTNET4.csv_height,
                TESTNET4.segwit_height,
                TESTNET4.taproot_height,
            ),
            (1, 1, 1, 1, 1, 0)
        );
        assert_eq!(
            (
                SIGNET.bip34_height,
                SIGNET.bip65_height,
                SIGNET.bip66_height,
                SIGNET.csv_height,
                SIGNET.segwit_height,
                SIGNET.taproot_height,
            ),
            (1, 1, 1, 1, 1, 0)
        );
        assert_eq!(
            (
                REGTEST.bip34_height,
                REGTEST.bip65_height,
                REGTEST.bip66_height,
                REGTEST.csv_height,
                REGTEST.segwit_height,
                REGTEST.taproot_height,
            ),
            (1, 1, 1, 1, 0, 0)
        );
        assert_eq!(
            (
                MAINNET.bip34_height,
                MAINNET.bip65_height,
                MAINNET.bip66_height,
                MAINNET.csv_height,
                MAINNET.segwit_height,
                MAINNET.taproot_height,
            ),
            (227_931, 388_381, 363_725, 419_328, 481_824, 709_632)
        );
        assert_eq!(
            (TESTNET4.bip94, SIGNET.bip94, REGTEST.bip94, MAINNET.bip94),
            (true, false, false, false)
        );
    }
}
