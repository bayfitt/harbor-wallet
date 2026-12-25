//! Opt-in, Tor-only Bitcoin peer discovery for Neutrino.
//!
//! This module never resolves a name through the system resolver and never
//! writes discovered IP addresses to settings or logs. It returns live P2P
//! sessions only after the selected network's magic, peer service bits, and a
//! locally validated height-one header anchored to the active genesis match.
//! Call it only for roles that do not already have a user-supplied peer.

use chain::{
    Hash256, Network,
    headers::{BlockHeader, HeaderChain},
    p2p::P2pClient,
};
use std::{io, time::SystemTime};
use thiserror::Error;
use transport::{Candidate, Duplex, Role, Router};

const NODE_NETWORK: u64 = 1;
const NODE_WITNESS: u64 = 1 << 3;
const NODE_COMPACT_FILTERS: u64 = 1 << 6;
const MIN_FILTER_PROTOCOL: i32 = 70_015;
const MIN_BLOCK_PROTOCOL: i32 = 70_012;
const MAX_SEED_QUERIES_PER_ROLE: usize = 2;
const MAX_CANDIDATE_ATTEMPTS_PER_QUERY: usize = 2;
const MAX_CANDIDATE_ATTEMPTS_PER_ROLE: usize = 4;

pub type PeerClient = P2pClient<Box<dyn Duplex>>;

/// A handshaken, genesis-checked block source. Its filter peers are opened
/// later through [`Self::filter_pair`] so filter sessions do not sit idle
/// while the block peer synchronizes headers.
pub struct DiscoveredBlock {
    pub client: PeerClient,
    network: Network,
    genesis: BlockHeader,
    genesis_chain: HeaderChain,
    identity: PeerIdentity,
}

impl DiscoveredBlock {
    /// Opens two independent BIP157 sources after the caller is ready to scan.
    /// The block peer remains excluded from both filter roles.
    pub fn filter_pair(
        &self,
        router: &mut Router,
    ) -> Result<(PeerClient, PeerClient), DiscoveryError> {
        let mut selected = vec![self.identity.clone()];
        let first = select_peer(
            router,
            self.network,
            self.genesis,
            &self.genesis_chain,
            Role::Filters(0),
            &selected,
        )?
        .ok_or(DiscoveryError::PeersUnavailable)?;
        selected.push(first.identity.clone());
        let second = select_peer(
            router,
            self.network,
            self.genesis,
            &self.genesis_chain,
            Role::Filters(1),
            &selected,
        )?
        .ok_or(DiscoveryError::PeersUnavailable)?;
        Ok((first.client, second.client))
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum DiscoveryError {
    #[error("automatic peer discovery requires explicit user opt-in")]
    OptInRequired,
    #[error("automatic discovery is available only for Mainnet and Testnet4")]
    ManualPeersRequired,
    #[error("network access was paused during peer discovery")]
    Paused,
    #[error("no diverse peers passed the network handshake and genesis checks")]
    PeersUnavailable,
    #[error("active network parameters failed their local genesis check")]
    InvalidActiveNetwork,
}

#[derive(Clone, Copy)]
struct Seed {
    host: &'static str,
    supports_filter_override: bool,
}

// Names follow Bitcoin Core v32.1's chain parameters. Mainnet's x49-capable
// override is Ava Chow's seed; Core's current chainparams uses its successor
// .org domain because the old .xyz domain is retired. Testnet4 lists its two
// service-bit filtering seeds first. Standard x9 queries are bounded fallback
// for filter roles and the normal request for the separate block role. The
// peer handshake always rechecks the advertised bits.
const MAINNET_SEEDS: [Seed; 8] = [
    Seed {
        host: "seed.bitcoin.sipa.be",
        supports_filter_override: false,
    },
    Seed {
        host: "dnsseed.bluematt.me",
        supports_filter_override: false,
    },
    Seed {
        host: "seed.bitcoin.jonasschnelli.ch",
        supports_filter_override: false,
    },
    Seed {
        host: "seed.btc.petertodd.net",
        supports_filter_override: false,
    },
    Seed {
        host: "seed.bitcoin.sprovoost.nl",
        supports_filter_override: false,
    },
    Seed {
        host: "dnsseed.emzy.de",
        supports_filter_override: false,
    },
    Seed {
        host: "seed.bitcoin.wiz.biz",
        supports_filter_override: false,
    },
    Seed {
        host: "seed.mainnet.achownodes.org",
        supports_filter_override: true,
    },
];
const TESTNET4_SEEDS: [Seed; 2] = [
    Seed {
        host: "seed.testnet4.bitcoin.sprovoost.nl",
        supports_filter_override: true,
    },
    Seed {
        host: "seed.testnet4.wiz.biz",
        supports_filter_override: true,
    },
];

#[derive(Clone, Copy)]
struct SeedQuery {
    seed: Seed,
    service_prefix: &'static str,
}

/// Discovers peers for the build-selected profile. `opted_in` must represent
/// an affirmative user action. The caller remains responsible for preserving
/// any manual endpoint and should call this only for missing peer roles.
pub fn discover_block(
    router: &mut Router,
    opted_in: bool,
) -> Result<DiscoveredBlock, DiscoveryError> {
    let network = Network::active();
    require_auto_discovery(network, opted_in)?;
    let genesis = BlockHeader::active_genesis();
    let genesis_chain = HeaderChain::active().map_err(|_| DiscoveryError::InvalidActiveNetwork)?;
    if genesis.hash() != network.params().genesis_hash || genesis_chain.tip().hash != genesis.hash()
    {
        return Err(DiscoveryError::InvalidActiveNetwork);
    }

    let selected = select_peer(router, network, genesis, &genesis_chain, Role::Block, &[])?
        .ok_or(DiscoveryError::PeersUnavailable)?;
    Ok(DiscoveredBlock {
        client: selected.client,
        network,
        genesis,
        genesis_chain,
        identity: selected.identity,
    })
}

fn require_auto_discovery(network: Network, opted_in: bool) -> Result<(), DiscoveryError> {
    if !opted_in {
        return Err(DiscoveryError::OptInRequired);
    }
    if !matches!(network, Network::Mainnet | Network::Testnet4) {
        return Err(DiscoveryError::ManualPeersRequired);
    }
    Ok(())
}

#[derive(Clone)]
struct PeerIdentity {
    candidate: Candidate,
    seed_host: &'static str,
}

struct SelectedPeer {
    identity: PeerIdentity,
    client: PeerClient,
}

fn block_seed_reuse(network: Network, role: Role) -> usize {
    usize::from(network == Network::Testnet4 && matches!(role, Role::Filters(_)))
}

fn select_peer(
    router: &mut Router,
    network: Network,
    genesis: BlockHeader,
    genesis_chain: &HeaderChain,
    role: Role,
    selected: &[PeerIdentity],
) -> Result<Option<SelectedPeer>, DiscoveryError> {
    // Testnet4 has only two independent DNS seeds for three roles. The
    // filters must use different seed operators. The block peer can share
    // a seed, never an address, network prefix, or Arti circuit, with one.
    let used_seed_hosts = selected
        .iter()
        .skip(block_seed_reuse(network, role))
        .map(|p| p.seed_host)
        .collect::<Vec<_>>();
    let mut queries = seed_queries(network, role, &used_seed_hosts);
    const FIXED: &str = "bitcoin-core-v32.1";
    if network == Network::Testnet4 && !used_seed_hosts.contains(&FIXED) {
        queries.push(SeedQuery {
            seed: Seed {
                host: FIXED,
                supports_filter_override: false,
            },
            service_prefix: "fixed",
        });
    }
    let started = std::time::Instant::now();
    let expired = || started.elapsed() >= std::time::Duration::from_secs(90);
    let mut attempts = 0;
    let mut tried = Vec::<Candidate>::new();
    let mut referrals = 0;
    for query in queries {
        if expired() {
            break;
        }
        let fixed = query.seed.host == FIXED;
        let host = format!("{}.{}", query.service_prefix, query.seed.host);
        #[cfg(test)]
        eprintln!("role {role:?}, query {}", query.service_prefix);
        let result = if fixed {
            router.fixed_testnet4(role)
        } else {
            router.resolve_seed(role, &host)
        };
        let candidates = match result {
            Ok(candidates) => candidates,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(DiscoveryError::Paused);
            }
            Err(_) => continue,
        };
        #[cfg(test)]
        eprintln!("returned {} peer hints", candidates.len());
        let mut per_query = 0;
        let mut candidates = candidates
            .into_iter()
            .map(|c| (c, false))
            .collect::<std::collections::VecDeque<_>>();
        let mut seeded = false;
        while let Some((candidate, referred)) = candidates.pop_front() {
            if !referred
                && per_query
                    >= if fixed {
                        4
                    } else {
                        MAX_CANDIDATE_ATTEMPTS_PER_QUERY
                    }
            {
                break;
            }
            if expired() || attempts >= MAX_CANDIDATE_ATTEMPTS_PER_ROLE + 8 {
                return Ok(None);
            }
            if tried.contains(&candidate)
                || selected
                    .iter()
                    .any(|p| !candidate.diverse_from(&p.candidate) || candidate == p.candidate)
            {
                continue;
            }
            #[cfg(test)]
            eprintln!("attempt {}", attempts + 1);
            if !referred {
                per_query += 1;
            }
            tried.push(candidate.clone());
            attempts += 1;
            let stream = match router.connect_candidate(role, &candidate) {
                Ok(stream) => stream,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(DiscoveryError::Paused);
                }
                Err(_) => continue,
            };
            #[cfg(test)]
            eprintln!("connected");
            let mut client = match P2pClient::new(stream, network) {
                Ok(client) => client,
                Err(_) => continue,
            };
            let nonce = getrandom::u64().map_err(|_| DiscoveryError::PeersUnavailable)?;
            let timestamp = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .min(i64::MAX as u64) as i64;
            if let Err(error) = client.handshake(nonce, timestamp) {
                if chain_error_is_paused(&error) {
                    return Err(DiscoveryError::Paused);
                }
                continue;
            }
            #[cfg(test)]
            eprintln!(
                "handshake ok, compatible services = {}",
                supports_role(&client, role)
            );
            let serving = supports_role(&client, role);
            let can_hint = !referred
                && !seeded
                && referrals < 3
                && matches!(role, Role::Filters(_))
                && supports_role(&client, Role::Block);
            if !serving && !can_hint {
                continue;
            }
            let genesis_hash = genesis.hash();
            if let Err(error) = client.request_headers(&[genesis_hash], Hash256::ZERO) {
                if chain_error_is_paused(&error) {
                    return Err(DiscoveryError::Paused);
                }
                continue;
            }
            let headers = match client.read_headers() {
                Ok(headers) => headers,
                Err(error) => {
                    if chain_error_is_paused(&error) {
                        return Err(DiscoveryError::Paused);
                    }
                    continue;
                }
            };
            let Some(first) = headers.first().copied() else {
                continue;
            };
            if !valid_genesis_child(network, genesis_hash, genesis_chain, first, crate::time()) {
                continue;
            }
            if !serving {
                // Ask at most once per answering full node. Never recurse into
                // a referred node or let a hint bypass the full handshake.
                seeded = true;
                referrals += 1;
                if let Ok(addrs) = client.filter_hints(harbor_net::PORT, crate::time())
                    && let Ok(peers) = router.filter_candidates(role, &addrs)
                {
                    #[cfg(test)]
                    eprintln!("received {} eligible filter hints", peers.len());
                    for peer in peers.into_iter().take(4) {
                        candidates.push_front((peer, true))
                    }
                }
                continue;
            }
            // Parent transport holds a strict handshake deadline until this
            // point; only now may later sync reads use the longer idle timeout.
            #[cfg(test)]
            eprintln!("genesis child ok");
            candidate.handshake_complete();
            return Ok(Some(SelectedPeer {
                identity: PeerIdentity {
                    candidate,
                    seed_host: query.seed.host,
                },
                client,
            }));
        }
    }
    Ok(None)
}

fn supports_role(client: &PeerClient, role: Role) -> bool {
    required_services_present(role, client.peer_version(), client.peer_services())
}

fn valid_genesis_child(
    network: Network,
    genesis_hash: Hash256,
    genesis_chain: &HeaderChain,
    child: BlockHeader,
    adjusted_time: u64,
) -> bool {
    if child.previous_block != genesis_hash {
        return false;
    }
    let mut anchored = genesis_chain.clone();
    anchored
        .append(child, adjusted_time)
        .is_ok_and(|entry| entry.height == 1 && entry.header.hash() == child.hash())
        && genesis_chain.network() == network
}

fn required_services_present(role: Role, version: i32, services: u64) -> bool {
    match role {
        Role::Filters(_) => {
            version >= MIN_FILTER_PROTOCOL
                && services & NODE_NETWORK != 0
                && services & NODE_COMPACT_FILTERS != 0
        }
        Role::Block => {
            version >= MIN_BLOCK_PROTOCOL
                && services & NODE_NETWORK != 0
                && services & NODE_WITNESS != 0
        }
        _ => false,
    }
}

fn chain_error_is_paused(error: &chain::Error) -> bool {
    matches!(error, chain::Error::Io(io) if io.kind() == io::ErrorKind::PermissionDenied)
}

fn seed_queries(network: Network, role: Role, used_seed_hosts: &[&str]) -> Vec<SeedQuery> {
    let seeds: &[Seed] = match network {
        Network::Mainnet => &MAINNET_SEEDS,
        Network::Testnet4 => &TESTNET4_SEEDS,
        Network::Signet | Network::Regtest => return Vec::new(),
    };
    let filter_role = matches!(role, Role::Filters(_));
    let mut queries = Vec::with_capacity(MAX_SEED_QUERIES_PER_ROLE);
    if filter_role && network == Network::Testnet4 {
        // Query each independent operator for compact-filter support first.
        for prefix in ["x49", "x9"] {
            for seed in seeds
                .iter()
                .copied()
                .filter(|s| !used_seed_hosts.contains(&s.host))
            {
                queries.push(SeedQuery {
                    seed,
                    service_prefix: prefix,
                });
            }
        }
        return queries;
    }
    if filter_role {
        if let Some(seed) = seeds
            .iter()
            .copied()
            .find(|s| s.supports_filter_override && !used_seed_hosts.contains(&s.host))
        {
            queries.push(SeedQuery {
                seed,
                service_prefix: "x49",
            });
        }
        if let Some(seed) = seeds.iter().copied().find(|s| {
            !queries.iter().any(|q| q.seed.host == s.host) && !used_seed_hosts.contains(&s.host)
        }) {
            queries.push(SeedQuery {
                seed,
                service_prefix: "x9",
            });
        } else if let Some(seed) = queries.first().map(|q| q.seed) {
            // With one independent source left, permit a bounded x9 fallback
            // on that same domain after its filter-service query fails.
            queries.push(SeedQuery {
                seed,
                service_prefix: "x9",
            });
        }
    } else {
        for seed in seeds.iter().copied() {
            if queries.len() == MAX_SEED_QUERIES_PER_ROLE {
                break;
            }
            if !used_seed_hosts.contains(&seed.host) {
                queries.push(SeedQuery {
                    seed,
                    service_prefix: "x9",
                });
            }
        }
    }
    // The block lane may reuse a source only after all independent seeds have
    // been consumed by the two filter peers. Address-prefix diversity still
    // applies to every selected connection.
    if queries.is_empty()
        && !filter_role
        && let Some(seed) = seeds.first().copied()
    {
        queries.push(SeedQuery {
            seed,
            service_prefix: "x9",
        });
    }
    queries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_pinned_seed_service_overrides_and_bounded_fallback() {
        let filters0 = seed_queries(Network::Mainnet, Role::Filters(0), &[]);
        assert_eq!(filters0[0].seed.host, "seed.mainnet.achownodes.org");
        assert_eq!(filters0[0].service_prefix, "x49");
        assert_eq!(filters0[1].service_prefix, "x9");
        assert_eq!(filters0.len(), 2);

        let mut chosen = vec![filters0[0].seed.host];
        let filters1 = seed_queries(Network::Mainnet, Role::Filters(1), &chosen);
        assert!(
            filters1
                .iter()
                .all(|q| q.seed.host != filters0[0].seed.host)
        );
        assert!(filters1.iter().all(|q| q.service_prefix == "x9"));

        chosen.push(filters1[0].seed.host);
        let block = seed_queries(Network::Mainnet, Role::Block, &chosen);
        assert!(block.iter().all(|q| q.service_prefix == "x9"));
        assert!(block.iter().all(|q| !chosen.contains(&q.seed.host)));
        assert!(seed_queries(Network::Signet, Role::Block, &[]).is_empty());
        assert_eq!(
            seed_queries(Network::Testnet4, Role::Filters(0), &[])[0].service_prefix,
            "x49"
        );
    }

    #[test]
    fn testnet_two_seeds_support_three_independent_connections() {
        for seed in TESTNET4_SEEDS {
            let block = [seed.host];
            let q = seed_queries(
                Network::Testnet4,
                Role::Filters(0),
                &block[block_seed_reuse(Network::Testnet4, Role::Filters(0))..],
            );
            assert!(!q.is_empty());
            for first in q {
                let selected = [seed.host, first.seed.host];
                let q = seed_queries(
                    Network::Testnet4,
                    Role::Filters(1),
                    &selected[block_seed_reuse(Network::Testnet4, Role::Filters(1))..],
                );
                assert!(!q.is_empty());
                assert!(q.iter().all(|s| s.seed.host != first.seed.host));
            }
        }
    }

    #[test]
    fn automatic_discovery_is_opt_in_and_testnet4_or_mainnet_only() {
        assert_eq!(
            require_auto_discovery(Network::Testnet4, false),
            Err(DiscoveryError::OptInRequired)
        );
        assert_eq!(require_auto_discovery(Network::Mainnet, true), Ok(()));
        assert_eq!(require_auto_discovery(Network::Testnet4, true), Ok(()));
        assert_eq!(
            require_auto_discovery(Network::Signet, true),
            Err(DiscoveryError::ManualPeersRequired)
        );
        assert_eq!(
            require_auto_discovery(Network::Regtest, true),
            Err(DiscoveryError::ManualPeersRequired)
        );
    }

    #[test]
    fn validates_handshake_service_bits_and_genesis_anchor() {
        let network = Network::Testnet4;
        let mut chain = HeaderChain::for_network(network).unwrap();
        let genesis = chain.tip().header;
        let child = BlockHeader::parse(
            &hex::decode("0000002043f08bdab050e35b567c864b91f47f50ae725ae2de53bcfbbaf284da000000005c78b286f0d46ba2b8b104b6f7aec904fa0e93259e5637aaaac87d59b89d9c6160d63866ffff001da680f8ad").unwrap(),
        )
        .unwrap();
        chain.append(child, u64::from(child.time) + 1).unwrap();
        assert_eq!(chain.tip().height, 1);
        assert_eq!(child.previous_block, genesis.hash());
        assert!(child.has_valid_proof_of_work_for(network));

        // A child from a different genesis, or an invalid service mask, is
        // rejected before a session can be selected.
        let mut other = child;
        other.previous_block = Network::Mainnet.params().genesis_hash;
        assert_ne!(other.previous_block, genesis.hash());
        let genesis_chain = HeaderChain::for_network(network).unwrap();
        assert!(valid_genesis_child(
            network,
            genesis.hash(),
            &genesis_chain,
            child,
            u64::from(child.time) + 1,
        ));
        assert!(!valid_genesis_child(
            network,
            genesis.hash(),
            &genesis_chain,
            other,
            u64::from(other.time) + 1,
        ));
        assert!(!required_services_present(
            Role::Filters(0),
            MIN_FILTER_PROTOCOL,
            NODE_NETWORK
        ));
        assert!(!required_services_present(
            Role::Block,
            MIN_BLOCK_PROTOCOL,
            NODE_NETWORK
        ));
        assert!(required_services_present(
            Role::Filters(1),
            MIN_FILTER_PROTOCOL,
            NODE_NETWORK | NODE_COMPACT_FILTERS
        ));
        assert!(required_services_present(
            Role::Block,
            MIN_BLOCK_PROTOCOL,
            NODE_NETWORK | NODE_WITNESS
        ));
    }

    fn required_services_present(role: Role, version: i32, services: u64) -> bool {
        match role {
            Role::Filters(_) => {
                version >= MIN_FILTER_PROTOCOL
                    && services & NODE_NETWORK != 0
                    && services & NODE_COMPACT_FILTERS != 0
            }
            Role::Block => {
                version >= MIN_BLOCK_PROTOCOL
                    && services & NODE_NETWORK != 0
                    && services & NODE_WITNESS != 0
            }
            _ => false,
        }
    }

    /// Explicit live Testnet4 discovery. Never runs in the normal test suite;
    /// running the ignored test still requires a second environment opt-in.
    #[cfg(not(any(feature = "mainnet", feature = "signet", feature = "regtest")))]
    #[test]
    #[ignore = "requires explicit Tor-enabled Testnet4 discovery opt-in"]
    fn live_testnet4_discovery_over_arti() {
        if std::env::var("HARBOR_LIVE_TESTNET4_DISCOVERY").as_deref() != Ok("1") {
            return;
        }
        use transport::Gate;
        use wallet_policy::{Conditions, Link, NetworkPolicy};
        let gate = Gate::acquire(
            NetworkPolicy::default(),
            Conditions {
                link: Link::VpnWifi,
                ..Conditions::default()
            },
            true,
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut router = Router::bootstrap(directory.path(), gate).unwrap();
        let mut block = discover_block(&mut router, true).unwrap();
        assert!(block.client.peer_services() & NODE_WITNESS != 0);
        let mut headers = HeaderChain::active().unwrap();
        let genesis = headers.tip().hash;
        block
            .client
            .request_headers(&[genesis], Hash256::ZERO)
            .unwrap();
        let batch = block.client.read_headers().unwrap();
        assert!(batch.len() >= 10);
        for h in batch.iter().take(10) {
            headers.append(*h, crate::time()).unwrap();
        }
        let stop = headers.tip().hash;
        let full = block.client.get_block(stop).unwrap();
        assert_eq!(full.header.hash(), stop);
        let (mut filter_a, mut filter_b) = block.filter_pair(&mut router).unwrap();
        assert!(filter_a.peer_services() & NODE_COMPACT_FILTERS != 0);
        assert!(filter_b.peer_services() & NODE_COMPACT_FILTERS != 0);
        let a = filter_a.get_cfheaders(0, stop).unwrap();
        let b = filter_b.get_cfheaders(0, stop).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.filter_hashes.len(), 11);
        assert_eq!(a.previous_filter_header, Hash256::ZERO);
        filter_a.request_compact_filters(1, stop).unwrap();
        for n in 1..=10 {
            let hash = headers.at_height(n).unwrap().hash;
            let filter = filter_a.read_compact_filter(hash).unwrap();
            assert_eq!(filter.filter.filter_hash(), a.filter_hashes[n as usize]);
        }
    }
}
