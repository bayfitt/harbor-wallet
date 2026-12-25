//! Collect a bounded public Testnet4 prefix for offline validation experiments.
//! This desktop tool intentionally retains raw blocks. The wallet does not.
//! Verify the resulting directory with harbor-proofs and harbor-node.
#![forbid(unsafe_code)]
use chain::{Block, Hash256, Network, headers::HeaderChain, p2p::P2pClient};
use std::{fs, path::Path};
use sync_engine::time;
use transport::{Gate, Role, Router};
use wallet_policy::{Conditions, Link, NetworkPolicy};
use wallet_state::files;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if harbor_net::ACTIVE != harbor_net::Profile::Testnet4 {
        return Err("Offline comparison fixtures require a Testnet4 build".into());
    }
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [directory, peer, max] = args.as_slice() else {
        return Err("Use a directory, a Testnet4 P2P host and a height (1 through 8,000)".into());
    };
    let host = sync_engine::validate_peer(peer)?;
    let max: u32 = max.parse()?;
    if !(1..=8000).contains(&max) {
        return Err("Prefix limit".into());
    }
    let root = Path::new(directory);
    fs::create_dir_all(root)?;
    let _lock = files::exclusive(&root.join(".prefix.lock"))?;
    let gate = Gate::acquire(
        NetworkPolicy::default(),
        Conditions {
            link: Link::Wifi,
            ..Default::default()
        },
        true,
    )?;
    let mut router = Router::bootstrap(&root.join("arti-prefix"), gate.clone())?;
    let mut conn = P2pClient::new(router.bitcoin_peer(Role::Block, &host)?, Network::Testnet4)?;
    conn.handshake(
        getrandom::u64().map_err(|_| "entropy failed")?,
        time() as i64,
    )?;
    let mut chain = HeaderChain::testnet4()?;
    let mut retained = 0u64;
    let mut spends = 0;
    for height in 1..=max {
        if chain.tip().height < height {
            conn.request_headers(&[chain.tip().hash], Hash256::ZERO)?;
            let headers = conn.read_headers()?;
            if headers.is_empty() {
                return Err("Incomplete prefix".into());
            }
            for h in headers {
                chain.append(h, time())?;
            }
        }
        let hash = chain.at_height(height).ok_or("Missing header")?.hash;
        let file = root.join(format!("block-{height}.bin"));
        let cached = file.try_exists()?;
        let data = if cached {
            files::read(&file, 4_000_000)?
        } else {
            conn.get_block_bytes(hash)?
        };
        let block = Block::parse(&data)?;
        if block.hash() != hash {
            return Err("Wrong block hash".into());
        }
        retained += data.len() as u64;
        if retained > 128 * 1024 * 1024 {
            return Err("128 MiB prefix limit".into());
        }
        if !cached {
            files::atomic(&file, &data, false)?;
        }
        spends += block.transactions.len() - 1;
        if height.is_multiple_of(100) || height == max || block.transactions.len() > 1 {
            println!(
                "Height {height}, {retained} block bytes, {spends} non-coinbase transactions, tip {hash}"
            );
        }
    }
    let usage = gate.usage();
    println!(
        "Tor streams received {} bytes and sent {} bytes.",
        usage.rx, usage.tx
    );
    Ok(())
}
