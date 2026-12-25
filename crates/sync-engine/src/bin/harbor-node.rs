//! Network-specific node commands. No RPC port or listening socket.
#![forbid(unsafe_code)]
use std::path::Path;
use sync_engine::node::PrunedNode;
use transport::{Gate, Router};
use wallet_policy::{Conditions, Link, NetworkPolicy};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    if harbor_net::MAINNET {
        eprintln!(
            "MAINNET • Experimental consensus code. Do not rely on this node for real funds."
        );
    }
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let usage = "harbor-node ROOT {status | import RAW_BLOCK... | export NEW_DIRECTORY | peer HOST BLOCK_COUNT | api ESPLORA_BASE BLOCK_COUNT}";
    let [root, cmd, rest @ ..] = args.as_slice() else {
        return Err(usage.into());
    };
    let root = Path::new(root);
    let mut node = PrunedNode::open(root)?;
    match (cmd.as_str(), rest) {
        ("status", []) => (),
        ("import", files) if !files.is_empty() => {
            for path in files {
                let bytes = wallet_state::files::read(Path::new(path), 4_000_000)?;
                node.accept_bytes(&bytes)?;
            }
        }
        ("export", [dest]) => {
            let info = node.export(Path::new(dest))?;
            println!(
                "Exported {} coins, {} bytes, SHA-256 {}",
                info.count,
                info.length,
                hex::encode(info.digest)
            );
        }
        ("peer" | "api", [name, n]) => {
            let limit = n.parse::<u32>()?;
            if limit == 0 || limit > 100_000 {
                return Err("Choose 1–100000 blocks per run".into());
            }
            // An explicit command authorizes the standalone host connection.
            // Android gets its real network conditions from ConnectivityManager.
            let gate = Gate::acquire(
                NetworkPolicy::default(),
                Conditions {
                    link: Link::Wifi,
                    ..Default::default()
                },
                true,
            )?;
            let mut router = Router::bootstrap(&root.join("arti"), gate.clone())?;
            let result = if cmd == "peer" {
                node.pull_peer(&mut router, &gate, name, limit)
            } else {
                node.pull_api(&mut router, &gate, name, limit)
            };
            println!("Tor stream bytes {}", gate.usage().total());
            println!("Accepted {} blocks", result?);
        }
        _ => return Err(usage.into()),
    }
    println!(
        "{} validated height {} at {}, known headers through {}",
        harbor_net::BADGE,
        node.tip().height,
        node.tip().hash,
        node.header_height()
    );
    Ok(())
}
