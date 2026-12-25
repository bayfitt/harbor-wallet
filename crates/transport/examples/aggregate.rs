//! Explicit integration probe. Run with an empty private scratch directory.
//! No wallet database, txid, address, seed or broadcast endpoint is used.
use std::path::PathBuf;
use transport::{
    Gate, Router,
    mempool::{EXAMPLE, Provider},
};
use wallet_policy::{Conditions, Link, NetworkPolicy};
fn main() -> std::io::Result<()> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("private Tor data directory"),
    );
    let gate = Gate::acquire(
        NetworkPolicy::default(),
        Conditions {
            link: Link::Wifi,
            ..Default::default()
        },
        true,
    )?;
    let mut router = Router::bootstrap(&dir, gate.clone())?;
    let stats = Provider::parse(if std::env::args().nth(2).as_deref() == Some("onion") {
        transport::mempool::ONION
    } else {
        EXAMPLE
    })?
    .stats(&mut router)?;
    println!(
        "Testnet4 transactions {}, vbytes {}, hour fee {} sat/vB. Payload {} bytes.",
        stats.count,
        stats.vbytes,
        stats.hour,
        gate.usage().total()
    );
    Ok(())
}
