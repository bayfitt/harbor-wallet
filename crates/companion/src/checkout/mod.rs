//! Watch-only invoice issuance, payment observation, and payer-facing checkout.

mod electrum;
mod index_readiness;
mod store;
mod web;

pub use electrum::{Electrum, HistorySource};
pub use index_readiness::HistoryReadiness;
pub use store::{Invoice, Observation, Status, Store};

use std::{
    fs::File,
    io::Read,
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Args as ClapArgs, Subcommand};
use zeroize::Zeroizing;

use crate::{CompanionError, Result, profile_data_dir, server::serve_checkout_connection};

const MAX_DESCRIPTOR_BYTES: usize = 2048;
const MAX_CONFIRMATIONS: u32 = 2_016;

#[derive(Debug, ClapArgs)]
pub struct Args {
    /// Companion base directory. Checkout state is stored under the active profile.
    #[arg(long, value_name = "DIR")]
    data_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize a private checkout with a dedicated BIP84 receive descriptor.
    Init {
        #[arg(long, value_name = "FILE")]
        descriptor_file: PathBuf,
        #[arg(long, default_value_t = 0)]
        start_index: u32,
        #[arg(long, default_value_t = 1)]
        confirmations: u32,
    },
    /// Create an on-chain invoice and print the checkout path and payment URI.
    Invoice {
        #[arg(long)]
        amount_sats: u64,
        #[arg(long, default_value_t = 900)]
        expires_in_seconds: u64,
        /// Optional fiat amount for display, for example "USD 10.00".
        #[arg(long, value_name = "CURRENCY AMOUNT")]
        display_fiat: Option<String>,
    },
    /// Print saved invoices for this private checkout.
    List,
    /// Serve payer pages and check payments through a selected Electrum server.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8789", value_name = "IP:PORT")]
        listen: SocketAddr,
        /// Loopback TCP, TLS to a domain, or TCP to a Tor onion.
        #[arg(long, value_name = "ELECTRUM_URL")]
        electrum: String,
        /// rbitcoin CLI executable used to check the local scripthash index watermark.
        #[arg(long, value_name = "FILE", requires = "rbitcoin_data_dir")]
        rbitcoin_cli: Option<PathBuf>,
        /// Datadir for the local rbitcoin node. The CLI must access its RPC socket/token.
        #[arg(long, value_name = "DIR", requires = "rbitcoin_cli")]
        rbitcoin_data_dir: Option<PathBuf>,
        /// Explicitly trust this Electrum server to return complete history through its tip.
        #[arg(long, conflicts_with_all = ["rbitcoin_cli", "rbitcoin_data_dir"])]
        trust_electrum_history_completeness: bool,
        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..=3600))]
        poll_seconds: u64,
    },
}

pub fn run(args: Args) -> Result<()> {
    let root = profile_data_dir(&args.data_dir)?.join("checkout");
    match args.command {
        Command::Init {
            descriptor_file,
            start_index,
            confirmations,
        } => {
            let descriptor = read_descriptor(&descriptor_file)?;
            Store::initialize(&root, descriptor.trim(), start_index, confirmations)?;
            println!(
                "initialized {} checkout at {}",
                harbor_net::LABEL,
                root.display()
            );
        }
        Command::Invoice {
            amount_sats,
            expires_in_seconds,
            display_fiat,
        } => {
            let reference_time = now();
            let invoice = Store::open(&root)?.create_invoice(
                amount_sats,
                reference_time,
                expires_in_seconds,
                display_fiat,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "id": invoice.id,
                    "network": harbor_net::NAME,
                    "invoice_path": format!("/invoice/{}", invoice.id),
                    "status_path": format!("/invoice/{}/status.json", invoice.id),
                    "payment_uri": invoice.bitcoin_uri(),
                    "amount_sats": invoice.amount_sats,
                    "display_fiat": invoice.display_fiat,
                    "expires_at": invoice.expires_at,
                }))?
            );
        }
        Command::List => {
            let invoices = Store::open(&root)?.list()?;
            let time = now();
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &invoices
                        .iter()
                        .map(|invoice| serde_json::json!({
                            "invoice": invoice,
                            "status_from_saved_observation": invoice.status(time),
                        }))
                        .collect::<Vec<_>>()
                )?
            );
        }
        Command::Serve {
            listen,
            electrum,
            rbitcoin_cli,
            rbitcoin_data_dir,
            trust_electrum_history_completeness,
            poll_seconds,
        } => {
            if !listen.ip().is_loopback() {
                return Err(CompanionError::Invalid(
                    "checkout listener must be loopback. Use an HTTPS reverse proxy.".into(),
                ));
            }
            let readiness = match (
                rbitcoin_cli,
                rbitcoin_data_dir,
                trust_electrum_history_completeness,
            ) {
                (Some(cli), Some(data_dir), false) => HistoryReadiness::LocalRbitcoin {
                    cli,
                    data_dir,
                    network: harbor_net::NAME,
                },
                (None, None, true) => HistoryReadiness::ExplicitlyTrusted,
                _ => {
                    return Err(CompanionError::Invalid(
                        "checkout requires local rbitcoin index status or --trust-electrum-history-completeness".into(),
                    ));
                }
            };
            let source = Electrum::open(&electrum, &root, readiness)?;
            let store = Store::open(&root)?;
            serve(store, listen, source, poll_seconds)?;
        }
    }
    Ok(())
}

fn read_descriptor(path: &Path) -> Result<Zeroizing<String>> {
    let mut descriptor = Zeroizing::new(String::new());
    File::open(path)?
        .take((MAX_DESCRIPTOR_BYTES + 1) as u64)
        .read_to_string(&mut descriptor)?;
    if descriptor.len() > MAX_DESCRIPTOR_BYTES {
        return Err(CompanionError::Invalid(
            "merchant descriptor is too large".into(),
        ));
    }
    Ok(descriptor)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn poll(store: &Store, source: &mut impl HistorySource) -> Result<()> {
    let invoices = store.list()?;
    let observations = source.observe(&invoices, store.confirmations()?, now())?;
    if observations.len() != invoices.len()
        || observations
            .iter()
            .zip(&invoices)
            .any(|((id, _), invoice)| *id != invoice.id)
    {
        return Err(CompanionError::Invalid(
            "payment source did not return one observation per invoice".into(),
        ));
    }
    store.record_observations(&observations)
}

fn serve(
    store: Store,
    listen: SocketAddr,
    mut source: impl HistorySource + Send + 'static,
    poll_seconds: u64,
) -> Result<()> {
    let listener = TcpListener::bind(listen)?;
    let store = Arc::new(store);
    let last_refresh = Arc::new(AtomicU64::new(0));
    let (send, receive) = mpsc::sync_channel::<TcpStream>(8);
    let receive = Arc::new(Mutex::new(receive));
    let freshness_seconds = poll_seconds.saturating_mul(3).max(30);
    for worker_id in 0..4 {
        let receive = Arc::clone(&receive);
        let store = Arc::clone(&store);
        let last_refresh = Arc::clone(&last_refresh);
        thread::Builder::new()
            .name(format!("checkout-http-{worker_id}"))
            .spawn(move || {
                while let Ok(stream) = receive
                    .lock()
                    .map_err(|_| ())
                    .and_then(|queue| queue.recv().map_err(|_| ()))
                {
                    let _ = serve_checkout_connection(stream, |path| {
                        let time = now();
                        let refreshed_at = last_refresh.load(Ordering::Acquire);
                        let fresh = (refreshed_at != 0
                            && refreshed_at <= time
                            && time - refreshed_at <= freshness_seconds)
                            .then_some(freshness_seconds);
                        web::route(&store, path, time, fresh)
                    });
                }
            })?;
    }
    let observer_store = Arc::clone(&store);
    thread::Builder::new()
        .name("checkout-observer".into())
        .spawn(move || {
            loop {
                let result = poll(&observer_store, &mut source);
                last_refresh.store(if result.is_ok() { now() } else { 0 }, Ordering::Release);
                if result.is_err() {
                    eprintln!("checkout: payment source failed to refresh");
                }
                thread::sleep(Duration::from_secs(poll_seconds));
            }
        })?;
    println!(
        "{} checkout listening at http://{}",
        harbor_net::LABEL,
        listener.local_addr()?
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let _ = send.try_send(stream);
            }
            Err(error) => eprintln!("checkout listener: {error}"),
        }
    }
    Ok(())
}
