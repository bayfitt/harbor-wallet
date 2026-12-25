use super::{Error, Result, Settings, Source, Status, files, ready, time};
use chain::electrum::ElectrumClient;
use std::{path::Path, sync::Mutex};
use transport::{
    Duplex, Endpoint, Gate, Role, Router,
    mempool::{Provider, Report},
};
use wallet_policy::Conditions;
use wallet_state::{
    Watch,
    fiat::{Fiat, Quote, Rate, Source as FiatSource},
    settings::Count,
};

static LIVE: Mutex<Option<Gate>> = Mutex::new(None);
pub fn cancel() {
    if let Ok(g) = LIVE.lock()
        && let Some(g) = g.as_ref()
    {
        g.cancel();
    }
}
struct Running(Gate);
impl Running {
    fn new(gate: Gate) -> Result<Self> {
        let mut live = LIVE.lock().map_err(|_| Error::Paused)?;
        if live.is_some() {
            return Err(Error::Paused);
        }
        *live = Some(gate.clone());
        Ok(Self(gate))
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.0.cancel();
        if let Ok(mut g) = LIVE.lock() {
            *g = None;
        }
    }
}
fn address(host: &Option<String>) -> Result<&str> {
    host.as_deref().ok_or(Error::Config)
}
pub(super) fn electrum(
    router: &mut Router,
    server: &Option<String>,
    role: Role,
) -> Result<ElectrumClient<Box<dyn Duplex>>> {
    let endpoint = Endpoint::parse(address(server)?)?;
    let mut rpc = ElectrumClient::new(router.connect(role, &endpoint)?);
    let (_, version) = rpc.server_version("Harbor", "1.4")?;
    if !version.starts_with("1.4") {
        return Err(Error::Config);
    }
    rpc.check_active()?;
    Ok(rpc)
}

pub fn run(root: &Path, task: &str, argument: &str, state: Conditions, manual: bool) -> Result<()> {
    let _worker = files::exclusive(&root.join("worker.lck"))?;
    let mut status = Status::load(root)?;
    let settings = Settings::load(root)?;
    if (!manual && task != "sync") || !settings.may_run(state, manual, time()) {
        return Err(Error::Paused);
    }
    let running = Running::new(Gate::acquire(settings.policy(), state, manual)?)?;
    let gate = &running.0;
    let outcome = (|| -> Result<String> {
        let fiat = if task == "fiat-quote" {
            let prefs = Fiat::load(root)?.preferences;
            if !manual
                || !argument.is_empty()
                || !prefs.enabled
                || prefs.source != FiatSource::Mempool
            {
                return Err(wallet_state::Error::Consent.into());
            }
            Some(prefs)
        } else {
            None
        };
        match task {
            "fiat-quote" if fiat.is_some() => (),
            "sync" if ready(&settings) => (),
            "tower" | "friend" | "personal-bitcoin-blocks" if manual && argument.len() == 64 => (),
            "fees" if settings.mempool.is_some() => (),
            "lookup" if settings.mempool.is_some() && argument.len() == 64 => (),
            "send" if settings.broadcast.is_some() && argument.len() <= 2 * 100 * 1024 => (),
            _ => return Err(Error::Config),
        }
        if task == "personal-bitcoin-blocks" {
            // This explicit peer must never fall through to automatic discovery,
            // a different transport, or a mempool provider if the dial fails.
            let mut watch: Watch = files::json(&root.join("watch.json"), 4 * 1024 * 1024)?;
            if settings.source != Source::Blocks
                || watch.source != Source::Blocks
                || watch.scripts.is_empty()
            {
                return Err(Error::Stale);
            }
            let dial = wallet_state::personal::take_dial(root, task, argument, &watch, time())?;
            let mut history = super::history::History::load(root, &watch)?;
            gate.check()?;
            if Settings::load(root)? != settings {
                return Err(Error::Paused);
            }
            status.update(
                root,
                "Connecting to your selected Bitcoin peer…",
                true,
                false,
            )?;
            let socket =
                transport::broker::bitcoin_dial(gate, dial).map_err(|_| Error::PrivateRoute)?;
            super::scan::personal_blocks(
                root,
                &mut watch,
                &mut status,
                &mut history,
                socket,
                gate,
            )?;
            return Ok(format!(
                "Personal peer · saved at block {} of {}.",
                status.height, status.tip
            ));
        }
        if task == "friend" {
            return super::friend::run(root, argument, &settings, &mut status, gate);
        }
        if task == "tower" {
            return send_envelope(root, argument, &settings, &mut status, gate);
        }
        status.update(root, "Connecting through Tor…", true, false)?;
        let mut router = Router::bootstrap(&root.join("arti"), gate.clone())?;
        gate.check()?;
        match task {
            "fiat-quote" => {
                let expected = fiat.ok_or(Error::Config)?;
                let wire =
                    transport::mempool::bitcoin_price(&mut router, expected.currency.code())?;
                let rate = Rate::parse(&wire.rate).ok_or(wallet_state::Error::Amount)?;
                gate.check()?;
                if Settings::load(root)? != settings {
                    return Err(Error::Paused);
                }
                Fiat::store_market(
                    root,
                    expected,
                    Quote {
                        currency: expected.currency,
                        rate,
                        observed_at: wire.observed_at,
                    },
                    time(),
                )?;
                Ok("Fiat quote refreshed.".into())
            }
            "fees" => {
                let p = Provider::parse(address(&settings.mempool)?)?;
                status.market = Some(p.stats(&mut router)?);
                status.market_time = time();
                Ok("External fee estimates refreshed.".into())
            }
            "lookup" => {
                let mut txid = [0u8; 32];
                hex::decode_to_slice(argument, &mut txid).map_err(|_| Error::Config)?;
                let p = Provider::parse(address(&settings.mempool)?)?;
                status.lookup = Some(match p.status(&mut router, txid)? {
                    Report::Unknown => "No record at this provider.".into(),
                    Report::Unconfirmed => "Provider reports an unconfirmed transaction.".into(),
                    Report::ClaimsMined { height, .. } => {
                        format!("Provider claims inclusion at block {height}.")
                    }
                });
                Ok("One-time provider check completed.".into())
            }
            "send" => {
                let raw = hex::decode(argument).map_err(|_| Error::Config)?;
                let tx = chain::Transaction::parse(&raw)?;
                let mut rpc = electrum(&mut router, &settings.broadcast, Role::Broadcast)?;
                gate.check()?;
                if Settings::load(root)? != settings {
                    return Err(Error::Paused);
                }
                if rpc.broadcast_transaction(&raw)? != tx.txid {
                    return Err(Error::Proof);
                }
                status.sent = Some("Selected broadcaster accepted the transaction.".into());
                Ok("Transaction accepted by the selected broadcaster.".into())
            }
            "sync" => {
                let mut watch: Watch = files::json(&root.join("watch.json"), 4 * 1024 * 1024)?;
                if watch.source != settings.source || watch.scripts.is_empty() {
                    return Err(Error::Stale);
                }
                status.update(
                    root,
                    harbor_net::scoped!("Checking ", " history…"),
                    true,
                    false,
                )?;
                let mut history = super::history::History::load(root, &watch)?;
                match watch.source {
                    Source::Electrum => {
                        let mut rpc = electrum(&mut router, &settings.electrum, Role::History)?;
                        super::scan::electrum(
                            root,
                            &mut watch,
                            &mut status,
                            &mut history,
                            &mut rpc,
                            gate,
                        )?;
                    }
                    Source::Filters => super::scan::filters(
                        root,
                        &mut watch,
                        &mut status,
                        &mut history,
                        &settings,
                        &mut router,
                        gate,
                    )?,
                    Source::Blocks | Source::BlockApi => super::scan::blocks(
                        root,
                        &mut watch,
                        &mut status,
                        &mut history,
                        &settings,
                        &mut router,
                        gate,
                    )?,
                    Source::Accumulator => super::scan::proofs(
                        root,
                        &mut watch,
                        &mut status,
                        &mut history,
                        &settings,
                        &mut router,
                        gate,
                    )?,
                }
                Ok(if status.tip > 0 && status.height == status.tip {
                    format!("Scanned through block {}.", status.height)
                } else {
                    format!(
                        "Saved at block {} of {}. Resume to continue.",
                        status.height, status.tip
                    )
                })
            }
            _ => Err(Error::Config),
        }
    })();
    let usage = gate.usage();
    if let Ok(_lock) = files::exclusive(&root.join("usage.lck"))
        && let Ok(mut counters) = wallet_state::settings::Traffic::load(root)
    {
        let prior = counters.payload;
        counters.payload = Count {
            down: prior.down.saturating_add(usage.rx),
            up: prior.up.saturating_add(usage.tx),
        };
        let _ = files::save(&root.join("usage.json"), &counters);
    }
    if !manual
        && let Ok(mut latest) = Settings::load(root)
        && latest == settings
    {
        latest.next_sync = transport::next_due(Role::History, time(), 900, 2700)?;
        latest.save(root)?;
    }
    if !settings.overnight && matches!(task, "sync" | "friend" | "personal-bitcoin-blocks") {
        let _ = super::clear_watch(root);
    }
    if gate.check().is_err() {
        return Err(Error::Paused);
    }
    match outcome {
        Ok(s) => status.update(root, s, false, false),
        Err(e) => {
            status.update(root, e.to_string(), false, true)?;
            Err(e)
        }
    }
}

fn send_envelope(
    root: &Path,
    argument: &str,
    settings: &Settings,
    status: &mut Status,
    gate: &Gate,
) -> Result<String> {
    use std::io::Write;
    use transport::mesh;
    use wallet_state::towers::{Delivery, Service};
    let delivery = Delivery::take(root, argument, time())?;
    let req = &delivery.request;
    let role = match req.service {
        Service::Recovery => Role::Recovery,
        Service::Clawback => Role::Cancellation,
    };
    let allowed = || -> Result<()> {
        gate.check()?;
        if Settings::load(root)? != *settings {
            return Err(Error::Paused);
        }
        Ok(())
    };
    if let Some(access) = &req.broker {
        if req.mesh.is_some()
            || access.member.onion != req.onion
            || transport::broker::role(access.member.role) != role
        {
            return Err(Error::PrivateRoute);
        }
        allowed()?;
        status.update(root, "Checking the private app connection…", true, false)?;
        let local = transport::broker::try_local(access, req.route_mode, gate, &req.wire)
            .map_err(|_| Error::PrivateRoute)?;
        let (reply, via) = if let Some(pair) = local {
            pair
        } else {
            allowed()?;
            status.update(root, "Connecting over Tor with hybrid TLS…", true, false)?;
            let mut router = Router::bootstrap(&root.join("arti"), gate.clone())?;
            allowed()?;
            let reply = router
                .app_onion(access, &req.wire)
                .map_err(|_| Error::PrivateRoute)?;
            (reply, "Tor")
        };
        gate.check()?;
        delivery.deliver(root, &reply)?;
        return Ok(format!(
            "Tower replied over {via} · hybrid TLS. Unlock to verify its signature."
        ));
    }
    let server = Endpoint::parse(&format!("tcp://{}:80", req.onion))?;
    let direct = if let Some(card) = req.mesh.as_deref() {
        let route = mesh::Route::parse(card, role, &req.onion).map_err(|_| Error::PrivateRoute)?;
        status.update(root, "Checking the private tower route…", true, false)?;
        allowed()?;
        mesh::deliver_private(&route, gate, &req.wire).map_err(|_| Error::PrivateRoute)?
    } else {
        None
    };
    let (reply, via) = if let Some(bytes) = direct {
        (bytes, "private network")
    } else {
        allowed()?;
        status.update(root, "Connecting to the watchtower over Tor…", true, false)?;
        let mut router = Router::bootstrap(&root.join("arti"), gate.clone())?;
        let mut conn = router.connect(role, &server)?;
        allowed()?;
        conn.write_all(&req.wire)?;
        conn.flush()?;
        let reply = transport::tower_frame(conn)?;
        (reply, "Tor")
    };
    gate.check()?;
    delivery.deliver(root, &reply)?;
    Ok(format!(
        "Tower replied over {via}. Unlock to verify its signature."
    ))
}
