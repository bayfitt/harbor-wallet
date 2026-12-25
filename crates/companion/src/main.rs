use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
#[cfg(feature = "observer")]
use companion::observer::{AutoCancelOptions, ObserverServiceConfig};
use companion::{
    HostedStore, Network, read_admin_token, server::admin_request, validate_id, validate_pubkey,
};

#[derive(Debug, Parser)]
#[command(
    name = "companion",
    version,
    about = "Profile-isolated hosted wallet watchtower",
    long_about = "Private multi-tenant companion service for the active harbor-net profile. Testnet4 is the default. Tenant requests use network-bound nonce-bound secp256k1 signatures. Administration uses a separate loopback-only listener. The default daemon never broadcasts. Automatic cancellation requires distinct chain-matched endpoints and an exact profile-specific acknowledgement."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Host a watch-only, on-chain Bitcoin checkout.
    #[cfg(feature = "checkout")]
    Checkout(companion::checkout::Args),
    /// Create private service state and a local administrator token.
    Init {
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
    },
    /// Run tenant API and separate local administration listeners.
    Serve {
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
        /// Loopback IP:port for tenant traffic; this is the only port to forward over onion.
        #[arg(long, default_value = "127.0.0.1:8787", value_name = "IP:PORT")]
        listen: String,
        /// Loopback-only local administrator port; never expose this port through onion.
        #[arg(long, default_value = "127.0.0.1:8788", value_name = "IP:PORT")]
        admin_listen: String,
        /// Integrate the private app hub for one tower (requires feature broker).
        #[arg(long,value_parser=["recovery","clawback"])]
        app_hub: Option<String>,
        /// Private IPv4 for direct UDP and DERP. Omit for an onion-only hub.
        #[arg(long, requires = "app_hub")]
        app_lan: Option<std::net::Ipv4Addr>,
        /// Active-profile Electrum endpoint for the Rust observer (requires --features observer).
        #[arg(long, value_name = "ssl://HOST:PORT|tcp://HOST.onion:PORT")]
        observe_electrum: Option<String>,
        /// Private Arti directory used only when --observe-electrum is set.
        #[arg(long, value_name = "DIR")]
        arti_dir: Option<PathBuf>,
        /// Owner-only directory containing per-tenant observer keys. Defaults to DATA_DIR/observer-keys.
        #[arg(long, value_name = "DIR")]
        observer_key_dir: Option<PathBuf>,
        /// Observer polling interval (5..=3600 seconds).
        #[arg(long, default_value_t = 30)]
        observe_interval_seconds: u64,
        /// Separate active-profile Electrum endpoint used only to re-fetch conflicts.
        #[arg(long, value_name = "ENDPOINT")]
        cancel_electrum: Option<String>,
        /// Separate active-profile Electrum endpoint used only for an explicitly enabled relay.
        #[arg(long, value_name = "ENDPOINT")]
        broadcast_electrum: Option<String>,
        /// Opt in using the exact active-profile phrase shown by `companion relay-ack`.
        #[arg(long, value_name = "ACK")]
        auto_cancel_ack: Option<String>,
    },
    /// Print non-secret tenant metadata from the private data directory.
    Status {
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
    },
    /// List all grantable friend actions. No wildcard grants.
    GrantNames,
    /// Inspect or replace a friend's grants with an expected revision.
    Permissions {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long, default_value = "127.0.0.1:8788")]
        admin_listen: String,
        #[arg(long, requires = "grants")]
        expected: Option<u64>,
        #[arg(long, requires = "expected")]
        grants: Option<harbor_control::Grants>,
    },
    /// Create a one-time client invitation using the local admin listener.
    Invite {
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
        #[arg(long, value_name = "ID")]
        tenant_id: String,
        #[arg(long, value_name = "LABEL")]
        label: String,
        /// Include network-bound credentials for the integrated app hub.
        #[arg(long,requires_all=["service","onion","event_pubkey"])]
        app: bool,
        /// Mark this local CLI-issued app device as the owner for friend management.
        #[arg(long, requires = "app")]
        owner: bool,
        /// Exact comma-separated permissions for this friend. Empty by default.
        #[arg(long, requires = "app")]
        grants: Option<harbor_control::Grants>,
        /// Optional combined wallet invitation kind: recovery or clawback.
        #[arg(long, value_name = "SERVICE")]
        service: Option<String>,
        /// Optional v3 onion hostname, without scheme or port.
        #[arg(long, value_name = "HOST.onion")]
        onion: Option<String>,
        /// Optional independently managed observer event signer public key.
        #[arg(long, value_name = "HEX")]
        event_pubkey: Option<String>,
        #[arg(long, default_value = "127.0.0.1:8788", value_name = "IP:PORT")]
        admin_listen: String,
    },
    /// Revoke tenant API access through the local admin listener.
    Revoke {
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
        #[arg(long, value_name = "ID")]
        tenant_id: String,
        #[arg(long, default_value = "127.0.0.1:8788", value_name = "IP:PORT")]
        admin_listen: String,
    },
    /// List tenant metadata through the local admin listener.
    ListClients {
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8788", value_name = "IP:PORT")]
        admin_listen: String,
    },
    /// Import a tenant's separate event signing key from a private 0600 file.
    ImportObserverKey {
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
        #[arg(long, value_name = "ID")]
        tenant_id: String,
        #[arg(long, value_name = "FILE")]
        key_file: PathBuf,
    },
    /// Generate a separate observer event key and print only its public key.
    GenerateObserverKey {
        #[arg(long, value_name = "FILE")]
        key_file: PathBuf,
    },
    /// Print the exact active-profile phrase required before enabling cancellation relay.
    RelayAck,
    /// Copy an old single-tenant Testnet4 store into a pending hosted tenant.
    MigrateLegacy {
        #[arg(long, value_name = "DIR")]
        data_dir: PathBuf,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("companion: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> companion::Result<()> {
    match cli.command {
        #[cfg(feature = "checkout")]
        Command::Checkout(args) => companion::checkout::run(args)?,
        Command::Init { data_dir } => {
            let data_dir = companion::profile_data_dir(&data_dir)?;
            let _store = HostedStore::initialize(&data_dir)?;
            println!(
                "initialized private {} companion",
                Network::active().label()
            );
            println!(
                "admin_token_file={}",
                data_dir.join("admin.token").display()
            );
            println!("profile_data_dir={}", data_dir.display());
            println!("tenant_listen_default=127.0.0.1:8787");
            println!("admin_listen_default=127.0.0.1:8788");
        }
        Command::Serve {
            data_dir,
            listen,
            admin_listen,
            app_hub,
            app_lan,
            observe_electrum,
            arti_dir,
            observer_key_dir,
            observe_interval_seconds,
            cancel_electrum,
            broadcast_electrum,
            auto_cancel_ack,
        } => {
            let data_dir = companion::profile_data_dir(&data_dir)?;
            let store = HostedStore::open(data_dir)?;
            let store = if let Some(hub) = app_hub {
                #[cfg(feature = "broker")]
                {
                    let mut store = store;
                    let kind = harbor_control::Tower::parse(&hub)?;
                    let service = transport::hosting::Service::parse(&hub)?;
                    if listen.parse::<std::net::SocketAddr>().ok() != Some(service.destination())
                        || admin_listen
                            .parse::<std::net::SocketAddr>()
                            .is_ok_and(|a| a.port() == transport::broker::port(kind))
                    {
                        return Err(companion::CompanionError::Invalid("app hub requires its profile-specific tenant port and a separate admin port".into()));
                    }
                    store.enable_app_hub(kind, app_lan)?;
                    store
                }
                #[cfg(not(feature = "broker"))]
                {
                    let _ = (hub, app_lan);
                    return Err(companion::CompanionError::Invalid(
                        "build companion with broker support".into(),
                    ));
                }
            } else {
                store
            };
            let any_cancel_option = cancel_electrum.is_some()
                || broadcast_electrum.is_some()
                || auto_cancel_ack.is_some();
            if observe_electrum.is_none() && (arti_dir.is_some() || any_cancel_option) {
                return Err(companion::CompanionError::Invalid(
                    "observer and relay options require --observe-electrum".into(),
                ));
            }
            if let Some(recovery_endpoint) = observe_electrum {
                #[cfg(feature = "observer")]
                {
                    let arti_dir = arti_dir.ok_or_else(|| {
                        companion::CompanionError::Invalid(
                            "--arti-dir is required with --observe-electrum".into(),
                        )
                    })?;
                    let event_key_dir =
                        observer_key_dir.unwrap_or_else(|| store.root().join("observer-keys"));
                    let auto_cancel = match (cancel_electrum, broadcast_electrum, auto_cancel_ack) {
                        (None, None, None) => None,
                        (
                            Some(cancellation_endpoint),
                            Some(broadcast_endpoint),
                            Some(acknowledgement),
                        ) => {
                            if acknowledgement != Network::active().relay_acknowledgement() {
                                return Err(companion::CompanionError::Invalid(
                                    "auto-cancel acknowledgement phrase does not match".into(),
                                ));
                            }
                            Some(AutoCancelOptions {
                                cancellation_endpoint,
                                broadcast_endpoint,
                                acknowledgement,
                            })
                        }
                        _ => {
                            return Err(companion::CompanionError::Invalid(
                                "--cancel-electrum, --broadcast-electrum, and --auto-cancel-ack must be supplied together".into(),
                            ));
                        }
                    };
                    companion::server::serve_with_observer(
                        store,
                        &listen,
                        &admin_listen,
                        ObserverServiceConfig {
                            recovery_endpoint,
                            arti_dir,
                            event_key_dir,
                            poll_interval_seconds: observe_interval_seconds,
                            auto_cancel,
                        },
                    )?;
                }
                #[cfg(not(feature = "observer"))]
                {
                    let _ = (
                        store,
                        listen,
                        admin_listen,
                        arti_dir,
                        observer_key_dir,
                        observe_interval_seconds,
                        cancel_electrum,
                        broadcast_electrum,
                        auto_cancel_ack,
                        recovery_endpoint,
                    );
                    return Err(companion::CompanionError::Invalid(
                        "build companion with --features observer to enable Electrum polling"
                            .into(),
                    ));
                }
            } else {
                if observer_key_dir.is_some() {
                    return Err(companion::CompanionError::Invalid(
                        "--observer-key-dir requires --observe-electrum".into(),
                    ));
                }
                companion::server::serve(store, &listen, &admin_listen)?;
            }
        }
        Command::Status { data_dir } => {
            let data_dir = companion::profile_data_dir(&data_dir)?;
            let store = HostedStore::open_readonly(data_dir)?;
            let status = serde_json::json!({
                "network": Network::active(),
                "profile_badge": Network::active().badge(),
                "tenant_count": store.list_clients().len(),
                "tenants": store.list_clients(),
                "broadcast": false,
            });
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::GrantNames => {
            for p in harbor_control::Permission::ALL {
                println!("{p}")
            }
        }
        Command::Permissions {
            data_dir,
            tenant_id,
            admin_listen,
            expected,
            grants,
        } => {
            validate_id(&tenant_id)?;
            let token = read_admin_token(&companion::profile_data_dir(&data_dir)?)?;
            let body = serde_json::to_vec(&serde_json::json!({
                "network":Network::active(),"tenant_id":tenant_id,"expected":expected,"grants":grants,
            }))?;
            let (status, raw) =
                admin_request(&admin_listen, &token, "POST", "/admin/permissions", &body)?;
            print_admin_result(status, &raw)?;
        }
        Command::Invite {
            data_dir,
            app,
            owner,
            grants,
            tenant_id,
            label,
            service,
            onion,
            event_pubkey,
            admin_listen,
        } => {
            validate_id(&tenant_id)?;
            if label.is_empty() || label.len() > 96 || label.chars().any(char::is_control) {
                return Err(companion::CompanionError::Invalid(
                    "invalid tenant label".into(),
                ));
            }
            let combined = match (service, onion, event_pubkey) {
                (None, None, None) => None,
                (Some(service), Some(onion), Some(event_pubkey)) => {
                    if !matches!(service.as_str(), "recovery" | "clawback") {
                        return Err(companion::CompanionError::Invalid(
                            "service must be recovery or clawback".into(),
                        ));
                    }
                    validate_onion_host(&onion)?;
                    validate_pubkey(&event_pubkey)?;
                    Some((
                        service,
                        onion.to_ascii_lowercase(),
                        event_pubkey.to_ascii_lowercase(),
                    ))
                }
                _ => {
                    return Err(companion::CompanionError::Invalid(
                        "--service, --onion, and --event-pubkey must be supplied together".into(),
                    ));
                }
            };
            let data_dir = companion::profile_data_dir(&data_dir)?;
            let token = read_admin_token(&data_dir)?;
            let body = serde_json::to_vec(&serde_json::json!({
                "network": Network::active(),
                "tenant_id": tenant_id,
                "label": label,
                "event_pubkey_hex": combined.as_ref().map(|item| &item.2),
                "owner": owner,
                "app_hub": combined.as_ref().filter(|_|app).map(|item|(&item.0,&item.1,grants.unwrap_or_default())),
            }))?;
            let (status, response) =
                admin_request(&admin_listen, &token, "POST", "/admin/invite", &body)?;
            if !(200..300).contains(&status) {
                return print_admin_result(status, &response);
            }
            let receipt: companion::InvitationReceipt = serde_json::from_slice(&response)?;
            if app != receipt.broker.is_some() {
                return Err(companion::CompanionError::Invalid(
                    "unexpected broker credentials in the invitation".into(),
                ));
            }
            if let Some((service, onion, event_pubkey)) = combined {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "network": receipt.network,
                        "broker": receipt.broker,
                        "service": service,
                        "onion": onion,
                        "tenant_id": receipt.tenant_id,
                        "claim_token_hex": receipt.claim_token_hex,
                        "server_pubkey_hex": receipt.server_pubkey_hex,
                        "event_pubkey_hex": event_pubkey,
                        "owner": receipt.owner,
                    }))?
                );
            } else {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            }
        }
        Command::Revoke {
            data_dir,
            tenant_id,
            admin_listen,
        } => {
            let data_dir = companion::profile_data_dir(&data_dir)?;
            let token = read_admin_token(&data_dir)?;
            let body = serde_json::to_vec(
                &serde_json::json!({ "network": Network::active(), "tenant_id": tenant_id }),
            )?;
            let (status, response) =
                admin_request(&admin_listen, &token, "POST", "/admin/revoke", &body)?;
            print_admin_result(status, &response)?;
        }
        Command::ListClients {
            data_dir,
            admin_listen,
        } => {
            let data_dir = companion::profile_data_dir(&data_dir)?;
            let token = read_admin_token(&data_dir)?;
            let (status, response) =
                admin_request(&admin_listen, &token, "GET", "/admin/clients", &[])?;
            print_admin_result(status, &response)?;
        }
        Command::ImportObserverKey {
            data_dir,
            tenant_id,
            key_file,
        } => {
            let data_dir = companion::profile_data_dir(&data_dir)?;
            let path = HostedStore::import_observer_key(&data_dir, &tenant_id, &key_file)?;
            println!(
                "imported private observer key for tenant {tenant_id}: {}",
                path.display()
            );
        }
        Command::GenerateObserverKey { key_file } => {
            let public_key = companion::generate_observer_key_file(&key_file)?;
            println!("{public_key}");
        }
        Command::RelayAck => {
            println!("{}", Network::active().relay_acknowledgement());
        }
        Command::MigrateLegacy { data_dir } => {
            let data_dir = companion::profile_data_dir(&data_dir)?;
            let receipt = HostedStore::migrate_legacy_testnet4(&data_dir)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "network": receipt.network,
                    "profile_badge": receipt.network.badge(),
                    "tenant_id": receipt.tenant_id,
                    "claim_token_hex": receipt.claim_token_hex,
                    "server_pubkey_hex": receipt.server_pubkey_hex,
                    "event_pubkey_hex": receipt.event_pubkey_hex,
                    "data_dir": receipt.archived_state_dir,
                    "next_step": "claim this one-time invitation before using the migrated tenant"
                }))?
            );
        }
    }
    Ok(())
}

fn print_admin_result(status: u16, bytes: &[u8]) -> companion::Result<()> {
    if !(200..300).contains(&status) {
        let detail = String::from_utf8_lossy(bytes);
        return Err(companion::CompanionError::Invalid(format!(
            "local admin request returned HTTP {status}: {detail}"
        )));
    }
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn validate_onion_host(value: &str) -> companion::Result<()> {
    let identifier = value.strip_suffix(".onion").ok_or_else(|| {
        companion::CompanionError::Invalid("onion host must be a v3 .onion hostname".into())
    })?;
    if identifier.len() != 56
        || !identifier
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    {
        return Err(companion::CompanionError::Invalid(
            "onion host must contain a 56-character lowercase v3 service ID".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_wallet_invite_fields_are_validated_before_any_admin_io() {
        let cli = Cli::try_parse_from([
            "companion",
            "invite",
            "--data-dir",
            "/definitely/not/created",
            "--tenant-id",
            "alice",
            "--label",
            "Alice",
            "--service",
            "recovery",
        ])
        .unwrap();
        let error = run(cli).unwrap_err().to_string();
        assert!(error.contains("must be supplied together"));
    }

    #[test]
    fn validates_v3_onion_host_format_without_port() {
        let host = format!("{}.onion", "a".repeat(56));
        assert!(validate_onion_host(&host).is_ok());
        assert!(validate_onion_host(&format!("{}.onion:8787", "a".repeat(56))).is_err());
        assert!(validate_onion_host(&format!("{}.onion", "A".repeat(56))).is_err());
        assert!(validate_onion_host("abcd.onion").is_err());
    }

    #[test]
    fn generated_observer_key_file_is_owner_only_and_returns_only_public_key() {
        let mut directory = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            directory.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let directory = directory.prefix("harbor-observer-test-").tempdir().unwrap();
        let key_file = directory.path().join("observer.key");
        let public_key = companion::generate_observer_key_file(&key_file).unwrap();
        validate_pubkey(&public_key).unwrap();
        assert_eq!(std::fs::read_to_string(key_file).unwrap().len(), 64);
        assert!(
            companion::generate_observer_key_file(directory.path().join("observer.key")).is_err()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(directory.path().join("observer.key"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
}
