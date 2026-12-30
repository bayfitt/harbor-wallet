//! Purpose-bound Arti onion services. No SOCKS listener, arbitrary target
//! parameter or public administrative route. Run a separate loopback backend
//! and private directory for each service role.
#[path = "archive.rs"]
mod archive;
use crate::{Endpoint, Gate, Role, Router, http};
pub use archive::serve_proofs;
use safelog::DisplayRedacted;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    time::Duration,
};
use tor_hsrproxy::{OnionServiceReverseProxy, ProxyConfig, config::ProxyConfigBuilder};
use tor_hsservice::{HsNickname, OnionServiceConfig, config::OnionServiceConfigBuilder};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Recovery,
    Clawback,
    Pin,
    Proofs,
}
fn config_error<T>(_: T) -> io::Error {
    io::Error::other("Onion service configuration failed")
}
impl Service {
    pub fn parse(label: &str) -> io::Result<Self> {
        match label {
            "recovery" => Ok(Self::Recovery),
            "clawback" => Ok(Self::Clawback),
            "pin" => Ok(Self::Pin),
            "proofs" => Ok(Self::Proofs),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Use recovery, clawback, pin or proofs",
            )),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Recovery => "recovery",
            Self::Clawback => "clawback",
            Self::Pin => "pin",
            Self::Proofs => "proofs",
        }
    }
    pub fn role(self) -> Role {
        match self {
            Self::Recovery => Role::Recovery,
            Self::Clawback => Role::Cancellation,
            Self::Pin => Role::JadePin,
            Self::Proofs => Role::Accumulator,
        }
    }
    pub fn destination(self) -> SocketAddr {
        let port = crate::mesh::local_port(self.role()).expect("fixed service port");
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }
    /// No raw HTTP virtual port exists for a tower. Only the pinned hybrid
    /// channel reaches the embedded broker. The separate PIN and proof
    /// services have their own independent protocols and onion identities.
    pub fn onion_target(self) -> (u16, SocketAddr) {
        let mut addr = self.destination();
        if matches!(self, Self::Recovery | Self::Clawback) {
            addr.set_port(addr.port() + 10_000);
            (443, addr)
        } else {
            (80, addr)
        }
    }
    fn configuration(self) -> io::Result<(HsNickname, OnionServiceConfig, ProxyConfig)> {
        let name: HsNickname = format!("harbor-{}", self.label())
            .parse()
            .map_err(config_error)?;
        let mut cfg = OnionServiceConfigBuilder::default();
        cfg.nickname(name.clone());
        let cfg = cfg.build().map_err(config_error)?;
        // Unknown virtual ports are destroyed by the proxy. The only
        // destination comes from the enum above, never from a request.
        let (port, target) = self.onion_target();
        let proxy: ProxyConfigBuilder = serde_json::from_value(serde_json::json!({
            "proxy_ports":[[port.to_string(),target.to_string()],["*","destroy"]]
        }))
        .map_err(config_error)?;
        Ok((name, cfg, proxy.build().map_err(config_error)?))
    }
    pub fn check(self) -> io::Result<()> {
        let _ = self.configuration()?;
        Ok(())
    }
    pub fn probe(self) -> io::Result<()> {
        let addr = self.destination();
        let timer = Some(Duration::from_secs(3));
        let mut local = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        local.set_read_timeout(timer)?;
        local.set_write_timeout(timer)?;
        // This private construction is limited to the compile-time loopback
        // targets. Public Endpoint::parse still rejects numeric addresses.
        let endpoint = Endpoint {
            host: addr.ip().to_string(),
            port: addr.port(),
            tls: false,
        };
        let body = http::get(&mut local, &endpoint, "/health", 2048)?;
        self.check_reply(&body)
    }
    pub(crate) fn check_reply(self, body: &[u8]) -> io::Result<()> {
        let status: serde_json::Value = serde_json::from_slice(body).map_err(config_error)?;
        let safe_broadcast_contract = match self {
            Service::Recovery | Service::Clawback => {
                status["ordinary_transaction_broadcast"] == false
                    && status["pinned_cancel_to_cold_relay_configured"].is_boolean()
            }
            Service::Pin => true,
            Service::Proofs => status["broadcast"].is_boolean(),
        };
        if status["ok"] != true
            || status["network"] != harbor_net::NAME
            || (self == Self::Pin && status["service"] != "pin")
            || (self == Self::Proofs && status["service"] != "proofs")
            || !safe_broadcast_contract
            || (matches!(self, Self::Recovery | Self::Clawback) && status.get("service").is_some())
        {
            return Err(io::Error::other(
                "Unexpected loopback service, onion startup refused",
            ));
        }
        Ok(())
    }
    /// Diagnostics use the same Arti path as a phone. This is read-only,
    /// never an invitation or the API listener used by administrators.
    pub fn tor_probe(self, private: &Path) -> io::Result<()> {
        let folder = private.join(harbor_net::NAME).join(self.label());
        let name = std::fs::read_to_string(folder.join("hostname"))?;
        let host = name.trim_end();
        host.parse::<tor_hscrypto::pk::HsId>()
            .map_err(config_error)?;
        let endpoint = Endpoint::parse(&format!("tcp://{host}:80"))?;
        let gate = Gate::default();
        gate.0
            .live
            .store(true, std::sync::atomic::Ordering::Release);
        let mut router = Router::bootstrap(&folder.join("separate-probe"), gate)?;
        if matches!(self, Self::Recovery | Self::Clawback) {
            let pins = folder.join("broker.pins");
            if pins.symlink_metadata()?.len() > 2048 {
                return Err(config_error(()));
            }
            let pins = serde_json::from_slice(&std::fs::read(pins)?).map_err(config_error)?;
            return router.probe_app(crate::broker::Tower::parse(self.label())?, host, &pins);
        }
        let mut conn = router.connect(self.role(), &endpoint)?;
        let body = http::get(&mut conn, &endpoint, "/health", 2048)?;
        self.check_reply(&body)
    }
    /// Persist the first generated identity for local pairing. Stop on
    /// an unexpected rotation. Never publish a new invitation silently.
    pub fn serve_private(self, private: &Path) -> io::Result<()> {
        let path = private
            .join(harbor_net::NAME)
            .join(self.label())
            .join("hostname");
        self.serve(private, |name| {
            use std::io::Write;
            if path.try_exists()? {
                if !path.symlink_metadata()?.is_file()
                    || std::fs::read_to_string(&path)?.trim_end() != name
                {
                    return Err(io::Error::other(
                        "Service identity changed. Check the private data directory.",
                    ));
                }
                return Ok(());
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&path)?;
            writeln!(f, "{name}")?;
            f.sync_all()
        })
    }
    /// No descriptor is published by check() or probe(). Only this explicit
    /// entry point bootstraps Arti and starts serving requests.
    pub fn serve(
        self,
        private: &Path,
        ready: impl FnOnce(String) -> io::Result<()>,
    ) -> io::Result<()> {
        self.probe()?;
        let (name, cfg, proxy) = self.configuration()?;
        let gate = Gate::default();
        // The standalone server has no mobile network. Its dedicated serve
        // command grants this process a fresh host-only network lease.
        gate.0
            .live
            .store(true, std::sync::atomic::Ordering::Release);
        let path = private.join(harbor_net::NAME).join(self.label());
        std::fs::create_dir_all(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path.metadata()?.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::other(
                    "Use a private service directory and umask 077",
                ));
            }
        }
        let router = Router::bootstrap(&path, gate)?;
        router.runtime.block_on(async {
            let (onion, incoming) = router
                .root
                .launch_onion_service(cfg)
                .map_err(config_error)?
                .ok_or_else(|| io::Error::other("Onion service disabled"))?;
            let addr = onion
                .onion_address()
                .ok_or_else(|| io::Error::other("Onion service has no identity"))?;
            ready(addr.display_unredacted().to_string())?;
            let handler = OnionServiceReverseProxy::new(proxy);
            let result = handler
                .handle_requests(router.root.runtime().clone(), name, incoming)
                .await;
            drop(onion);
            result.map_err(|_| io::Error::other("Onion service stopped"))
        })
    }
}

/// systemd user services with a mount namespace report host-owned ancestry
/// as uid 65534. Check exactly / and /srv here, keeping fs-mistrust enabled
/// for every component below /srv. Never trust the overflow uid globally.
/// Only the opt-in Linux service unit can request this treatment.
#[cfg(target_os = "linux")]
pub(crate) fn isolated_storage(
    mut builder: arti_client::config::TorClientConfigBuilder,
    path: &Path,
) -> io::Result<arti_client::config::TorClientConfigBuilder> {
    use rustix::fs::{StatVfsMountFlags, statvfs};
    use std::os::unix::fs::MetadataExt;
    if std::env::var_os("HARBOR_READONLY_SRV").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return Ok(builder);
    }
    let reject = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Requires an isolated service with read-only /srv ancestry",
        )
    };
    if std::env::var_os("INVOCATION_ID").is_none()
        || !path.starts_with("/srv")
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || !path.is_absolute()
        || path == Path::new("/srv")
    {
        return Err(reject());
    }
    let map = std::fs::read_to_string("/proc/self/uid_map")?;
    let fields: Vec<&str> = map.split_ascii_whitespace().collect();
    let [inside, outside, "1"] = fields.as_slice() else {
        return Err(reject());
    };
    let uid: u32 = inside.parse().map_err(|_| reject())?;
    if inside != outside
        || matches!(uid, 0 | 65534)
        || path.symlink_metadata()?.uid() != uid
        || !path.symlink_metadata()?.is_dir()
        || path.canonicalize()? != path
    {
        return Err(reject());
    }
    for name in ["/", "/srv"] {
        let meta = std::fs::symlink_metadata(name)?;
        if !meta.is_dir()
            || meta.uid() != 65534
            || meta.gid() != 65534
            || meta.mode() & 0o022 != 0
            || !statvfs(name)?.f_flag.contains(StatVfsMountFlags::RDONLY)
        {
            return Err(reject());
        }
    }
    builder
        .storage()
        .permissions()
        .ignore_prefix(Path::new("/srv").to_path_buf());
    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tower_health_accepts_companion_non_broadcast_contract() {
        let body = serde_json::to_vec(&serde_json::json!({
            "ok": true,
            "network": harbor_net::NAME,
            "ordinary_transaction_broadcast": false,
            "pinned_cancel_to_cold_relay_configured": false,
        }))
        .unwrap();
        assert!(Service::Recovery.check_reply(&body).is_ok());
        assert!(Service::Clawback.check_reply(&body).is_ok());
    }

    #[test]
    fn tower_health_rejects_ordinary_broadcast_or_missing_policy_status() {
        let broadcasting = serde_json::to_vec(&serde_json::json!({
            "ok": true,
            "network": harbor_net::NAME,
            "ordinary_transaction_broadcast": true,
            "pinned_cancel_to_cold_relay_configured": false,
        }))
        .unwrap();
        assert!(Service::Recovery.check_reply(&broadcasting).is_err());

        let missing_policy = serde_json::to_vec(&serde_json::json!({
            "ok": true,
            "network": harbor_net::NAME,
            "ordinary_transaction_broadcast": false,
        }))
        .unwrap();
        assert!(Service::Clawback.check_reply(&missing_policy).is_err());
    }

    #[test]
    fn onboarding_cannot_expose_local_admin() {
        let mut labels = std::collections::BTreeSet::new();
        for service in [
            Service::Recovery,
            Service::Clawback,
            Service::Pin,
            Service::Proofs,
        ] {
            let addr = service.destination();
            assert!(addr.ip().is_loopback());
            assert!([8787, 8797, 8807, 8817].contains(&(8787 + (addr.port() - 8787) % 100)));
            assert!(![8788, 8798, 8808, 8818].contains(&(8787 + (addr.port() - 8787) % 100)));
            assert!(labels.insert(service.label()));
            assert_eq!(Service::parse(service.label()).unwrap(), service);
            service.check().unwrap();
        }
        for input in [
            "admin",
            "127.0.0.1:8788",
            "recovery/..",
            "0.0.0.0",
            "clawback:80",
        ] {
            assert!(Service::parse(input).is_err())
        }
    }
}
