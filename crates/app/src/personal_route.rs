//! A manually configured personal Bitcoin route. Secrets remain in a
//! zeroizing draft until the user enters the wallet password to encrypt them.
use crate::{model::*, pages::heading};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use harbor_control::personal::{
    Endpoint, Ipv4Endpoint, Ipv4Path, Network, PublicProfile, WireGuardProfile,
};
use std::net::Ipv4Addr;
use wallet_state::personal::ProfileInput;
use wallet_view::{Icon as I, Page};
use zeroize::Zeroizing;

const IMPORT_MAX: usize = 16_384;
const PERSONAL_JOB: &str = "personal-bitcoin-blocks";

pub(crate) struct PersonalRouteState {
    pub(crate) pending: Option<ProfileInput>,
    pub(crate) outer_path: Ipv4Path,
}

impl Default for PersonalRouteState {
    fn default() -> Self {
        Self {
            pending: None,
            outer_path: Ipv4Path::PublicInternet,
        }
    }
}

fn invalid_route() -> Failure {
    Invalid("Invalid personal Bitcoin route. Check the numeric IPv4 endpoint and single /32 route.")
}

fn validate_endpoint(network: Network, endpoint: &Endpoint) -> Result<()> {
    PublicProfile {
        id: [0; 16],
        network,
        endpoint: endpoint.clone(),
    }
    .validate()
    .map_err(|_| invalid_route())
}

fn parse_numeric_endpoint(input: &str, path: Ipv4Path) -> Result<Ipv4Endpoint> {
    let (address, port) = input.trim().rsplit_once(':').ok_or_else(invalid_route)?;
    if address.contains(':') {
        return Err(invalid_route());
    }
    let address = address.parse::<Ipv4Addr>().map_err(|_| invalid_route())?;
    let port = port.parse::<u16>().map_err(|_| invalid_route())?;
    Ok(Ipv4Endpoint {
        address,
        port,
        path,
    })
}

fn parse_ipv4_endpoint(input: &str, path: Ipv4Path) -> Result<Ipv4Endpoint> {
    let endpoint = parse_numeric_endpoint(input, path)?;
    let peer = Endpoint::BitcoinIpv4(endpoint);
    validate_endpoint(Network::active(), &peer)?;
    Ok(endpoint)
}

fn decode_key(input: &str) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(STANDARD.decode(input.trim()).map_err(|_| invalid_route())?);
    if bytes.len() != 32 || bytes.iter().all(|byte| *byte == 0) {
        return Err(invalid_route());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

/// Strictly accepts the narrow WireGuard client shape this worker can honor.
/// The file is borrowed from a Zeroizing buffer; key text is never copied to
/// a String or rendered to the user.
fn parse_wireguard(input: &[u8], path: Ipv4Path) -> Result<ProfileInput> {
    if input.is_empty() || input.len() > IMPORT_MAX {
        return Err(Invalid("WireGuard config must be a small text file."));
    }
    let text =
        std::str::from_utf8(input).map_err(|_| Invalid("WireGuard config must be UTF-8 text."))?;
    let mut section = Section::None;
    let mut saw_interface = false;
    let mut saw_peer = false;
    let mut local_address = None;
    let mut private_key = None;
    let mut peer_public_key = None;
    let mut preshared_key = None;
    let mut endpoint = None;
    let mut allowed_ip = None;

    for raw in text.lines() {
        let line = raw.split(['#', ';']).next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = match line {
                "[Interface]" if !saw_interface && !saw_peer => {
                    saw_interface = true;
                    Section::Interface
                }
                "[Peer]" if saw_interface && !saw_peer => {
                    saw_peer = true;
                    Section::Peer
                }
                _ => {
                    return Err(Invalid(
                        "Use one [Interface] section and one [Peer] section.",
                    ));
                }
            };
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .ok_or(Invalid("Unsupported WireGuard config line."))?;
        let name = name.trim();
        let value = value.trim();
        if value.is_empty() {
            return Err(Invalid("WireGuard config value is empty."));
        }
        match (section, name) {
            (Section::Interface, "Address") if local_address.is_none() => {
                let (ip, prefix) = value.split_once('/').ok_or_else(invalid_route)?;
                if prefix != "32" || ip.contains(',') {
                    return Err(Invalid("Use one IPv4 Interface Address with /32."));
                }
                local_address = Some(ip.parse::<Ipv4Addr>().map_err(|_| invalid_route())?);
            }
            (Section::Interface, "PrivateKey") if private_key.is_none() => {
                private_key = Some(decode_key(value)?);
            }
            (Section::Peer, "PublicKey") if peer_public_key.is_none() => {
                peer_public_key = Some(*decode_key(value)?);
            }
            (Section::Peer, "PresharedKey") if preshared_key.is_none() => {
                preshared_key = Some(decode_key(value)?);
            }
            (Section::Peer, "Endpoint") if endpoint.is_none() => {
                endpoint = Some(parse_numeric_endpoint(value, path)?);
            }
            (Section::Peer, "AllowedIPs") if allowed_ip.is_none() => {
                if value.contains(',') {
                    return Err(Invalid("Use one WireGuard AllowedIPs IPv4 /32 route."));
                }
                let (ip, prefix) = value.split_once('/').ok_or_else(invalid_route)?;
                if prefix != "32" {
                    return Err(Invalid("Use one WireGuard AllowedIPs IPv4 /32 route."));
                }
                allowed_ip = Some(ip.parse::<Ipv4Addr>().map_err(|_| invalid_route())?);
            }
            _ => {
                return Err(Invalid(
                    "Unsupported WireGuard option. Use Address, optional PrivateKey, PublicKey, optional PresharedKey, Endpoint, and one AllowedIPs /32.",
                ));
            }
        }
    }

    if !saw_interface || !saw_peer {
        return Err(Invalid(
            "Use one [Interface] section and one [Peer] section.",
        ));
    }
    let local_ip = local_address.ok_or_else(invalid_route)?;
    let bitcoin_ip = allowed_ip.ok_or_else(invalid_route)?;
    let outer = endpoint.ok_or_else(invalid_route)?;
    let peer_public_key = peer_public_key.ok_or_else(invalid_route)?;
    let local_private = match private_key {
        Some(key) => key,
        None => {
            let mut key = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *key)
                .map_err(|_| Invalid("Secure random key generation is unavailable."))?;
            if key.iter().all(|byte| *byte == 0) {
                return Err(Invalid("Secure random key generation failed."));
            }
            key
        }
    };
    let local_public_key = harbor_control::public(&local_private);
    let profile = WireGuardProfile {
        outer,
        local_ip,
        local_public_key,
        peer_public_key,
        bitcoin_ip,
        bitcoin_port: Network::active().port(),
    };
    let endpoint = Endpoint::WireGuard(profile);
    validate_endpoint(Network::active(), &endpoint)?;
    let input = ProfileInput::new(Network::active(), endpoint)
        .with_wireguard_keys(local_private, preshared_key);
    Ok(input)
}

fn copy_public(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::BitcoinIpv4(peer) => format!(
            "Bitcoin peer\nAddress = {}:{}\nPath = {}\nNetwork port = {}\n",
            peer.address,
            peer.port,
            path_name(peer.path),
            Network::active().port()
        ),
        Endpoint::I2pB32 { address } => {
            format!(
                "Bitcoin peer\nI2P = {address}\nPort = {}\n",
                Network::active().port()
            )
        }
        Endpoint::WireGuard(wg) => format!(
            "[Peer]\nPublicKey = {}\nAllowedIPs = {}/32\n",
            STANDARD.encode(wg.local_public_key),
            wg.local_ip
        ),
    }
}

fn path_name(path: Ipv4Path) -> &'static str {
    match path {
        Ipv4Path::PublicInternet => "Public internet",
        Ipv4Path::WifiLan => "Wi-Fi LAN",
    }
}

fn endpoint_name(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::BitcoinIpv4(peer) => format!(
            "Direct IPv4 · {}:{} · {}",
            peer.address,
            peer.port,
            path_name(peer.path)
        ),
        Endpoint::I2pB32 { address } => format!("I2P · {address}"),
        Endpoint::WireGuard(wg) => format!(
            "WireGuard · {}:{} → {}:{}",
            wg.outer.address, wg.outer.port, wg.bitcoin_ip, wg.bitcoin_port
        ),
    }
}

fn copy_input(input: &ProfileInput) -> ProfileInput {
    ProfileInput {
        network: input.network,
        endpoint: input.endpoint.clone(),
        wireguard_private_key: input
            .wireguard_private_key
            .as_ref()
            .map(|key| Zeroizing::new(**key)),
        preshared_key: input
            .preshared_key
            .as_ref()
            .map(|key| Zeroizing::new(**key)),
    }
}

impl Controller {
    pub(crate) fn personal_route_page(&self) -> Result<Page> {
        let saved = self.session()?.personal_profile();
        let pending = self.personal_route.pending.as_ref();
        let mut page = heading("Personal Bitcoin peer");
        page.intro = "Use one peer only for a scan you start here. Harbor never connects automatically and never falls back to another peer.".into();
        page.banner = "Saving encrypts WireGuard keys in this wallet. Private keys and preshared keys are never displayed or copied. Each save, removal, and scan start requires your wallet password.".into();
        page.row(
            302,
            I::Wifi,
            "Outer IPv4 path",
            "Choose Public internet or Wi-Fi LAN before importing a WireGuard config or adding a direct IPv4 peer.",
            path_name(self.personal_route.outer_path),
            i32::from(self.personal_route.outer_path == Ipv4Path::WifiLan),
        );
        page.row(
            303,
            I::Folder,
            "Import WireGuard client config",
            "One peer, numeric IPv4 Endpoint, and one IPv4 /32 AllowedIPs route",
            "",
            0,
        );
        page.row(
            304,
            I::Wifi,
            "Add direct IPv4 Bitcoin peer",
            format!(
                "Numeric IPv4 · port {} for this network",
                Network::active().port()
            ),
            "",
            0,
        );
        page.row(
            305,
            I::Wifi,
            "Add I2P Bitcoin peer",
            format!(
                "I2P B32 · port {} for this network",
                Network::active().port()
            ),
            "",
            0,
        );

        if let Some(profile) = &saved {
            page.value = endpoint_name(&profile.endpoint);
            page.section = "Saved route".into();
        }
        if let Some(draft) = pending {
            page.value = format!("Pending save · {}", endpoint_name(&draft.endpoint));
            page.section = "Review before saving".into();
            page.caption = "This route is not active. Save it with your wallet password to encrypt it in the wallet.".into();
            page.row(
                307,
                I::Save,
                "Save pending route",
                "Encrypt it in this wallet · password required",
                "",
                0,
            );
        }
        if saved.is_some() || pending.is_some() {
            page.row(
                306,
                I::Copy,
                "Copy public peer config",
                "Contains public peer details only · no private key or PSK",
                "",
                0,
            );
        }
        if saved.is_some() {
            page.row(
                308,
                I::Lock,
                "Remove saved route",
                "Invalidate pending scan authorization · password required",
                "",
                0,
            );
            if pending.is_none() {
                page.primary = "Start one personal Blocks scan".into();
                page.primary_icon = Some(I::Block);
            }
        }
        Ok(page)
    }

    pub(crate) fn personal_route_action(&mut self, id: i32) -> Result<Effect> {
        if self.screen != Screen::PersonalBitcoin {
            return Err(Invalid("Open the personal peer screen again."));
        }
        match id {
            3 => {
                self.check_personal_start()?;
                Ok(self.ask(
                    Prompt::PersonalStart,
                    "Start one personal Blocks scan?",
                    "This connects only to the saved personal peer for this manual scan. No fallback or automatic connection. Enter your wallet password to authorize it.",
                    "password",
                    "",
                ))
            }
            302 => {
                self.personal_route.outer_path = match self.personal_route.outer_path {
                    Ipv4Path::PublicInternet => Ipv4Path::WifiLan,
                    Ipv4Path::WifiLan => Ipv4Path::PublicInternet,
                };
                Ok(Effect::None)
            }
            303 => {
                self.personal_route.pending = None;
                Ok(self.load(Import::PersonalRoute))
            }
            304 => {
                self.personal_route.pending = None;
                Ok(self.ask(
                    Prompt::PersonalIpv4,
                    "Direct IPv4 Bitcoin peer",
                    &format!(
                        "Enter a numeric IPv4 address and port {}. Select Public internet or Wi-Fi LAN above first.",
                        Network::active().port()
                    ),
                    "text",
                    "",
                ))
            }
            305 => {
                self.personal_route.pending = None;
                Ok(self.ask(
                    Prompt::PersonalI2p,
                    "I2P Bitcoin peer",
                    &format!(
                        "Enter one canonical I2P B32 address. Harbor uses Bitcoin port {} for this network.",
                        Network::active().port()
                    ),
                    "text",
                    "",
                ))
            }
            306 => {
                let endpoint = if let Some(pending) = &self.personal_route.pending {
                    pending.endpoint.clone()
                } else {
                    self.session()?
                        .personal_profile()
                        .ok_or(Invalid("No saved personal peer."))?
                        .endpoint
                };
                Ok(Effect::Copy {
                    value: copy_public(&endpoint),
                })
            }
            307 if self.personal_route.pending.is_some() => Ok(self.ask(
                Prompt::PersonalSave,
                "Save personal peer",
                "The peer route is encrypted in this wallet. Private WireGuard keys stay hidden. Enter your wallet password to save.",
                "password",
                "",
            )),
            308 if self.session()?.personal_profile().is_some() => Ok(self.ask(
                Prompt::PersonalClear,
                "Remove personal peer",
                "This removes the saved route and invalidates pending scan authorizations. Enter your wallet password to continue.",
                "password",
                "",
            )),
            _ => Ok(Effect::None),
        }
    }

    pub(crate) fn personal_route_input(&mut self, prompt: Prompt, value: &str) -> Result<Effect> {
        if self.screen != Screen::PersonalBitcoin {
            return Err(Invalid("Open the personal peer screen again."));
        }
        match prompt {
            Prompt::PersonalIpv4 => {
                let endpoint = parse_ipv4_endpoint(value, self.personal_route.outer_path)?;
                self.personal_route.pending = Some(ProfileInput::new(
                    Network::active(),
                    Endpoint::BitcoinIpv4(endpoint),
                ));
                self.message =
                    "Review the public peer details, then save with your wallet password.".into();
                Ok(Effect::None)
            }
            Prompt::PersonalI2p => {
                let address = value.trim();
                if address.len() > 64 || address.chars().any(char::is_whitespace) {
                    return Err(invalid_route());
                }
                let endpoint = Endpoint::I2pB32 {
                    address: address.to_owned(),
                };
                validate_endpoint(Network::active(), &endpoint)?;
                self.personal_route.pending = Some(ProfileInput::new(Network::active(), endpoint));
                self.message =
                    "Review the public peer details, then save with your wallet password.".into();
                Ok(Effect::None)
            }
            Prompt::PersonalSave => self.save_personal_route(value),
            Prompt::PersonalClear => {
                self.session_mut()?.clear_personal_profile(value)?;
                self.personal_route.pending = None;
                self.message = "Personal peer removed. No connection was started.".into();
                Ok(Effect::None)
            }
            Prompt::PersonalStart => {
                self.check_personal_start()?;
                let token = self
                    .session()?
                    .authorize_personal_dial(value, sync_engine::time())?;
                sync_engine::prepare(self.session()?)?;
                self.message =
                    "One personal Blocks scan authorized. Check sync status for progress.".into();
                Ok(Effect::Run {
                    job: PERSONAL_JOB.into(),
                    data: token.as_str().to_owned(),
                })
            }
            _ => Err(Invalid("Select a personal peer action.")),
        }
    }

    pub(crate) fn personal_route_import(&mut self, bytes: &Zeroizing<Vec<u8>>) -> Result<Effect> {
        let pending = parse_wireguard(bytes, self.personal_route.outer_path)?;
        self.personal_route.pending = Some(pending);
        self.go(Screen::PersonalBitcoin);
        self.message =
            "WireGuard config reviewed. Save it with your wallet password to encrypt it.".into();
        Ok(Effect::None)
    }

    fn save_personal_route(&mut self, password: &str) -> Result<Effect> {
        self.session()?;
        let pending = self
            .personal_route
            .pending
            .take()
            .ok_or(Invalid("Import or enter a peer before saving."))?;
        // Session consumes ProfileInput even when authentication or storage
        // fails, so retain a zeroizing retry copy for a mistyped password.
        let retry = copy_input(&pending);
        match self
            .session_mut()?
            .set_personal_profile(password, pending, sync_engine::time())
        {
            Ok(_) => {
                self.personal_route.pending = None;
                self.message =
                    "Personal peer saved encrypted. It will connect only when you start a scan."
                        .into();
                Ok(Effect::None)
            }
            Err(error) => {
                self.personal_route.pending = Some(retry);
                Err(error.into())
            }
        }
    }

    fn check_personal_start(&self) -> Result<()> {
        if self.personal_route.pending.is_some() {
            return Err(Invalid(
                "Save or discard the pending route before starting a scan.",
            ));
        }
        if !self.prefs.online {
            return Err(Invalid(
                "Enable network access before starting this manual scan.",
            ));
        }
        if self.running() {
            return Err(Invalid("Wait for the current network task to finish."));
        }
        let session = self.session()?;
        if self.prefs.source != wallet_state::Source::Blocks
            || session.book().source != wallet_state::Source::Blocks
        {
            return Err(Invalid("Select Blocks as the sync source first."));
        }
        let profile = session
            .personal_profile()
            .ok_or(Invalid("Save a personal peer before starting a scan."))?;
        if profile.network != Network::active() || profile.validate().is_err() {
            return Err(invalid_route());
        }
        Ok(())
    }
}
