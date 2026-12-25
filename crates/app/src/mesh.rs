//! Mesh pairing is an explicit, reversible exception to onion-only delivery.
//! A scanned card can populate this review. Only password confirmation saves it.
use crate::{model::*, pages::heading};
use transport::{Role, mesh::Route};
use wallet_state::towers::{Link, RouteMode, Service};

pub(crate) fn route_name(mode: RouteMode) -> &'static str {
    match mode {
        RouteMode::Automatic => "Direct Wi-Fi, DERP, then Tor",
        RouteMode::Relay => "DERP, then Tor",
        RouteMode::Tor => "Tor only · hybrid TLS",
        RouteMode::Clearnet => "Clearnet · pinned TLS",
        RouteMode::I2p => "I2P only",
        RouteMode::Peer => "Direct WireGuard peer",
    }
}

use wallet_view::{Icon as I, Page};

fn parse(card: &str, link: &Link) -> Result<Route> {
    let role = match link.service {
        Service::Recovery => Role::Recovery,
        Service::Clawback => Role::Cancellation,
    };
    Route::parse(card, role, &link.onion).map_err(|_| {
        Invalid("Check the route card. It must match this network, tower and onion address.")
    })
}

impl Controller {
    pub(crate) fn review_route(&mut self) -> Result<Effect> {
        self.session()?.tower(&self.tower_id()?)?;
        self.route_card = None;
        self.go(Screen::PrivateRoute);
        Ok(Effect::None)
    }
    pub(crate) fn preview_route(&mut self, card: &str) -> Result<Effect> {
        if self.screen != Screen::PrivateRoute {
            return Err(Invalid("Choose a tower first."));
        }
        let link = self.session()?.tower(&self.tower_id()?)?;
        self.route_card = Some(parse(card.trim(), link)?);
        Ok(Effect::None)
    }
    pub(crate) fn route_page(&self) -> Result<Page> {
        let link = self.session()?.tower(&self.tower_id()?)?;
        let mut p = heading("Private route");
        p.intro = format!(
            "{} · {} · {}",
            link.service.name(),
            link.tenant_id,
            harbor_net::BADGE
        );
        if let Some(access) = &link.broker {
            p.value = format!(
                "{}\n\nApp address\n{}\n\nConnection fingerprint\n{}",
                route_name(link.route_mode),
                access.member.ip(),
                access.fingerprint()
            );
            p.caption = if access.pins.mini_lease.is_some() {
                "Headscale Mini · app-only WireGuard. The companion signs a fresh 15-minute lease. Direct connections reveal your IP to it. All routes verify the pinned hybrid TLS identity."
            } else {
                "Earlier invitation · pair again to use Headscale Mini. Tor still verifies your pinned companion identity."
            }.into();
            p.row(
                283,
                I::Lock,
                "Tor only",
                "Hide your IP from the tower through Arti",
                "",
                i32::from(link.route_mode == RouteMode::Tor),
            );
            if access.supports(RouteMode::I2p) {
                p.row(
                    288,
                    I::Shield,
                    "I2P only",
                    "Embedded router · startup can take minutes",
                    "",
                    i32::from(link.route_mode == RouteMode::I2p),
                );
            }
            if let Some(lan) = access.lan
                && access.supports(RouteMode::Automatic)
            {
                p.banner = format!(
                    "Private Wi-Fi endpoint {lan}. Direct and relay connections expose your network address. Use Tor only to hide it from the tower."
                );
                p.row(
                    284,
                    I::Wifi,
                    "Automatic",
                    "Try direct UDP, then DERP, then Tor",
                    "",
                    i32::from(link.route_mode == RouteMode::Automatic),
                );
                if access.supports(RouteMode::Relay) {
                    p.row(
                        285,
                        I::Tower,
                        "Prefer DERP",
                        "Skip direct UDP. Use Tor if unavailable.",
                        "",
                        i32::from(link.route_mode == RouteMode::Relay),
                    );
                }
            }
            if let Some(ip) = access.routes.wireguard
                && access.supports(RouteMode::Peer)
            {
                p.row(
                    289,
                    I::Shield,
                    "Direct WireGuard peer",
                    format!("{ip} · the peer sees your IP"),
                    "",
                    i32::from(link.route_mode == RouteMode::Peer),
                );
            }
            if let Some(ip) = access.routes.clearnet
                && access.supports(RouteMode::Clearnet)
            {
                p.row(
                    290,
                    I::Wifi,
                    "Clearnet",
                    format!("{ip} · the server sees your IP"),
                    "",
                    i32::from(link.route_mode == RouteMode::Clearnet),
                );
            }
            if !access.supports(link.route_mode) {
                p.banner="The saved connection is no longer authorized. Choose Tor to refresh permissions.".into();
            } else if !link.route_mode.allows_onion_fallback() {
                p.banner="This connection is exclusive. If the peer is unavailable, delivery stops. Your Wi-Fi and mobile data limits still apply.".into();
            }
            if let Some(host) = &access.routes.i2p
                && access.supports(RouteMode::I2p)
            {
                p.value.push_str(&format!("\n\nI2P destination\n{host}"));
            }
            return Ok(p);
        }
        p.caption="Join the same Headscale or Tailscale network in your VPN app. The VPN picks a direct path or DERP relay. If unreachable, Harbor uses Tor. An identity mismatch stops delivery.".into();
        if let Some(route) = &self.route_card {
            p.value = format!(
                "{}\n\nServer key\n{}\n\nOnion address\n{}",
                route.address(),
                route.pin(),
                link.onion
            );
            p.banner="Compare the entire key with the tower operator over a second channel. This connection reveals your private network identity to the server.".into();
            p.primary = "I verified this key".into();
            p.primary_icon = Some(I::Shield);
            p.secondary = "Discard".into();
            return Ok(p);
        }
        if let Some(card) = &link.mesh {
            if let Ok(route) = parse(card, link) {
                p.value = format!(
                    "Private network first\n{}\n\nPinned server key\n{}",
                    route.address(),
                    route.pin()
                );
            } else {
                p.banner = "Saved route is invalid. Remove or replace it before connecting.".into();
            }
            p.row(
                283,
                I::Lock,
                "Use Tor only",
                "Forget this private route",
                "",
                0,
            );
        } else {
            p.value = "Tor only".into();
            p.banner="Optional. Pair a route only with a trusted operator. The server may link a VPN connection to your tower account.".into();
        }
        p.primary = "Scan route card".into();
        p.primary_icon = Some(I::Scan);
        p.secondary = "Paste route card".into();
        p.secondary_icon = Some(I::Copy);
        Ok(p)
    }
    pub(crate) fn route_action(&mut self, id: i32) -> Result<Effect> {
        let tower = self.session()?.tower(&self.tower_id()?)?;
        if let Some(access) = &tower.broker {
            let (prompt, title, help) = match id {
                288 if access.supports(RouteMode::I2p) => (
                    Prompt::ApproveI2p,
                    "Use I2P only?",
                    "Startup may take minutes and use extra data. Public bootstrap sites and adjacent I2P routers see your IP. No fallback. Confirm with your wallet password.",
                ),
                289 if access.supports(RouteMode::Peer) => (
                    Prompt::ApproveWireguard,
                    "Expose your IP to this peer?",
                    "Direct encrypted WireGuard to this peer only. No system VPN, relay or fallback. Confirm with your password.",
                ),
                290 if access.supports(RouteMode::Clearnet) => (
                    Prompt::ApprovePublic,
                    "Expose your IP to the server?",
                    "Clearnet connects directly with pinned hybrid TLS. Your ISP sees the destination. No fallback. Confirm with your wallet password.",
                ),
                284 if access.supports(RouteMode::Automatic) => (
                    Prompt::ApproveRoute,
                    "Allow private connections?",
                    "Direct Wi-Fi and DERP reveal your network address to the server. Confirm with your wallet password.",
                ),
                285 if access.supports(RouteMode::Relay) => (
                    Prompt::ApproveRelay,
                    "Allow the private relay?",
                    "DERP can see your network address. Tor is used if the relay is unavailable. Confirm with your password.",
                ),
                283 => (
                    Prompt::ForgetRoute,
                    "Use Tor only?",
                    "Use Arti and disable all other paths for this tower. Confirm with your wallet password.",
                ),
                _ => return Ok(Effect::None),
            };
            return Ok(self.ask(prompt, title, help, "password", ""));
        }
        let saved = tower.mesh.is_some();
        Ok(match (self.route_card.is_some(),id){
            (false,3)=>self.scan(airgap::Kind::PrivateRoute),
            (false,4)=>self.ask(Prompt::PasteRoute,"Private route","Paste only the route card supplied by this tower operator.","route",""),
            (true,3)=>self.ask(Prompt::ApproveRoute,"Use this private route?","Confirm the server key with your wallet password. This does not change mobile data limits.","password",""),
            (true,4)=>{self.route_card=None;Effect::None}
            (false,283) if saved=>self.ask(Prompt::ForgetRoute,"Use Tor only?","Enter the wallet password to remove this tower’s VPN route.","password",""),
            _=>Effect::None,
        })
    }
    pub(crate) fn route_input(&mut self, p: Prompt, value: &str) -> Result<Effect> {
        if self.screen != Screen::PrivateRoute || self.running() {
            return Err(Invalid("Finish the current request first."));
        }
        let id = self.tower_id()?;
        let link = self.session()?.tower(&id)?;
        if link.broker.is_some() {
            let mode = match p {
                Prompt::ApproveI2p => RouteMode::I2p,
                Prompt::ApproveWireguard => RouteMode::Peer,
                Prompt::ApprovePublic => RouteMode::Clearnet,
                Prompt::ApproveRoute => RouteMode::Automatic,
                Prompt::ApproveRelay => RouteMode::Relay,
                Prompt::ForgetRoute => RouteMode::Tor,
                _ => return Err(Invalid("Select an app connection mode.")),
            };
            self.session_mut()?.set_app_route(id, mode, value)?;
            self.go(Screen::TowerInfo);
            self.message = "App connection saved. Refresh your encrypted backup.".into();
            return Ok(Effect::None);
        }
        let route = match p {
            Prompt::PasteRoute => return self.preview_route(value),
            Prompt::ApproveRoute => {
                let card = self
                    .route_card
                    .as_ref()
                    .ok_or(Invalid("Scan the route again."))?
                    .card();
                parse(&card, link)?;
                Some(card)
            }
            Prompt::ForgetRoute if link.mesh.is_some() => None,
            _ => return Err(Invalid("No private route selected.")),
        };
        self.session_mut()?.set_tower_route(id, route, value)?;
        self.go(Screen::TowerInfo);
        self.message = "Route saved for this tower. Refresh your encrypted backup.".into();
        Ok(Effect::None)
    }
}
