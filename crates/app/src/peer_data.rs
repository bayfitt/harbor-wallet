//! One explicit action on one authenticated peer. Do not let a peer pick
//! a validation method, a trusted checkpoint key or automated background work.
use crate::{model::*, pages::heading};
use sync_engine::time;
use wallet_state::{Source, friend::Action};
use wallet_view::{Icon as I, Page};

const OPTIONS: [(i32, Action, &str, &str); 4] = [
    (
        288,
        Action::Scan,
        "Sync from this peer",
        "Check each header and block locally. Utreexo also checks spend proofs.",
    ),
    (
        289,
        Action::CompareFilters,
        "Compare latest filter",
        "Check the saved Neutrino commitment. This checks a single height.",
    ),
    (
        290,
        Action::Checkpoint,
        "Download signed checkpoint",
        "Verify its signer separately before deciding to trust it.",
    ),
    (
        291,
        Action::Coins,
        "Load matching UTXOs",
        "Only after accepting a checkpoint that commits to the entire UTXO file.",
    ),
];
impl Controller {
    pub(crate) fn peer_data_page(&self) -> Result<Page> {
        let session = self.session()?;
        let link = session.tower(&self.tower_id()?)?;
        let peer = link
            .broker
            .as_ref()
            .ok_or(Invalid("Choose an app connection."))?;
        let cfg = session.book();
        let mut page = heading("Peer data");
        page.intro = format!(
            "{} · {} · {}",
            peer.member.tenant,
            harbor_net::BADGE,
            cfg.source.name()
        );
        page.value = crate::mesh::route_name(link.route_mode).into();
        page.caption="One use, up to 15 minutes. A peer sees your requested heights and can withhold data. Your addresses and signing keys stay on this phone.".into();
        page.banner="Downloading a checkpoint does not approve it. Verify the signer with the person you trust through a separate channel.".into();
        page.section = "Available with your permissions".into();
        for (id, task, name, note) in OPTIONS {
            let Ok(needs) = task.needs(cfg.source) else {
                continue;
            };
            if !needs
                .iter()
                .all(|asset| peer.member.policy.grants.has(asset.permission()))
            {
                continue;
            }
            if task == Action::Coins && !cfg.trust.as_ref().is_some_and(|t| t.includes_coins) {
                continue;
            }
            page.row(
                id,
                if task == Action::Checkpoint {
                    I::Shield
                } else {
                    I::Block
                },
                name,
                note,
                "",
                0,
            );
        }
        if page.items.is_empty() {
            page.caption="No data grant matches the selected sync method. Refresh your permissions or review the other methods.".into();
        }
        if self.root.join("peer-checkpoint.hbr").is_file() {
            page.row(
                292,
                I::Key,
                "Review saved checkpoint",
                "Use your independently verified signing key",
                "",
                0,
            );
        }
        page.row(
            293,
            I::Settings,
            "Sync method",
            match cfg.source {
                Source::Blocks | Source::Accumulator => "Your next sync can use this peer",
                _ => "Select Internal node or Utreexo to validate blocks from this peer",
            },
            "",
            0,
        );
        Ok(page)
    }
    pub(crate) fn peer_data_action(&mut self, id: i32) -> Result<Effect> {
        match id {
            292 => {
                self.go(Screen::Checkpoint);
                return Ok(Effect::None);
            }
            293 => {
                self.go(Screen::Backend);
                return Ok(Effect::None);
            }
            _ => (),
        }
        let Some((_, task, name, note)) = OPTIONS.into_iter().find(|x| x.0 == id) else {
            return Ok(Effect::None);
        };
        self.available_for_tower()?;
        let link = self.session()?.tower(&self.tower_id()?)?;
        let access = link.broker.as_ref().ok_or(Invalid("Missing app access."))?;
        let needs = task.needs(self.prefs.source)?;
        if !link.enrolled
            || !needs
                .iter()
                .all(|a| access.member.policy.grants.has(a.permission()))
        {
            return Err(Invalid("Your current permissions do not allow this read."));
        }
        let detail = format!(
            "{note} Authorize {} for up to 15 minutes over {}. Enter your wallet password.",
            link.tenant_id,
            crate::mesh::route_name(link.route_mode)
        );
        Ok(self.ask(Prompt::PeerRead(task), name, &detail, "password", ""))
    }
    pub(crate) fn peer_data_input(&mut self, task: Action, password: &str) -> Result<Effect> {
        if self.screen != Screen::PeerData {
            return Err(Invalid("Open peer data again."));
        }
        self.available_for_tower()?;
        let session = self.session()?;
        if self.prefs.source != session.book().source {
            return Err(Invalid("Review the sync method first."));
        }
        let ticket = session.friend_job(self.tower_id()?, password, task, time())?;
        sync_engine::prepare(session)?;
        self.message = "Peer request authorized once. Check sync status for progress.".into();
        Ok(Effect::Run {
            job: "friend".into(),
            data: ticket.as_str().to_owned(),
        })
    }
}
