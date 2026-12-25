//! A single manual archive job. No background lease renewal or persistent
//! authorization in preferences. The network worker receives the public
//! scan plan and a signed, expiring read capability for one selected peer.
use crate::{
    Error, Result, Session, Source, Watch,
    towers::{Delivery, Dispatch, RouteMode},
};
use harbor_control::{
    Access,
    archive::{Asset, LIFETIME, Lease},
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"Harbor/manual-chain-read/v2\0";
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Scan,
    CompareFilters,
    Checkpoint,
    Coins,
}
impl Action {
    pub fn needs(self, source: Source) -> Result<&'static [Asset]> {
        use Asset::*;
        match (self, source) {
            (Self::Scan, Source::Blocks) => Ok(&[Headers, Block(0)]),
            (Self::Scan, Source::Accumulator) => Ok(&[Headers, Block(0), Proof(0)]),
            (Self::CompareFilters, Source::Filters) => Ok(&[FilterHeaders, Filter(0)]),
            (Self::Checkpoint, _) => Ok(&[Checkpoint]),
            (Self::Coins, Source::Blocks | Source::BlockApi) => Ok(&[Coins]),
            _ => Err(Error::Mismatch),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    generation: [u8; 16],
    sequence: u64,
    source: Source,
    action: Action,
    lease: Lease,
}

pub struct Job {
    pub action: Action,
    pub lease: Lease,
    pub mode: RouteMode,
    pub access: Access,
    pub expires: u64,
}
impl Session {
    pub fn friend_job(
        &self,
        id: [u8; 32],
        password: &str,
        action: Action,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        let t = self.tower(&id)?;
        let broker = t.broker.as_ref().ok_or(Error::Mismatch)?;
        let watch = self.watch()?;
        if !t.enrolled
            || t.mesh.is_some()
            || t.pending.is_some()
            || broker.member.tenant != t.tenant_id
            || broker.member.onion != t.onion
            || broker.member.role != t.service.hub_role()
            || broker.member.server != t.server_pubkey_hex
            || broker.member.observer != t.event_pubkey_hex
        {
            return Err(Error::Mismatch);
        }
        if action == Action::Coins
            && !watch
                .trust
                .as_ref()
                .is_some_and(|t| t.includes_coins && t.base == watch.after && watch.sequence == 0)
        {
            return Err(Error::Stale);
        }
        let lease = t.read_lease(
            &*self.tower_key(password)?,
            action.needs(watch.source)?,
            now,
        )?;
        let mut wire = PREFIX.to_vec();
        serde_json::to_writer(
            &mut wire,
            &Plan {
                generation: watch.generation,
                sequence: watch.sequence,
                source: watch.source,
                action,
                lease,
            },
        )
        .map_err(|_| Error::Corrupt)?;
        let mut request = Dispatch {
            service: t.service,
            onion: t.onion.clone(),
            mesh: None,
            broker: Some(broker.clone()),
            route_mode: t.route_mode,
            nonce: crate::vault::random::<32>()?,
            issued: now,
            wire,
        };
        let result = Delivery::prepare(
            self.root(),
            watch.recipient_xwing.ok_or(Error::UpgradeRequired)?,
            &request,
        );
        use zeroize::Zeroize;
        request.wire.zeroize();
        result
    }
}
impl Job {
    pub fn take(root: &Path, ticket: &str, watch: &Watch, now: u64) -> Result<Self> {
        let mut delivery = Delivery::take(root, ticket, now)?;
        let request = &mut delivery.request;
        let bytes = Zeroizing::new(std::mem::take(&mut request.wire));
        let plan: Plan = serde_json::from_slice(bytes.strip_prefix(PREFIX).ok_or(Error::Corrupt)?)
            .map_err(|_| Error::Corrupt)?;
        let access = request.broker.take().ok_or(Error::Mismatch)?;
        access.validate().map_err(|_| Error::Mismatch)?;
        if request.mesh.is_some()
            || request.onion != access.member.onion
            || request.service.hub_role() != access.member.role
            || plan.source != watch.source
            || plan.generation != watch.generation
            || plan.sequence != watch.sequence
            || !plan
                .action
                .needs(plan.source)?
                .iter()
                .all(|a| access.member.policy.grants.has(a.permission()))
        {
            return Err(Error::Stale);
        }
        Ok(Self {
            action: plan.action,
            lease: plan.lease,
            mode: request.route_mode,
            access,
            expires: request.issued.saturating_add(LIFETIME),
        })
    }
}
