//! The worker can read network choices while wallet metadata is locked.
//! No descriptor, private key, seed, password or balance belongs here.
use crate::{Error, Result, Source, files};
use serde::{Deserialize, Serialize};
use std::path::Path;
use wallet_policy::{Link, NetworkPolicy, counter_delta};

#[derive(Default, Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    mobile: bool,
    pub overnight: bool,
    pub online: bool,
    pub metered_wifi: bool,
    pub next_sync: u64,
    pub source: Source,
    /// Explicit Neutrino opt-in. Saved manual endpoints are retained when
    /// automatic discovery is selected and never mixed with its peer set.
    pub discover_filters: bool,
    pub block_peer: Option<String>,
    pub filter_peer: Option<String>,
    pub filter_check: Option<String>,
    pub electrum: Option<String>,
    pub broadcast: Option<String>,
    pub mempool: Option<String>,
    pub block_api: Option<String>,
    pub accumulator: Option<String>,
}
impl Settings {
    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join("network.json");
        if !path.try_exists()? {
            return Ok(Self::default());
        }
        files::json(&path, 16384)
    }
    pub fn save(&self, root: &Path) -> Result<()> {
        let _guard = files::exclusive(&root.join("pref.lck"))?;
        files::save(&root.join("network.json"), self)
    }
    pub fn policy(&self) -> NetworkPolicy {
        NetworkPolicy {
            mobile: self.mobile,
            metered_wifi: self.metered_wifi,
        }
    }
    pub fn set_mobile(&mut self, enable: bool, acknowledged: bool) -> Result<()> {
        let policy = self.policy().set_mobile(enable, acknowledged);
        if enable != policy.mobile {
            return Err(Error::Consent);
        }
        self.mobile = policy.mobile;
        Ok(())
    }
    pub fn may_run(&self, state: wallet_policy::Conditions, manual: bool, now: u64) -> bool {
        self.online
            && (manual || (self.overnight && now >= self.next_sync))
            && state.may_run(self.policy(), manual)
    }
}

/// Android TrafficStats reports UID bytes since system boot; it includes Tor
/// relay traffic and bootstrap. Gaps and unclassified bytes remain explicit.
#[derive(Default, Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Count {
    pub down: u64,
    pub up: u64,
}
impl Count {
    pub fn total(self) -> u64 {
        self.down.saturating_add(self.up)
    }
    fn add(&mut self, other: Self) {
        self.down = self.down.saturating_add(other.down);
        self.up = self.up.saturating_add(other.up);
    }
}
#[derive(Default, Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Split {
    pub wifi: Count,
    pub mobile: Count,
    pub unknown: Count,
}
impl Split {
    pub fn total(&self) -> Count {
        let mut sum = self.wifi;
        sum.add(self.mobile);
        sum.add(self.unknown);
        sum
    }
    fn add(&mut self, link: Link, delta: Count) {
        match link {
            Link::Wifi | Link::MeteredWifi | Link::VpnWifi | Link::VpnMeteredWifi => {
                self.wifi.add(delta)
            }
            Link::Mobile | Link::VpnMobile => self.mobile.add(delta),
            _ => self.unknown.add(delta),
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Point {
    pub rx: i64,
    pub tx: i64,
    pub boot: i64,
    pub date: u32,
    /// 1 for unmetered Wi-Fi, 2 metered Wi-Fi, 3 cellular. Add 4 for a VPN over that transport.
    pub link: u8,
}
pub fn link(code: u8) -> Link {
    match code {
        1 => Link::Wifi,
        2 => Link::MeteredWifi,
        3 => Link::Mobile,
        5 => Link::VpnWifi,
        6 => Link::VpnMeteredWifi,
        7 => Link::VpnMobile,
        0 => Link::Offline,
        _ => Link::Unknown,
    }
}
#[derive(Default, Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Traffic {
    pub previous: Option<Point>,
    pub date: u32,
    pub lifetime: Split,
    pub day: Split,
    pub month: Split,
    pub session: Split,
    pub payload: Count,
    pub unavailable: bool,
    pub interruptions: u32,
}
impl Traffic {
    pub fn load(root: &Path) -> Result<Self> {
        if !root.join("usage.json").try_exists()? {
            return Ok(Self::default());
        }
        files::json(&root.join("usage.json"), 16384)
    }
    pub fn update(root: &Path, point: Point, begin: bool, payload: Option<Count>) -> Result<()> {
        Self::record(root, |stats| {
            stats.observe(point, begin);
            if let Some(c) = payload {
                stats.payload.add(c)
            }
        })
    }
    /// Several profiles share the Android UID. Start from a fresh baseline
    /// so bytes between this profile's sessions stay outside its total.
    pub fn begin_profile_session(root: &Path, point: Point) -> Result<()> {
        Self::record(root, |stats| {
            stats.previous = None;
            stats.observe(point, true);
        })
    }
    fn record(root: &Path, observe: impl FnOnce(&mut Self)) -> Result<()> {
        let _g = files::exclusive(&root.join("usage.lck"))?;
        let mut stats = Self::load(root)?;
        observe(&mut stats);
        files::save(&root.join("usage.json"), &stats)
    }
    pub fn observe(&mut self, point: Point, begin: bool) {
        if begin {
            self.session = Split::default();
        }
        if self.date != point.date {
            self.day = Split::default();
            if self.date / 100 != point.date / 100 {
                self.month = Split::default();
            }
            self.date = point.date;
        }
        self.unavailable = point.rx < 0 || point.tx < 0;
        if self.unavailable {
            self.previous = None;
            return;
        }
        let Some(prev) = self.previous.replace(point) else {
            return;
        };
        if prev.boot != point.boot || prev.rx > point.rx || prev.tx > point.tx {
            self.interruptions = self.interruptions.saturating_add(1);
            return;
        }
        let delta = Count {
            down: counter_delta(prev.rx as u64, point.rx as u64),
            up: counter_delta(prev.tx as u64, point.tx as u64),
        };
        let route = if begin || point.link != prev.link {
            Link::Unknown
        } else {
            link(point.link)
        };
        self.lifetime.add(route, delta);
        self.day.add(route, delta);
        self.month.add(route, delta);
        if !begin {
            self.session.add(route, delta);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_cellular_until_explicit_acknowledgment_and_until_explicit_disable() {
        let root = tempfile::tempdir().unwrap();
        let d = root.path();
        let mut s = Settings::load(d).unwrap();
        assert!(!s.policy().mobile && !s.overnight && !s.online);
        assert!(s.broadcast.is_none() && s.mempool.is_none() && s.electrum.is_none());
        assert_eq!(s.source, Source::Filters);
        assert!(s.set_mobile(true, false).is_err());
        assert!(!s.policy().mobile);
        s.set_mobile(true, true).unwrap();
        s.save(d).unwrap();
        let mut s = Settings::load(d).unwrap();
        assert!(s.policy().mobile);
        s.set_mobile(false, false).unwrap();
        s.save(d).unwrap();
        assert!(!Settings::load(d).unwrap().policy().mobile);
    }
    #[test]
    fn neutrino_is_default_and_explicit_sources_survive_restart() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let mut settings = Settings::load(dir).unwrap();
        assert_eq!(settings.source, Source::Filters);
        assert!(settings.accumulator.is_none());
        for source in [
            Source::Blocks,
            Source::Accumulator,
            Source::Electrum,
            Source::BlockApi,
            Source::Filters,
        ] {
            settings.source = source;
            settings.save(dir).unwrap();
            assert_eq!(Settings::load(dir).unwrap().source, source);
        }
        for (wire, source) in [
            ("blocks", Source::Blocks),
            ("filters", Source::Filters),
            ("accumulator", Source::Accumulator),
        ] {
            let legacy: Settings =
                serde_json::from_value(serde_json::json!({"source": wire})).unwrap();
            assert_eq!(legacy.source, source);
        }
        assert!(serde_json::from_str::<Settings>(r#"{"source":"unknown"}"#).is_err());
    }
    #[test]
    fn counters_handle_midnight_reboot_switch_and_unknowns() {
        let mut t = Traffic::default();
        let mut p = Point {
            rx: 100,
            tx: 50,
            boot: 1,
            date: 20260131,
            link: 1,
        };
        t.observe(p, true);
        p.rx += 100;
        p.tx += 10;
        t.observe(p, false);
        assert_eq!(t.session.wifi.total(), 110);
        p.link = 3;
        p.rx += 10;
        t.observe(p, false);
        assert_eq!(t.lifetime.unknown.total(), 10);
        p.rx += 15;
        p.tx += 5;
        p.date = 20260201;
        t.observe(p, false);
        assert_eq!(t.day.mobile.total(), 20);
        assert_eq!(t.month.total().total(), 20);
        p.boot += 1;
        p.rx = 1;
        p.tx = 1;
        t.observe(p, true);
        assert_eq!(t.lifetime.total().total(), 140);
        assert_eq!(t.session.total().total(), 0);
        assert_eq!(t.interruptions, 1);
        p.rx = -1;
        t.observe(p, false);
        assert!(t.unavailable);
    }
}
