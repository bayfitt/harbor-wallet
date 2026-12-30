use crate::{
    model::{Controller, Effect, Import, Invalid, Prompt, Result, Screen},
    pages::heading,
};
use sync_engine::{self as engine, time};
use transport::{Endpoint, mempool};
use wallet_state::{
    Source, files,
    settings::{Count, Split},
};
use wallet_view::{Icon as I, Mode, Page};
use zeroize::Zeroizing;
fn on(active: bool) -> &'static str {
    if active { "On" } else { "Off" }
}
fn bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1 << 20 {
        format!("{:.1} KiB", n as f64 / 1024.)
    } else if n < 1 << 30 {
        format!("{:.1} MiB", n as f64 / 1_048_576.)
    } else {
        format!("{:.2} GiB", n as f64 / 1_073_741_824.)
    }
}
fn count(c: Count) -> String {
    format!("{} down · {} up", bytes(c.down), bytes(c.up))
}
fn breakdown(p: &mut Page, name: &str, t: &Split) {
    p.row(
        0,
        I::Wifi,
        name,
        format!(
            "Wi-Fi {}\nMobile {}\nUnclassified {}",
            count(t.wifi),
            count(t.mobile),
            count(t.unknown)
        ),
        bytes(t.total().total()),
        0,
    );
}
fn text(endpoint: &Option<String>) -> &str {
    endpoint.as_deref().unwrap_or("Not configured")
}
fn account_derivation_path(electrum_seed: bool, account_index: u32) -> String {
    if electrum_seed {
        "m/0'".to_owned()
    } else {
        format!("m/84'/{}'/{account_index}'", harbor_net::COIN_TYPE)
    }
}
fn tradeoff(source: Source) -> &'static str {
    match source {
        Source::Blocks => {
            "Get witness blocks directly from a Bitcoin peer. No mempool, transaction announcements or relay. High bandwidth. An initial sync can take many nights."
        }
        Source::Electrum => {
            "Fast and light. Your selected server can link scripts and omit transactions. Harbor checks block headers and inclusion proofs locally."
        }
        Source::Filters => {
            "Default · BIP157/158. Compare two peers’ compact filter headers and match addresses on this phone. A third peer sees matching block requests. Colluding peers can hide payments. Only matching blocks are fetched."
        }
        Source::BlockApi => {
            "Download full blocks through a block API. The provider learns the requested block heights. No wallet addresses are sent."
        }
        Source::Accumulator => {
            "Experimental · Small disk footprint, high data use. Check every block and proofs for older inputs locally. Requires a Harbor proof archive. A trusted starting point skips earlier history."
        }
    }
}
impl Controller {
    pub(crate) fn settings_page(&self) -> Result<Page> {
        use Screen::*;
        let c = &self.prefs;
        let s = self.session()?;
        let book = s.book();
        Ok(match self.screen {
            Settings => {
                let mut p = Page {
                    tab: Some(4),
                    heading: "Settings".into(),
                    unlocked: true,
                    ..Default::default()
                };
                p.row(
                    60,
                    I::Key,
                    "Account and backup",
                    if book.local {
                        "Encrypted phone signer"
                    } else {
                        "Hardware or watch-only"
                    },
                    s.account_id(),
                    0,
                );
                p.row(
                    139,
                    I::People,
                    "Multisig",
                    if book.shared.is_some() {
                        "Shared receive addresses and PSBTs"
                    } else {
                        "Add cosigners or restore a shared policy"
                    },
                    "",
                    0,
                );
                p.row(
                    180,
                    I::Tower,
                    "Watchtowers",
                    "Join a recovery or clawback service",
                    if book.towers.is_empty() {
                        String::new()
                    } else {
                        book.towers.len().to_string()
                    },
                    0,
                );
                p.row(
                    61,
                    I::Wifi,
                    "Network and privacy",
                    c.source.name(),
                    if c.online { "Online" } else { "Offline" },
                    0,
                );
                p.row(
                    62,
                    I::Block,
                    "Trusted bootstrap",
                    if let Some(base) = &book.trust {
                        format!("Trusted through block {}", base.base.height)
                    } else {
                        "Start from a signed checkpoint".into()
                    },
                    "",
                    if book.trust.is_some() { 2 } else { 0 },
                );
                p.row(
                    63,
                    I::Settings,
                    "Data usage",
                    "App traffic including Tor",
                    bytes(self.traffic.lifetime.total().total()),
                    0,
                );
                p.row(
                    crate::fiat_view::OPEN,
                    I::Coins,
                    "Fiat display",
                    "Show estimates alongside bitcoin amounts",
                    if self.fiat.preferences.enabled {
                        self.fiat.preferences.currency.code()
                    } else {
                        "Off"
                    },
                    0,
                );
                p.row(2, I::Lock, "Lock wallet", "Clear this session", "", 0);
                p.caption = format!(
                    "Harbor 1.0 · {} · On-chain Bitcoin wallet. Never store savings here.",
                    harbor_net::LABEL
                );
                p
            }
            RevealWarning => {
                let mut p = heading("Show recovery phrase?");
                p.mode = Mode::Warning;
                p.intro="Find a private place. Anyone who sees these words may be able to spend your coins.".into();
                p.banner="Do not photograph the screen or share these words with anyone. Harbor will lock after 30 seconds.".into();
                p.primary = "Verify password".into();
                p
            }
            Reveal => {
                let mut p = heading(if s.electrum_seed() {
                    "Electrum SegWit words"
                } else {
                    "BIP39 recovery phrase"
                });
                p.mode = Mode::Backup;
                p.value = self
                    .setup
                    .words
                    .split_whitespace()
                    .enumerate()
                    .map(|(i, w)| format!("{}. {w}", i + 1))
                    .collect::<Vec<_>>()
                    .join("\n");
                p.caption = if self.setup.extended {
                    "A separate seed passphrase is also required to restore this account.".into()
                } else {
                    "No extra seed passphrase was used.".into()
                };
                p.primary = "Hide phrase".into();
                p
            }
            Account => {
                let mut p = heading("Account and backup");
                p.row(
                    69,
                    I::Scan,
                    "Biometric or phone credential",
                    if self.bio_full {
                        "Per-use access to wallet-password actions, including signing and recovery words"
                    } else if self.bio {
                        "Legacy view-only unlock · Enter password to upgrade"
                    } else {
                        "Can sign and reveal recovery words · Android 11+ supports phone credential"
                    },
                    on(self.bio),
                    0,
                );
                if book.local {
                    p.row(
                        68,
                        I::Eye,
                        "Show recovery phrase",
                        "Requires your wallet password",
                        "",
                        2,
                    );
                }
                p.intro = if book.local {
                    if s.electrum_seed() {
                        "Phone signer · Electrum SegWit"
                    } else {
                        "Phone signer · BIP84"
                    }
                    .into()
                } else {
                    if s.electrum_seed() {
                        "External signer · Electrum SegWit"
                    } else {
                        "External signer · BIP84"
                    }
                    .into()
                };
                p.value = format!(
                    "Account {}\n{}",
                    s.account_id(),
                    account_derivation_path(
                        s.electrum_seed(),
                        s.account().account_index().unwrap_or_default(),
                    )
                );
                p.row(
                    64,
                    I::Lock,
                    "Save encrypted backup",
                    "Includes account, labels and wallet history",
                    "",
                    0,
                );
                p.row(
                    65,
                    I::Folder,
                    "Export descriptors",
                    "Receive and change · No private keys",
                    "",
                    0,
                );
                p.row(
                    66,
                    I::Copy,
                    "Copy receive descriptor",
                    "Reveals wallet history to the recipient",
                    "",
                    2,
                );
                p.row(
                    67,
                    I::Block,
                    "Birthday height",
                    "Backup and recovery metadata",
                    book.birthday.to_string(),
                    0,
                );
                p.banner="Keep backups offline. A public descriptor can reveal your past and future payments. Never share an encrypted backup or recovery phrase with a server.".into();
                p
            }
            Network => {
                let mut p = heading("Network and privacy");
                p.intro =
                    "Tor separates network roles. Only paired towers can try a private VPN first."
                        .into();
                if cfg!(feature = "unified-android") {
                    p.row(
                        77,
                        I::Block,
                        "Bitcoin network",
                        harbor_net::LABEL,
                        "Choose",
                        0,
                    );
                }
                p.row(
                    70,
                    I::Wifi,
                    "Network access",
                    "Switch off to stop all wallet connections",
                    on(c.online),
                    0,
                );
                p.row(71, I::Block, "Sync source", c.source.name(), "", 0);
                p.row(
                    72,
                    I::Restore,
                    "Overnight sync",
                    "Charging · 10 pm to 7 am · Local time",
                    on(c.overnight),
                    0,
                );
                p.row(
                    73,
                    I::Wifi,
                    "Mobile data",
                    "May incur carrier charges",
                    on(c.policy().mobile),
                    if c.policy().mobile { 2 } else { 0 },
                );
                p.row(
                    74,
                    I::Wifi,
                    "Metered Wi-Fi",
                    "Allow networks marked as metered",
                    on(c.metered_wifi),
                    0,
                );
                p.row(
                    75,
                    I::Info,
                    "External mempool",
                    "Aggregate fees or a one-time ID check",
                    on(c.mempool.is_some()),
                    0,
                );
                p.row(
                    76,
                    I::Send,
                    "Separate broadcaster",
                    text(&c.broadcast),
                    "",
                    0,
                );
                p.row(
                    63,
                    I::Settings,
                    "Data usage",
                    "View download and upload totals",
                    "",
                    0,
                );
                p.primary = if self.running() {
                    "Stop network task"
                } else {
                    "Sync now"
                }
                .into();
                if !self.status.stage.is_empty() {
                    p.caption = self.status.stage.clone();
                }
                p
            }
            Overnight => {
                let mut p = heading("Overnight sync");
                p.intro="Android can schedule sync when the phone is charging between 10 pm and 7 am. Battery, storage, heat and Doze restrictions can delay or stop a run.".into();
                p.banner="For locked scans, Harbor keeps a list of public payment scripts and hashed outpoints in app-private storage. This can expose activity to someone who controls the phone. Scan results are encrypted for the wallet.".into();
                p.caption="Unmetered Wi-Fi is the default. Your mobile data and metered Wi-Fi settings apply to scheduled sync.".into();
                p.primary = "Enable overnight sync".into();
                p
            }
            Mobile => {
                let mut p = heading("Use mobile data?");
                p.mode = Mode::Warning;
                p.intro =
                    "Large downloads can exhaust a data plan and cause roaming charges.".into();
                p.value="A full sync can transfer many gigabytes. Pruning saves disk space. You still download each block.".into();
                p.banner="If enabled, mobile data stays on until you turn it off. This includes manual tasks, Tor traffic and overnight sync.".into();
                p.primary = "Ignore warning and enable".into();
                p.secondary = "Keep Wi-Fi only".into();
                p
            }
            Usage => {
                let t = &self.traffic;
                let mut p = heading("Data usage");
                p.value = format!("{} total", bytes(t.lifetime.total().total()));
                p.caption = count(t.lifetime.total());
                breakdown(&mut p, "Last session", &t.session);
                breakdown(&mut p, "Today", &t.day);
                breakdown(&mut p, "This month", &t.month);
                breakdown(&mut p, "Since setup", &t.lifetime);
                p.row(0, I::Info, "Socket data", count(t.payload), "", 0);
                p.intro="Android app counters include Tor setup, retries and network overhead. A carrier may count differently. Unclassified traffic includes gaps and network changes.".into();
                if t.unavailable || t.interruptions != 0 {
                    p.banner="Android reset or withheld traffic counters. Some intervals may be missing.".into();
                }
                p
            }
            Backend => {
                let mut p = heading("Sync source");
                p.intro = tradeoff(c.source).into();
                for (id, kind) in [
                    (81, Source::Filters),
                    (190, Source::Accumulator),
                    (80, Source::Blocks),
                    (82, Source::Electrum),
                    (83, Source::BlockApi),
                ] {
                    let active = kind == c.source;
                    p.row(
                        id,
                        if active { I::Check } else { I::Block },
                        kind.name(),
                        if active {
                            "Selected"
                        } else {
                            "Review trade-offs"
                        },
                        "",
                        u8::from(active) as i32,
                    );
                }
                match c.source {
                    Source::Blocks | Source::Filters => {
                        if c.source == Source::Filters && engine::DISCOVERY_AVAILABLE {
                            p.row(
                                192,
                                I::Wifi,
                                "Find peers over Tor",
                                if c.discover_filters {
                                    "On · Two filter peers and a separate block peer"
                                } else {
                                    "Off · Tap to use Bitcoin DNS seeds through Tor"
                                },
                                "",
                                i32::from(c.discover_filters),
                            );
                        }
                        if c.source == Source::Blocks || !c.discover_filters {
                            p.row(
                                84,
                                I::Wifi,
                                harbor_net::scoped!("", " block peer"),
                                text(&c.block_peer),
                                "",
                                0,
                            );
                            if c.source == Source::Filters {
                                p.row(85, I::Wifi, "Filter peer A", text(&c.filter_peer), "", 0);
                                p.row(86, I::Wifi, "Filter peer B", text(&c.filter_check), "", 0);
                            }
                        } else {
                            p.caption = "Automatic discovery sets aside your saved peers. Seeds and peers can omit data or collude. Harbor checks the selected chain and compares both filter sources.".into();
                        }
                    }
                    Source::Electrum => {
                        p.row(87, I::Wifi, "Electrum endpoint", text(&c.electrum), "", 0)
                    }
                    Source::BlockApi => {
                        p.row(88, I::Wifi, "Block download API", text(&c.block_api), "", 0)
                    }
                    Source::Accumulator => {
                        p.row(
                            84,
                            I::Wifi,
                            harbor_net::scoped!("", " block peer"),
                            text(&c.block_peer),
                            "",
                            0,
                        );
                        p.row(
                            191,
                            I::Tower,
                            "Harbor proof archive",
                            text(&c.accumulator),
                            "",
                            0,
                        );
                    }
                }
                if c.source == Source::Blocks {
                    p.row(
                        194,
                        I::Wifi,
                        "Personal Bitcoin peer",
                        if s.personal_profile().is_some() {
                            "Configured · manual scan only · no fallback"
                        } else {
                            "Direct IPv4, WireGuard, or I2P · manual scan only"
                        },
                        "",
                        0,
                    );
                }
                p.row(
                    89,
                    I::Restore,
                    "Reset scan progress",
                    "Forget trusted base and rescan from genesis",
                    "",
                    2,
                );
                p.primary = "Sync now".into();
                p
            }
            Switch => {
                let next = self.proposed.ok_or(Invalid("Choose a sync source."))?;
                let mut p = heading(next.name());
                p.intro = tradeoff(next).into();
                p.banner="This clears the last scan and any trusted checkpoint. Your keys, labels, reservations and frozen-coin choices are kept. The wallet must rescan before spending.".into();
                p.primary = "Reset scan and continue".into();
                p
            }
            Provider => {
                let mut p = heading("External mempool");
                p.intro="Ask a selected provider for fee estimates and mempool size. This does not enable transaction relay or put a mempool on this phone.".into();
                p.row(100, I::Wifi, "Provider", text(&c.mempool), "", 0);
                if c.mempool.is_none() && !mempool::PUBLIC_API_AVAILABLE {
                    p.banner =
                        "Regtest needs a private provider. No public service is preselected."
                            .into();
                } else if c.mempool.is_none() {
                    p.row(
                        104,
                        I::Shield,
                        "Use mempool.space onion",
                        harbor_net::scoped!("", " API through Tor"),
                        "",
                        0,
                    );
                } else {
                    p.row(
                        101,
                        I::Restore,
                        "Refresh estimates",
                        "Aggregate data only",
                        "",
                        0,
                    );
                    p.row(
                        102,
                        I::Eye,
                        "Check a transaction",
                        "Requires separate confirmation",
                        "",
                        2,
                    );
                    p.row(
                        103,
                        I::Lock,
                        "Disable provider",
                        "Remove this endpoint and cached quote",
                        "",
                        0,
                    );
                }
                if let Some(q) = self.status.market {
                    p.value = format!("{} pending · {} vB", q.count, q.vbytes);
                    p.row(
                        0,
                        I::Info,
                        "Fee estimates",
                        format!(
                            "Fast {}\n30 min {}\n1 hour {}\nUpdated {} min ago",
                            self.money_rate(q.fastest.into()),
                            self.money_rate(q.half_hour.into()),
                            self.money_rate(q.hour.into()),
                            time().saturating_sub(self.status.market_time) / 60
                        ),
                        "",
                        0,
                    );
                    p.caption="Provider estimates are advisory. Your fee rate never changes automatically.".into();
                }
                if let Some(detail) = &self.status.lookup {
                    p.row(0, I::Eye, "Last external report", detail, "", 2);
                }
                p
            }
            Lookup => {
                let mut p = heading("Reveal transaction ID?");
                p.mode = Mode::Warning;
                p.intro = format!(
                    "This one-time request tells {} which transaction you are checking.",
                    text(&c.mempool)
                );
                p.value = self.txid.clone();
                p.banner="The answer is an external claim. It cannot confirm or unlock coins in this wallet.".into();
                p.primary = "Check this transaction".into();
                p
            }
            Checkpoint => {
                let mut p = heading("Trusted bootstrap");
                p.intro="Ask someone you trust for a signed Harbor checkpoint. Verify the full public key in person or by another trusted channel.".into();
                if let Some(t) = &book.trust {
                    p.value = format!("Trusted through {}\n{}", t.base.height, t.base.hash);
                    p.caption = format!("Pinned signer\n{}", t.key);
                    if t.includes_coins {
                        p.row(
                            114,
                            I::Folder,
                            "Import matching UTXO file",
                            "Required for internal block validation",
                            "",
                            0,
                        );
                    }
                }
                p.row(
                    110,
                    I::Key,
                    "Signer public key",
                    if self.checkpoint_key.is_empty() {
                        "Enter or paste the compressed key"
                    } else {
                        &self.checkpoint_key
                    },
                    "",
                    0,
                );
                p.row(
                    111,
                    I::Folder,
                    "Open checkpoint",
                    "Verify signature before accepting",
                    "",
                    0,
                );
                if self.root.join("peer-checkpoint.hbr").is_file() {
                    p.row(
                        115,
                        I::Shield,
                        "Review peer download",
                        "Check the signature with your verified signer key",
                        "",
                        0,
                    );
                }
                p.banner="A signer can omit coins or supply a false history. A header checkpoint alone cannot restore old balances. Use a matching UTXO file or rescan from genesis.".into();
                p
            }
            Trust => {
                let cp = bootstrap::verify(
                    &self.incoming,
                    &bootstrap::parse_public(&self.checkpoint_key)?,
                    time(),
                    None,
                )?;
                let mut p = heading("Trust this checkpoint?");
                p.mode = Mode::Warning;
                p.value = format!("Height {}\n{}", cp.height(), cp.tip());
                p.intro = format!("Verified signature from\n{}", cp.signer());
                p.row(
                    0,
                    I::Block,
                    "UTXO commitment",
                    "",
                    on(cp.commitments().coins.is_some()),
                    0,
                );
                p.row(
                    0,
                    I::Block,
                    "Filter header",
                    "",
                    on(cp.commitments().filter.is_some()),
                    0,
                );
                p.row(
                    0,
                    I::Block,
                    "Accumulator root",
                    "",
                    on(cp.commitments().stump.is_some()),
                    0,
                );
                p.banner=if self.prefs.source == Source::Accumulator {
                    "Trust this history only for a new wallet. An accumulator cannot recover earlier payments. Verify the signer and block hash separately. This replaces your current scan."
                } else {
                    "You are trusting history through this block. This replaces your current scan. Check the signer and block hash separately. Later blocks still require verification."
                }.into();
                p.primary = "Trust this base".into();
                p
            }
            _ => return Err(Invalid("Choose an account or network setting.")),
        })
    }
    fn scheduler(&self) -> Effect {
        Effect::Schedule {
            enabled: self.prefs.online && self.prefs.overnight,
            mobile: self.prefs.policy().mobile || self.prefs.metered_wifi,
        }
    }
    pub(crate) fn start_sync(&mut self) -> Result<Effect> {
        if self.running() {
            return Ok(Effect::Stop {
                enabled: self.prefs.online && self.prefs.overnight,
                mobile: self.prefs.policy().mobile || self.prefs.metered_wifi,
            });
        }
        if !self.prefs.online {
            self.go(Screen::Network);
            self.message = "Enable network access to sync.".into();
            return Ok(Effect::None);
        }
        if !engine::ready(&self.prefs) {
            self.go(Screen::Backend);
            self.message = "Set a peer or provider for this sync source.".into();
            return Ok(Effect::None);
        }
        self.foreground();
        engine::prepare(self.session()?)?;
        self.go(Screen::Home);
        self.message = "Checking network and device conditions…".into();
        Ok(Effect::Run {
            job: "sync".into(),
            data: String::new(),
        })
    }
    fn provider_job(&self, job: &str, data: String) -> Result<Effect> {
        if !self.prefs.online || self.prefs.mempool.is_none() {
            return Err(Invalid("Enable networking and choose a provider."));
        }
        if self.running() {
            return Err(Invalid("Wait for the current network task to finish."));
        }
        Ok(Effect::Run {
            job: job.into(),
            data,
        })
    }
    fn saved(&mut self) -> Result<Effect> {
        self.prefs.save(&self.root)?;
        Ok(self.scheduler())
    }
    fn disable(&mut self) -> Result<Effect> {
        self.prefs.save(&self.root)?;
        if !self.prefs.online || !self.prefs.overnight {
            engine::clear_watch(&self.root)?;
        }
        Ok(Effect::Stop {
            enabled: self.prefs.online && self.prefs.overnight,
            mobile: self.prefs.policy().mobile || self.prefs.metered_wifi,
        })
    }
    pub(crate) fn settings_action(&mut self, id: i32) -> Result<Effect> {
        use Screen::*;
        match (self.screen,id) {
            (Settings,60)=>self.go(Account),
            (Settings,crate::fiat_view::OPEN)=>self.go(Fiat),
            (Settings,180)=>self.go(Towers),
            (Settings,139)=>self.go(SharedHome),
            (Settings,61)=>self.go(Network),
            (Settings,62)=>self.go(Checkpoint),
            (Settings|Network,63)=>self.go(Usage),
            (Account,69)=>{
                if self.bio_full{return Ok(Effect::Biometric{op:"disable".into()})}
                return Ok(self.ask(
                    Prompt::EnrollBiometry,
                    "Enable biometric wallet access",
                    "Enter your wallet password. Harbor stores it only encrypted with Android Keystore and releases it after fresh authentication. This can authorize spending and reveal recovery words. Anyone who can authenticate with your phone can use those actions. Android 11+ supports a strong biometric or the device PIN, pattern, or password; older supported Android requires a strong biometric.",
                    "password",
                    "",
                ))
            }
            (Account,68) if self.session()?.book().local=>self.go(RevealWarning),
            (RevealWarning,3)=>return Ok(self.ask(Prompt::RevealPassword,"Reveal recovery phrase","Enter your wallet password in private.","password","")),
            (Reveal,3)=>self.go(Account),
            (Account,64)=>return Ok(self.save("harbor-testnet4.wallet",self.session()?.encrypted_backup()?)),
            (Account,65)=>{
                let (ext,change)=self.session()?.account().descriptors()?;
                return Ok(self.save("harbor-descriptors.txt",format!("{ext}\n{change}\n").into_bytes()))
            }
            (Account,66)=>return Ok(Effect::Copy{value:self.session()?.book().descriptor.clone()}),
            (Account,67)=>return Ok(self.ask(Prompt::Height,"Wallet birthday","Block at or before the first payment. Local validation still checks all blocks after your selected base.","number",&self.session()?.book().birthday.to_string())),
            (Network,70)=>{
                self.prefs.online = !self.prefs.online;
                if !self.prefs.online{return self.disable()}
                self.refresh_watch()?;return self.saved()
            }
            (Network,77) if cfg!(feature = "unified-android") => {
                if self.running() {
                    return Err(Invalid("Stop the active network task before switching networks."));
                }
                return Ok(Effect::SelectNetwork);
            }
            (Network,71)=>self.go(Backend),
            (Network,72)=>{
                if self.prefs.overnight {self.prefs.overnight=false;return self.disable()}
                self.go(Overnight)
            }
            (Overnight,3)=>{
                if !self.prefs.online || !engine::ready(&self.prefs){return Err(Invalid("Enable network access and configure your sync source first."))}
                engine::prepare(self.session()?)?;
                self.prefs.overnight=true;
                self.go(Network);
                return self.saved()
            }
            (Network,73)=>{
                if self.prefs.policy().mobile{self.prefs.set_mobile(false,false)?;return self.disable()}
                self.go(Mobile)
            }
            (Mobile,3)=>{
                self.prefs.set_mobile(true,true)?;
                self.go(Network);return self.saved()
            }
            (Mobile,4)=>self.go(Network),
            (Network,74)=>{
                self.prefs.metered_wifi = !self.prefs.metered_wifi;
                if !self.prefs.metered_wifi{return self.disable()}
                return self.saved()
            }
            (Network,75)=>self.go(Provider),
            (Network,76)=>return Ok(self.ask(Prompt::Broadcast,"Explicit broadcaster","Use ssl://host:port or tcp://v3.onion:port. Clear to disable.","text",&self.prefs.broadcast.clone().unwrap_or_default())),
            (Network|Backend,3)=>return self.start_sync(),
            (Backend,80..=83)|(Backend,89)|(Backend,190)=>{
                let next=match id{80=>Source::Blocks,81=>Source::Filters,82=>Source::Electrum,83=>Source::BlockApi,190=>Source::Accumulator,_=>self.prefs.source};
                if next!=self.prefs.source || id==89 {self.proposed=Some(next);self.go(Switch)}
            }
            (Backend,194) if self.prefs.source == Source::Blocks => {
                self.go(PersonalBitcoin)
            }
            (Switch,3)=>{
                if self.running(){return Err(Invalid("Stop the active scan before switching."))}
                let source=self.proposed.take().ok_or(Invalid("Select a sync source."))?;
                engine::clear_watch(&self.root)?;
                self.session_mut()?.edit(|b|b.reset(source,None))?;
                self.prefs.source=source; self.prefs.overnight=false;
                self.transfer=crate::model::Transfer{rate:1,..Default::default()};
                self.go(Backend);
                return self.saved()
            }
            (Backend,192) if self.prefs.source==Source::Filters && engine::DISCOVERY_AVAILABLE=>{
                if self.running(){return Err(Invalid("Stop the active scan before changing peers."))}
                self.prefs.discover_filters = !self.prefs.discover_filters;
                if !engine::ready(&self.prefs) && self.prefs.overnight {
                    self.prefs.overnight=false;
                    return self.disable()
                }
                return self.saved()
            }
            (Backend,84..=86) if self.prefs.source!=Source::Filters || !self.prefs.discover_filters=>{
                let (what,current)=match id{84=>(Prompt::Peer,&self.prefs.block_peer),85=>(Prompt::FilterA,&self.prefs.filter_peer),_=>(Prompt::FilterB,&self.prefs.filter_check)};
                return Ok(self.ask(what,harbor_net::scoped!(""," Bitcoin peer"),&format!("DNS name or v3 onion address, port {}. For Neutrino, select two independent filter peers and a third block peer.",harbor_net::PORT),"text",&current.clone().unwrap_or_default()))
            }
            (Backend,87)=>return Ok(self.ask(Prompt::Electrum,harbor_net::scoped!(""," Electrum"),"ssl://host:port or tcp://v3.onion:port. Use a server you trust with wallet history.","text",&self.prefs.electrum.clone().unwrap_or_default())),
            (Backend,191)=>return Ok(self.ask(Prompt::ProofApi,"Harbor proof archive",&format!("Enter your bridge URL ending in {}. Use HTTPS or a v3 onion address. Every proof is checked locally.",harbor_net::PROOF_PATH),"text",&self.prefs.accumulator.clone().unwrap_or_default())),
            (Backend,88)=>return Ok(self.ask(Prompt::BlockApi,harbor_net::scoped!(""," block API"),"Use a mempool.space-compatible API. This choice is separate from external fee estimates.","text",&self.prefs.block_api.clone().unwrap_or_else(||mempool::ONION.into()))),
            (Provider,100)=>return Ok(self.ask(Prompt::Provider,"External mempool provider","Enter a compatible API over HTTPS or a v3 onion. Data is fetched only when requested.","text",&self.prefs.mempool.clone().unwrap_or_else(||if mempool::PUBLIC_API_AVAILABLE {mempool::EXAMPLE.into()}else{String::new()}))),
            (Provider,104) if mempool::PUBLIC_API_AVAILABLE=>{self.prefs.mempool=Some(mempool::ONION.into());return self.saved()}
            (Provider,101)=>return self.provider_job("fees",String::new()),
            (Provider,102)=>return Ok(self.ask(Prompt::Txid,"Transaction ID","Enter the 64-character transaction ID. You will be asked to confirm before sharing.","text","")),
            (Provider,103)=>{
                self.prefs.mempool=None;
                self.status.market=None;self.status.lookup=None;self.status.market_time=0;
                files::save(&self.root.join("progress.json"),&self.status)?;
                return self.disable()
            }
            (Lookup,3)=>{
                let effect=self.provider_job("lookup",self.txid.clone())?;
                self.go(Provider);
                return Ok(effect)
            }
            (Checkpoint,110)=>return Ok(self.ask(Prompt::CheckpointKey,"Trusted signer","Enter the full public key received independently. Never use the same file as your only source of the key.","text","")),
            (Checkpoint,111)=>{
                if self.checkpoint_key.is_empty(){return Err(Invalid("Verify the signer's public key first."))}
                return Ok(self.load(Import::Checkpoint))
            }
            (Checkpoint,114)=>return Ok(self.load(Import::Coins)),
            (Checkpoint,115)=>{
                if self.checkpoint_key.is_empty(){return Err(Invalid("Verify the signer’s public key first."))}
                let raw=wallet_state::files::read(&self.root.join("peer-checkpoint.hbr"),bootstrap::MAX_FILE)?;
                return self.preview_checkpoint(raw)
            }
            (Trust,3)=>{
                if self.running(){return Err(Invalid("Stop syncing before trusting a new base."))}
                engine::clear_watch(&self.root)?;
                let bytes=std::mem::take(&mut self.incoming);
                let signer=self.checkpoint_key.clone();
                self.session_mut()?.pin(&bytes,&signer,time())?;
                self.go(Checkpoint);
                self.message="Trusted base stored. Scan progress reset.".into();
                self.refresh_watch()?;
            }
            _=>()
        }
        Ok(Effect::None)
    }
    pub(crate) fn settings_input(&mut self, p: Prompt, value: &str) -> Result<Effect> {
        use Prompt::*;
        let text = value.trim();
        match p {
            Height => {
                let n = text
                    .parse::<u32>()
                    .map_err(|_| Invalid("Use a block height."))?;
                if n > 10_000_000 {
                    return Err(Invalid("Block height too large."));
                }
                self.session_mut()?.edit(|b| {
                    b.birthday = n;
                    Ok(())
                })?;
                return Ok(Effect::None);
            }
            Peer | FilterA | FilterB => {
                let host = engine::validate_peer(text)?;
                match p {
                    Peer => self.prefs.block_peer = Some(host),
                    FilterA => self.prefs.filter_peer = Some(host),
                    _ => self.prefs.filter_check = Some(host),
                }
            }
            Electrum | Broadcast => {
                if p == Broadcast && text.is_empty() {
                    self.prefs.broadcast = None;
                } else {
                    Endpoint::parse(text).map_err(|_| {
                        Invalid("Expected ssl://host:port or tcp://v3-address.onion:port.")
                    })?;
                    if p == Electrum {
                        self.prefs.electrum = Some(text.into())
                    } else {
                        self.prefs.broadcast = Some(text.into())
                    }
                }
            }
            Provider | BlockApi | ProofApi => {
                mempool::Provider::parse(text).map_err(|_| {
                    Invalid("Invalid provider. Use an HTTPS or onion URL including its API path.")
                })?;
                if p == ProofApi {
                    self.prefs.accumulator = Some(text.into());
                } else if p == Provider {
                    self.prefs.mempool = Some(text.into());
                    self.status.market = None;
                    self.status.lookup = None;
                    files::save(&self.root.join("progress.json"), &self.status)?;
                } else {
                    self.prefs.block_api = Some(text.into())
                }
            }
            Txid => {
                self.txid = chain::Txid::from_display_hex(text)
                    .map_err(|_| Invalid("Invalid transaction ID."))?
                    .to_string();
                self.go(Screen::Lookup);
                return Ok(Effect::None);
            }
            CheckpointKey => {
                self.checkpoint_key = bootstrap::public(&bootstrap::parse_public(text)?);
                return Ok(Effect::None);
            }
            _ => return Err(Invalid("Unexpected network setting.")),
        }
        self.saved()
    }
    pub(crate) fn preview_checkpoint(&mut self, bytes: Vec<u8>) -> Result<Effect> {
        let pinned = bootstrap::parse_public(&self.checkpoint_key)?;
        let tip = &self.session()?.book().at;
        let floor = (tip.height > 0).then_some((tip.height, tip.digest()?));
        bootstrap::verify(&bytes, &pinned, time(), floor)?;
        self.incoming = Zeroizing::new(bytes);
        self.go(Screen::Trust);
        Ok(Effect::None)
    }
}

#[cfg(test)]
mod derivation_path_tests {
    use super::account_derivation_path;

    #[test]
    fn bip84_account_display_uses_the_active_network_coin_type() {
        assert_eq!(
            account_derivation_path(false, 0),
            format!("m/84'/{}'/0'", harbor_net::COIN_TYPE)
        );
        assert_eq!(
            account_derivation_path(false, 1),
            format!("m/84'/{}'/1'", harbor_net::COIN_TYPE)
        );
        assert_eq!(account_derivation_path(true, 1), "m/0'");
    }
}
