use crate::model::{Controller, Invalid, Result, Screen};
use sync_engine::{Status, time};
use wallet_view::{Icon as I, Mode, Page};

pub(crate) fn format_sats(n: u64) -> String {
    let decimal = n.to_string();
    let mut out = String::with_capacity(decimal.len() + 8);
    for (i, d) in decimal.chars().enumerate() {
        if i != 0 && (decimal.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out.push_str(" sats");
    out
}
pub(crate) fn short(s: &str) -> String {
    if s.len() > 20 && s.is_ascii() {
        format!("{}…{}", &s[..9], &s[s.len() - 7..])
    } else {
        s.to_string()
    }
}
pub(crate) fn heading(title: &str) -> Page {
    Page {
        heading: title.into(),
        back: true,
        unlocked: true,
        ..Page::default()
    }
}
pub(crate) fn paginate(page: &mut Page, n: usize, len: usize) {
    if n > 0 {
        page.row(91, I::Back, "Previous page", "", "", 0)
    }
    if (n + 1) * 20 < len {
        page.row(90, I::Next, "Next page", "", "", 0)
    }
}
impl Controller {
    pub(crate) fn render(&self) -> Result<Page> {
        use Screen::*;
        if self.wallet.is_none() {
            return Ok(match self.screen {
                Welcome => {
                    if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
                        let mut page = Page {
                            mode: Mode::Welcome,
                            heading: "Mainnet · Hardware only".into(),
                            intro: "Use a separate hardware signer. Harbor stores only the public account and cannot sign a Mainnet payment.".into(),
                            ..Default::default()
                        };
                        page.row(
                            21,
                            I::Restore,
                            "Import a watch-only wallet",
                            "Encrypted public backup or signer descriptor",
                            "",
                            0,
                        );
                        page.row(
                            22,
                            I::Card,
                            "Use a hardware signer",
                            "Scan or import its mainnet account key",
                            "",
                            0,
                        );
                        page
                    } else {
                        Page::welcome()
                    }
                }
                ElectrumSeed=>Page{heading:"Electrum seed".into(),back:true,intro:"Create a native Electrum SegWit recovery phrase. It uses Electrum’s seed version and key paths. No server connection is needed.".into(),
                    banner:"Record Electrum SegWit with your written backup. Do not restore these words as BIP39. Use a dedicated seed only.".into(),
                    primary:"Generate Electrum seed".into(),secondary:"Restore Electrum seed".into(),..Default::default()},
                MultisigIntro=>Page{heading:"Multisig wallet".into(),back:true,
                    intro:"Set up one local signer, then add independent public cosigner keys under Settings → Multisig. A payment needs the agreed number of signatures.".into(),
                    banner:"Keep the other recovery phrases off this phone. Back up the full multisig descriptor as well as your own phrase.".into(),
                    primary:"Set up Electrum signer".into(),secondary:"Restore a signer".into(),..Default::default()},
                Restore => {
                    let mut p=Page{heading:if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY{"Import a watch-only wallet"}else{"Restore a wallet"}.into(),back:true,banner:if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY{"This Mainnet profile requires an external signer. Only public descriptors and watch-only backups are accepted."}else{"Use a dedicated wallet only. Never enter a recovery phrase from a funded wallet."}.into(),..Default::default()};
                    if !wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
                        p.row(
                            23,
                            I::Key,
                            "Recovery phrase",
                            "BIP39 with optional passphrase",
                            "",
                            0,
                        );
                        p.row(28,I::Restore,"Electrum seed","Native SegWit with optional seed extension","",0);
                    }
                    p.row(
                        24,
                        I::Lock,
                        if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
                            "Watch-only backup"
                        } else {
                            "Encrypted backup"
                        },
                        if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
                            "Open a backup with public account keys only"
                        } else {
                            "Open a Harbor wallet file"
                        },
                        "",
                        0,
                    );
                    p.row(201,I::Scan,"Scan hardware wallet","Descriptor, account key or crypto-account","",0);
                    p.row(
                        25,
                        I::Card,
                        "Hardware descriptor",
                        "Import a BIP84 descriptor file",
                        "",
                        0,
                    );
                    p
                }
                Password=>{
                    let mut p=Page{mode:Mode::Backup,heading:"Wallet password".into(),back:true,
                        intro:if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY{"Choose a password to encrypt this watch-only wallet profile."}else{"Harbor generated this password on your phone. Save it privately before continuing."}.into(),
                        banner:if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY{"This password unlocks Harbor's public wallet data. It does not replace or unlock your hardware signer."}else{"The QR and text are the same wallet password. Anyone with either can unlock this encrypted wallet. Keep them offline and separate from your recovery phrase."}.into(),
                        secondary:"Choose my own password".into(),..Default::default()};
                    if self.setup.generated && self.pending.is_none(){
                        p.value=self.setup.password.to_string();
                        p.qr=airgap::encode_wallet_password_qr(&self.setup.password).ok();
                        p.primary="I saved it · Confirm".into();
                    }
                    p.row(29,I::Restore,"Generate another password","Uses fresh device randomness","",0);
                    p
                }
                Backup => {
                    let checking = self.pending.is_some();
                    let words: Vec<_> = self
                        .setup
                        .words
                        .split_whitespace()
                        .enumerate()
                        .map(|(i, w)| format!("{}. {w}", i + 1))
                        .collect();
                    let value = if checking {
                        String::new()
                    } else {
                        words
                            .chunks(2)
                            .map(|pair| pair.join("      "))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    Page{mode:Mode::Backup,heading:if self.setup.electrum{"Electrum SegWit words"}else{"BIP39 recovery phrase"}.into(),intro:"Write these words down in order and keep them offline. Anyone with a copy can spend these coins.".into(),back:true,
                        value,banner:"Do not photograph these words or reuse them in another wallet.".into(),primary:"Check my backup".into(),primary_icon:Some(I::Check),..Default::default()}
                }
                _ => {
                    let mut page = Page {
                        mode: Mode::Welcome,
                        heading: "Welcome back".into(),
                        intro: format!("Your {} wallet is locked.", harbor_net::LABEL),
                        primary: "Unlock wallet".into(),
                        secondary: if self.bio {
                            "Biometric or device credential".into()
                        } else {
                            String::new()
                        },
                        secondary_icon: Some(I::Scan),
                        primary_icon: Some(I::Lock),
                        ..Default::default()
                    };
                    page.row(
                        5,
                        I::Scan,
                        "Scan password QR",
                        "Use the generated 128-bit wallet password",
                        "",
                        0,
                    );
                    page
                }
            });
        }
        let session = self.session()?;
        let book = session.book();
        Ok(match self.screen {
            Home => {
                let current = book.current(time());
                let origin = if let Some(point) = &book.trust {
                    format!("Trusted through {}", point.base.height)
                } else if book.at.height == 0 {
                    "Not synced".into()
                } else if !current {
                    format!("Last scan {}", book.at.height)
                } else {
                    format!("Block {}", book.at.height)
                };
                let source = match book.source {
                    wallet_state::Source::Blocks => "Blocks only",
                    wallet_state::Source::Filters => "Neutrino",
                    wallet_state::Source::Electrum => "Electrum",
                    wallet_state::Source::Accumulator => "Utreexo",
                    wallet_state::Source::BlockApi => "Block API",
                };
                let mut p = Page {
                    mode: Mode::Home,
                    unlocked: true,
                    tab: Some(0),
                    value: self.money(book.balance()?),
                    caption: format!("{source} · {origin}"),
                    section: "Wallet activity".into(),
                    ..Default::default()
                };
                if book.at.height != 0 && !current {
                    p.banner="Last known balance. Finish syncing to check for missing payments and spends.".into()
                }
                if let Some(base) = &book.trust {
                    p.banner = format!(
                        "Trusted history through block {}. Later blocks are checked from that base.",
                        base.base.height
                    );
                }
                if !book.local {
                    p.intro = "Hardware or watch-only account".into();
                }
                let note = if self.running()
                    || (self.status.error && self.status.updated > book.last_sync)
                {
                    self.status.stage.clone()
                } else if !self.prefs.online {
                    "Offline · Tap to choose your connection".into()
                } else {
                    format!(
                        "{} · {}",
                        if self.prefs.policy().mobile {
                            "Mobile enabled"
                        } else {
                            "Wi-Fi only"
                        },
                        if self.prefs.overnight {
                            "Overnight"
                        } else {
                            "Manual"
                        }
                    )
                };
                p.row(
                    35,
                    I::Wifi,
                    if self.running() {
                        "Stop sync"
                    } else {
                        "Sync now"
                    },
                    note,
                    "",
                    0,
                );
                if book.shared.is_some() {
                    p.row(
                        139,
                        I::People,
                        "Multisig",
                        "Shared balance",
                        self.money(book.shared_balance()?),
                        0,
                    );
                }
                p.row(
                    250,
                    I::People,
                    "Private payments",
                    "BIP352 Silent Payments · BIP47 contacts",
                    "",
                    0,
                );
                p.row(
                    36,
                    I::Block,
                    book.source.name(),
                    if matches!(
                        book.source,
                        wallet_state::Source::Blocks | wallet_state::Source::Filters
                    ) {
                        "No transaction relay"
                    } else {
                        "View connection and privacy"
                    },
                    "",
                    0,
                );
                if book.activity.is_empty() {
                    p.row(
                        0,
                        I::Info,
                        "No transactions yet",
                        harbor_net::scoped!("Receive ", " coins using a new address."),
                        "",
                        0,
                    );
                }
                for (i, tx) in book
                    .activity
                    .iter()
                    .rev()
                    .enumerate()
                    .skip(self.page_number * 20)
                    .take(20)
                {
                    let positive = tx.credit >= tx.debit;
                    p.row(
                        1000 + i as i32,
                        if positive { I::Receive } else { I::Send },
                        if positive { "Received" } else { "Sent" },
                        format!("Block {}", tx.height),
                        format!(
                            "{}{}",
                            if positive { "+" } else { "−" },
                            self.money(tx.credit.abs_diff(tx.debit))
                        ),
                        if positive { 1 } else { 0 },
                    );
                }
                paginate(&mut p, self.page_number, book.activity.len());
                p
            }
            Detail => {
                let tx = book
                    .activity
                    .iter()
                    .find(|tx| tx.txid == self.txid)
                    .ok_or(Invalid("No matching wallet transaction."))?;
                let mut p = heading("Transaction");
                p.value = tx.txid.clone();
                p.row(
                    0,
                    I::Block,
                    "Included at height",
                    "",
                    tx.height.to_string(),
                    0,
                );
                p.row(
                    0,
                    I::Receive,
                    "Wallet outputs",
                    "",
                    self.money(tx.credit),
                    0,
                );
                p.row(0, I::Send, "Wallet inputs", "", self.money(tx.debit), 0);
                p.primary = "Copy transaction ID".into();
                p.primary_icon = Some(I::Copy);
                if self.prefs.mempool.is_some() {
                    p.secondary = "Ask external provider".into();
                }
                p
            }
            Receive => {
                let address = book.address(session.account())?;
                let mut p = Page {
                    mode: Mode::Receive,
                    unlocked: true,
                    tab: Some(1),
                    heading: "Receive".into(),
                    value: address.clone(),
                    qr: Some(address),
                    primary: "Copy address".into(),
                    primary_icon: Some(I::Copy),
                    secondary: "New address".into(),
                    caption: if book.local {
                        format!(
                            "{} · Receive address #{}",
                            harbor_net::BADGE,
                            book.receive + 1
                        )
                    } else {
                        "Verify this address on your hardware signer before use.".into()
                    },
                    ..Default::default()
                };
                p.row(
                    39,
                    I::Eye,
                    "Address list",
                    "Review previous receive addresses",
                    "",
                    0,
                );
                p
            }
            Contacts => {
                let mut p = heading("Receive addresses");
                p.intro = "Tap an address to copy it. Avoid reusing addresses.".into();
                for i in (0..=book.receive)
                    .rev()
                    .skip(self.page_number * 20)
                    .take(20)
                {
                    p.row(
                        1000 + i as i32,
                        I::Receive,
                        format!("Address #{}", i + 1),
                        session.account().address(0, i)?,
                        "",
                        0,
                    );
                }
                paginate(&mut p, self.page_number, book.receive as usize + 1);
                p
            }
            Send | Review | Signed | Coins | Coin | Release | Raw | Publish => {
                self.transfer_page()?
            }
            SharedHome | SharedKeys | SharedConfirm | SharedReceive | SharedPay | SharedReview => {
                self.shared_page()?
            }
            QrExport => self.optical_page()?,
            PeerData => self.peer_data_page()?,
            PersonalBitcoin => self.personal_route_page()?,
            Friends | FriendEdit => self.friends_page()?,
            PrivateRoute => self.route_page()?,
            PrivateHome => self.private_page()?,
            Towers | TowerReview | TowerInfo | TowerIntent | TowerApproval | VaultReview => {
                self.tower_page()?
            }
            Fiat => self.fiat_page(),
            _ => self.settings_page()?,
        })
    }
    pub fn changed(&mut self) -> bool {
        let new = Status::load(&self.root).unwrap_or_default();
        let change = new != self.status;
        if change || self.screen == Screen::Usage {
            self.foreground();
            true
        } else {
            false
        }
    }
}
