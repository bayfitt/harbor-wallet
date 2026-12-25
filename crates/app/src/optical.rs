//! Camera input is tied to the initiating screen. Decoding can only
//! populate a payment draft or return a packet to the existing review flow.
use crate::{model::*, pages::heading};
use airgap::{Deck, Format, Kind, Payload, Reader};
use wallet_view::{Icon as I, Mode, Page};

#[derive(Default)]
pub(crate) struct Optical {
    pub(crate) scan: Option<(Screen, Reader)>,
    deck: Option<(Screen, Deck)>,
    speed: usize,
    pub(crate) invitation_pin: Option<String>,
}

impl Controller {
    pub(crate) fn scan(&mut self, kind: Kind) -> Effect {
        self.optical.scan = Some((self.screen, Reader::new(kind)));
        Effect::Scan { seen: 0 }
    }
    pub fn frame_scanned(&mut self, data: &[u8]) -> Effect {
        let result = self.receive_frame(data);
        if result.is_err() {
            self.optical.scan = None;
        }
        self.finish(result)
    }
    fn receive_frame(&mut self, data: &[u8]) -> Result<Effect> {
        let Some((origin, reader)) = self.optical.scan.as_mut() else {
            return Ok(Effect::None);
        };
        if self.screen != *origin {
            self.optical.scan = None;
            return Ok(Effect::None);
        }
        let Some(payload) = reader.receive(data)? else {
            return Ok(Effect::Scan {
                seen: reader.frames_seen(),
            });
        };
        self.optical.scan = None;
        match (self.screen, payload) {
            (Screen::Locked, Payload::WalletPassword(password)) => {
                self.pending = Some(Prompt::Unlock);
                Ok(self.answer(password.as_str()))
            }
            (Screen::Towers, Payload::Invitation(invite)) => self.preview_invite(&invite),
            (Screen::PrivateRoute, Payload::PrivateRoute(card)) => self.preview_route(&card),
            (Screen::SharedHome, Payload::Multisig(policy))
                if self.session()?.book().shared.is_none() =>
            {
                self.verify_policy(policy);
                Ok(Effect::None)
            }
            (Screen::SharedKeys, Payload::Cosigner(public)) => {
                self.shared_input(Prompt::ShareMember, &public)
            }
            (Screen::Restore, Payload::Account(account)) if self.wallet.is_none() => {
                let descriptor = account.active_wpkh_descriptor().map_err(|_| {
                    Invalid("This account needs an explicit BIP84 public key and origin.")
                })?;
                self.watch_input(&descriptor)
            }
            (Screen::Restore, Payload::Descriptor(s)) if self.wallet.is_none() => {
                self.watch_input(&s)
            }
            (Screen::Send, Payload::Payment(r)) => {
                self.session()?;
                self.transfer.destination = r.address;
                self.transfer.amount = r.sats.unwrap_or(0);
                self.transfer.reviewed = None;
                self.transfer.draft = None;
                self.message = "Check the recipient and amount before continuing.".into();
                Ok(Effect::None)
            }
            (Screen::Send | Screen::Review, Payload::Psbt(packet)) => self.import_psbt(&packet),
            (Screen::SharedHome | Screen::SharedReview, Payload::Psbt(packet)) => {
                self.shared_import(&packet)?;
                Ok(Effect::None)
            }
            _ => Err(Invalid("QR type does not match this screen.")),
        }
    }
    pub(crate) fn optical_open(&mut self, format: Format) -> Result<Effect> {
        self.session()?;
        let data = match self.screen {
            Screen::Review => self.draft()?.serialize()?,
            Screen::SharedReview => self.shared_packet()?.serialize()?,
            _ => return Err(Invalid("Review a PSBT first.")),
        };
        Ok(self.show_deck(Deck::new(&data, format)?))
    }
    pub(crate) fn show_deck(&mut self, deck: Deck) -> Effect {
        self.optical.deck = Some((self.screen, deck));
        self.go(Screen::QrExport);
        Effect::None
    }
    pub(crate) fn optical_return(&self) -> Screen {
        self.optical
            .deck
            .as_ref()
            .map_or(Screen::Home, |(origin, _)| *origin)
    }
    pub(crate) fn optical_page(&self) -> Result<Page> {
        let (_, deck) = self
            .optical
            .deck
            .as_ref()
            .ok_or(Invalid("Open a QR exchange first."))?;
        let (shown, total) = deck.progress();
        let mut p = heading(match (deck.kind, deck.format) {
            (Kind::WalletPassword, _) => "Wallet unlock credential",
            (Kind::Invitation, _) => "Private invitation",
            (Kind::Multisig, Format::Ur) => "Multisig · BC-UR",
            (Kind::Multisig, Format::Bbqr) => "Multisig · BBQr",
            (Kind::Cosigner, _) => "Cosigner · BC-UR",
            (_, Format::Ur) => "PSBT · BC-UR",
            (_, Format::Bbqr) => "PSBT · BBQr",
        });
        p.mode = Mode::Receive;
        p.intro=match deck.kind{
            Kind::WalletPassword=>"Wallet password input only. Anyone who records the QR can use this password to unlock the wallet.",
            Kind::Invitation=>"Show only to the intended friend. Anyone who records these frames could claim this account.",
            Kind::Multisig=>"Public wallet setup. Compare the threshold, fingerprints and first address on every device.",
            Kind::Cosigner=>"Share this public key only with cosigners. It reveals addresses, never a signing secret.",
            _=>"Compare every output and the fee on the signing device before approving.",
        }.into();
        p.qr = Some(deck.frame().into());
        p.caption = format!("Frame {shown} of {total}");
        if deck.kind == Kind::Invitation
            && let Some(pin) = &self.optical.invitation_pin
        {
            p.value = format!("Compare with the other phone\n{pin}");
        }
        if total > 1 {
            p.primary = if deck.playing {
                "Pause animation"
            } else {
                "Play animation"
            }
            .into();
            p.row(
                213,
                I::Scan,
                "Animation speed",
                "Tap to change",
                ["Normal", "Slow", "Fast"][self.optical.speed],
                0,
            );
            p.row(211, I::Back, "Previous frame", "Pause and step back", "", 0);
            p.row(212, I::Send, "Next frame", "Pause and step forward", "", 0);
        }
        p.secondary = if deck.kind == Kind::Psbt {
            "Back to review"
        } else {
            "Back"
        }
        .into();
        Ok(p)
    }
    pub(crate) fn optical_action(&mut self, id: i32) -> Result<Effect> {
        let (back, deck) = self
            .optical
            .deck
            .as_mut()
            .ok_or(Invalid("No active QR exchange."))?;
        match id {
            3 => deck.playing = !deck.playing,
            4 => {
                let next = *back;
                self.go(next);
            }
            213 => self.optical.speed = (self.optical.speed + 1) % 3,
            211 | 212 => {
                deck.playing = false;
                deck.advance(id == 211);
            }
            _ => (),
        }
        Ok(Effect::None)
    }
    pub fn frame_interval_ms(&self) -> i64 {
        [360, 700, 200][self.optical.speed]
    }
    pub(crate) fn private_qr(&self) -> bool {
        self.optical
            .deck
            .as_ref()
            .is_some_and(|(_, d)| d.kind == Kind::Invitation)
    }
    pub fn is_playing(&self) -> bool {
        self.screen == Screen::QrExport
            && self.optical.deck.as_ref().is_some_and(|(_, d)| d.playing)
    }
    pub fn next_frame(&mut self) -> bool {
        if self.is_playing()
            && let Some((_, deck)) = self.optical.deck.as_mut()
        {
            deck.advance(false);
            return true;
        }
        false
    }
}

pub(crate) fn policy_rows(p: &mut Page) {
    p.row(
        208,
        I::Scan,
        "Animate wallet setup",
        "BC-UR · Public multisig policy",
        "",
        0,
    );
    p.row(
        209,
        I::Scan,
        "Show descriptor QR",
        "BBQr · Both receive and change",
        "",
        0,
    );
}

pub(crate) fn exchange_rows(p: &mut Page) {
    p.row(
        204,
        I::Scan,
        "Display BC-UR",
        "Animated crypto-psbt for a hardware signer",
        "",
        0,
    );
    p.row(205, I::Scan, "Display BBQr", "Base32 PSBT frames", "", 0);
    p.row(
        203,
        I::Card,
        "Scan signed PSBT",
        "Return to review after scanning",
        "",
        0,
    );
}
