use crate::{
    model::{Controller, Effect, Invalid, Prompt, Result},
    pages::{format_sats, heading},
};
use sync_engine::time;
use wallet_state::fiat::{Currency, Fiat, Rate, Source};
use wallet_view::{Icon as I, Page};

pub(crate) const OPEN: i32 = 400;
const TOGGLE: i32 = 401;
const MANUAL: i32 = 402;
const MEMPOOL: i32 = 403;
const EDIT_RATE: i32 = 404;
const FIRST_CURRENCY: i32 = 410;

impl Controller {
    pub(crate) fn money(&self, sats: u64) -> String {
        let mut primary = format_sats(sats);
        if let Some(estimate) = self.fiat.estimate(sats, time(), !harbor_net::MAINNET) {
            primary.push_str(" · ");
            primary.push_str(&estimate);
        }
        primary
    }

    pub(crate) fn money_rate(&self, sats_per_vbyte: u64) -> String {
        let mut primary = format!("{sats_per_vbyte} sat/vB");
        if let Some(estimate) = self
            .fiat
            .estimate(sats_per_vbyte, time(), !harbor_net::MAINNET)
        {
            primary.push_str(" · ");
            primary.push_str(&estimate_per_unit(&estimate, "/vB"));
        }
        primary
    }

    pub(crate) fn fiat_page(&self) -> Page {
        let mut p = heading("Fiat display");
        let prefs = self.fiat.preferences;
        p.intro = if harbor_net::MAINNET {
            "Show estimated fiat values alongside bitcoin amounts."
        } else {
            "Use a mainnet price for test estimates. This network's coins have no fiat value."
        }
        .into();
        p.row(
            TOGGLE,
            I::Coins,
            "Show fiat estimates",
            "",
            if prefs.enabled { "On" } else { "Off" },
            if prefs.enabled { 1 } else { 0 },
        );
        if !prefs.enabled {
            return p;
        }
        p.row(
            MANUAL,
            I::Settings,
            "Manual price",
            "Set a reference price per BTC while offline.",
            if prefs.source == Source::Manual {
                "Selected"
            } else {
                ""
            },
            0,
        );
        p.row(
            MEMPOOL,
            I::Wifi,
            "mempool.space",
            "Refresh over Tor. The request contains no wallet information.",
            if prefs.source == Source::Mempool {
                "Selected"
            } else {
                ""
            },
            0,
        );
        match prefs.source {
            Source::Manual => {
                p.row(
                    EDIT_RATE,
                    I::Settings,
                    "Set price per BTC",
                    "",
                    prefs.currency.code(),
                    0,
                );
            }
            Source::Mempool => {
                p.primary = "Refresh quote through Tor".into();
            }
        }
        if let Some(quote) = self.fiat.quote(time()) {
            p.caption = match prefs.source {
                Source::Manual => {
                    format!(
                        "Manual reference · {} {} per BTC",
                        quote.rate.decimal(),
                        quote.currency.code()
                    )
                }
                Source::Mempool => format!(
                    "{} {} per BTC · {} min old",
                    quote.rate.decimal(),
                    quote.currency.code(),
                    time().saturating_sub(quote.observed_at) / 60,
                ),
            };
        } else {
            p.caption = match prefs.source {
                Source::Manual => "Set a manual price to show estimates.".into(),
                Source::Mempool => {
                    "Refresh the quote to show estimates. Quotes expire after six hours.".into()
                }
            };
        }
        p.section = "Currency".into();
        for (i, currency) in Currency::ALL.iter().enumerate() {
            let selected = *currency == prefs.currency;
            p.row(
                FIRST_CURRENCY + i as i32,
                I::Coins,
                currency.code(),
                "",
                if selected { "Selected" } else { "" },
                if selected { 1 } else { 0 },
            );
        }
        p
    }

    pub(crate) fn fiat_action(&mut self, id: i32) -> Result<Effect> {
        let prefs = self.fiat.preferences;
        match id {
            EDIT_RATE if prefs.enabled && prefs.source == Source::Manual => {
                let current = self
                    .fiat
                    .manual_quote()
                    .map(|q| q.rate.decimal())
                    .unwrap_or_default();
                return Ok(self.ask(
                    Prompt::FiatRate(prefs.currency),
                    "Price per BTC",
                    &format!(
                        "Enter {} per BTC. Use a decimal point.",
                        prefs.currency.code()
                    ),
                    "decimal",
                    &current,
                ));
            }
            3 if prefs.enabled && prefs.source == Source::Mempool => {
                if !self.prefs.online {
                    return Err(Invalid("Enable network access to refresh this quote."));
                }
                if self.running() {
                    return Err(Invalid("Wait for the current network task to finish."));
                }
                return Ok(Effect::Run {
                    job: "fiat-quote".into(),
                    data: String::new(),
                });
            }
            TOGGLE | MANUAL | MEMPOOL => {
                self.fiat = Fiat::update(&self.root, |next| {
                    let prefs = &mut next.preferences;
                    match id {
                        TOGGLE => prefs.enabled = !prefs.enabled,
                        MANUAL => prefs.source = Source::Manual,
                        MEMPOOL => prefs.source = Source::Mempool,
                        _ => unreachable!(),
                    }
                    Ok(())
                })?;
            }
            _ => {
                if let Some(currency) = id
                    .checked_sub(FIRST_CURRENCY)
                    .and_then(|i| usize::try_from(i).ok())
                    .and_then(|i| Currency::ALL.get(i))
                {
                    self.fiat = Fiat::update(&self.root, |next| {
                        next.preferences.currency = *currency;
                        Ok(())
                    })?;
                }
            }
        }
        Ok(Effect::None)
    }

    pub(crate) fn fiat_input(&mut self, currency: Currency, value: &str) -> Result<Effect> {
        let rate = Rate::parse(value.trim()).ok_or(Invalid(
            "Enter a positive price with up to six decimal places.",
        ))?;
        self.fiat = Fiat::update(&self.root, |next| {
            let prefs = next.preferences;
            if !prefs.enabled || prefs.source != Source::Manual || prefs.currency != currency {
                return Err(wallet_state::Error::Consent);
            }
            next.set_manual(rate, time());
            Ok(())
        })?;
        self.message = "Manual price saved.".into();
        Ok(Effect::None)
    }
}

fn estimate_per_unit(estimate: &str, unit: &str) -> String {
    const TEST_NETWORK_LABEL: &str = " (test estimate)";
    match estimate.strip_suffix(TEST_NETWORK_LABEL) {
        Some(value) => format!("{value}{unit}{TEST_NETWORK_LABEL}"),
        None => format!("{estimate}{unit}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fiat_is_opt_in_and_fee_rate_estimate_keeps_its_unit_before_network_context() {
        let root = tempfile::tempdir().unwrap();
        let mut controller = Controller::new(root.path());

        assert_eq!(controller.money(1_000_000), "1,000,000 sats");
        assert_eq!(controller.money_rate(20), "20 sat/vB");

        controller.fiat.preferences.enabled = true;
        controller
            .fiat
            .set_manual(Rate::parse("50000").unwrap(), time());

        let test_label = if harbor_net::MAINNET {
            ""
        } else {
            " (test estimate)"
        };
        assert_eq!(
            controller.money(100_000_000),
            format!("100,000,000 sats · ≈ 50,000.00 USD{test_label}")
        );
        assert_eq!(
            controller.money_rate(20),
            format!("20 sat/vB · ≈ 0.01 USD/vB{test_label}")
        );
    }
}
