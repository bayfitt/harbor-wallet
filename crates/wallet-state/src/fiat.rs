//! Display quotes are independent of the wallet ledger and spend validation.
use crate::{Error, Result, files};
use serde::{Deserialize, Serialize};
use std::{io::ErrorKind, num::NonZeroU64, path::Path};

const QUOTE_LIFETIME: u64 = 6 * 60 * 60;
const FUTURE_SKEW: u64 = 60;
const PRECISION: u64 = 1_000_000;
const SATOSHIS_PER_BITCOIN: u128 = 100_000_000;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Currency {
    #[default]
    Usd,
    Eur,
    Gbp,
    Cad,
    Aud,
    Chf,
    Jpy,
}

impl Currency {
    pub const ALL: [Self; 7] = [
        Self::Usd,
        Self::Eur,
        Self::Gbp,
        Self::Cad,
        Self::Aud,
        Self::Chf,
        Self::Jpy,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::Usd => "USD",
            Self::Eur => "EUR",
            Self::Gbp => "GBP",
            Self::Cad => "CAD",
            Self::Aud => "AUD",
            Self::Chf => "CHF",
            Self::Jpy => "JPY",
        }
    }

    const fn decimals(self) -> u32 {
        match self {
            Self::Jpy => 0,
            _ => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    #[default]
    Manual,
    Mempool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub enabled: bool,
    pub currency: Currency,
    pub source: Source,
}

/// Millionths of one fiat unit per bitcoin.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Rate(NonZeroU64);

impl Rate {
    pub fn parse(input: &str) -> Option<Self> {
        let (whole, fraction) = input.split_once('.').unwrap_or((input, ""));
        if whole.is_empty()
            || whole.len() > 14
            || !whole.bytes().all(|b| b.is_ascii_digit())
            || input.ends_with('.')
            || fraction.len() > 6
            || !fraction.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let micros = if fraction.is_empty() {
            0
        } else {
            fraction.parse::<u64>().ok()? * 10u64.pow(6 - fraction.len() as u32)
        };
        let value = whole
            .parse::<u64>()
            .ok()?
            .checked_mul(PRECISION)?
            .checked_add(micros)?;
        NonZeroU64::new(value).map(Self)
    }

    pub fn decimal(self) -> String {
        let value = self.0.get();
        let whole = value / PRECISION;
        let fraction = value % PRECISION;
        if fraction == 0 {
            return whole.to_string();
        }
        format!("{whole}.{fraction:06}")
            .trim_end_matches('0')
            .to_string()
    }

    fn format(self, sats: u64, currency: Currency) -> Option<String> {
        if sats > wallet_policy::MAX_MONEY {
            return None;
        }
        let decimals = currency.decimals();
        let divisor = SATOSHIS_PER_BITCOIN * 10u128.pow(6 - decimals);
        let product = u128::from(sats) * u128::from(self.0.get());
        let units = product / divisor + u128::from(product % divisor >= divisor / 2);
        let below_precision = units == 0 && sats > 0;
        let units = units.max(u128::from(below_precision));
        let scale = 10u128.pow(decimals);
        let whole = (units / scale).to_string();
        let mut result = if below_precision {
            String::from("<")
        } else {
            String::new()
        };
        for (i, digit) in whole.bytes().enumerate() {
            if i > 0 && (whole.len() - i).is_multiple_of(3) {
                result.push(',');
            }
            result.push(char::from(digit));
        }
        if decimals > 0 {
            let width = decimals as usize;
            let part = units % scale;
            result.push_str(&format!(".{part:0width$}"));
        }
        Some(result)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Quote {
    pub currency: Currency,
    pub rate: Rate,
    pub observed_at: u64,
}

fn fresh(observed_at: u64, now: u64) -> bool {
    observed_at > 0
        && observed_at <= now.saturating_add(FUTURE_SKEW)
        && now.saturating_sub(observed_at) <= QUOTE_LIFETIME
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fiat {
    pub preferences: Preferences,
    manual: Option<Quote>,
    market: Option<Quote>,
}

impl Fiat {
    pub fn load(root: &Path) -> Result<Self> {
        match files::json(&root.join("fiat.json"), 4096) {
            Err(Error::Storage(e)) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            result => result,
        }
    }

    pub fn update(root: &Path, edit: impl FnOnce(&mut Self) -> Result<()>) -> Result<Self> {
        let _lock = files::exclusive(&root.join("fiat.lck"))?;
        let mut next = Self::load(root)?;
        edit(&mut next)?;
        files::save(&root.join("fiat.json"), &next)?;
        Ok(next)
    }

    pub fn manual_quote(&self) -> Option<Quote> {
        self.manual
            .filter(|quote| quote.currency == self.preferences.currency)
    }

    pub fn set_manual(&mut self, rate: Rate, now: u64) {
        self.manual = Some(Quote {
            currency: self.preferences.currency,
            rate,
            observed_at: now,
        });
    }

    pub fn store_market(root: &Path, expected: Preferences, quote: Quote, now: u64) -> Result<()> {
        if !expected.enabled || expected.source != Source::Mempool {
            return Err(Error::Consent);
        }
        if expected.currency != quote.currency || !fresh(quote.observed_at, now) {
            return Err(Error::Stale);
        }
        Self::update(root, |next| {
            if next.preferences != expected {
                return Err(Error::Consent);
            }
            if let Some(previous) = next.market
                && previous.currency == quote.currency
                && previous.observed_at > quote.observed_at
            {
                return Err(Error::Stale);
            }
            next.market = Some(quote);
            Ok(())
        })?;
        Ok(())
    }

    pub fn quote(&self, now: u64) -> Option<Quote> {
        if !self.preferences.enabled {
            return None;
        }
        match self.preferences.source {
            Source::Manual => self.manual_quote(),
            Source::Mempool => self.market.filter(|quote| {
                quote.currency == self.preferences.currency && fresh(quote.observed_at, now)
            }),
        }
    }

    pub fn estimate(&self, sats: u64, now: u64, test_network: bool) -> Option<String> {
        let quote = self.quote(now)?;
        let value = quote.rate.format(sats, quote.currency)?;
        let suffix = if test_network { " (test estimate)" } else { "" };
        Some(format!("≈ {value} {}{suffix}", quote.currency.code()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_point_parsing_and_rounding() {
        let usd = Currency::Usd;
        let jpy = Currency::Jpy;
        for invalid in [
            "",
            "0",
            "+1",
            "-1",
            "1e4",
            "1,000",
            "1.",
            ".2",
            "1.0000001",
            "18446744073710",
        ] {
            assert_eq!(Rate::parse(invalid), None, "{invalid}");
        }
        let maximum = Rate::parse("18446744073709.551615").unwrap();
        assert_eq!(maximum.decimal(), "18446744073709.551615");
        assert_eq!(Rate::parse("18446744073709.551616"), None);
        assert_eq!(
            maximum.format(wallet_policy::MAX_MONEY, usd).as_deref(),
            Some("387,381,625,547,900,583,915.00")
        );
        let rate = Rate::parse("1.50").unwrap();
        assert_eq!(rate.decimal(), "1.5");
        assert_eq!(rate.format(0, usd).unwrap(), "0.00");
        assert_eq!(rate.format(1, usd).unwrap(), "<0.01");
        assert_eq!(rate.format(1_000_000, usd).unwrap(), "0.02");
        assert_eq!(rate.format(99_999_999, jpy).unwrap(), "1");
        assert_eq!(rate.format(100_000_000, jpy).unwrap(), "2");
        assert_eq!(rate.format(u64::MAX, usd), None);
    }

    #[test]
    fn offline_quotes_are_opt_in_and_labeled_on_test_networks() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        std::fs::write(root.join("network.json"), b"existing configuration").unwrap();
        assert_eq!(Fiat::load(root).unwrap(), Fiat::default());
        assert_eq!(Fiat::default().estimate(10_000, 1, false), None);
        Fiat::update(root, |next| {
            next.set_manual(Rate::parse("42500").unwrap(), 1);
            next.preferences.enabled = true;
            Ok(())
        })
        .unwrap();
        let fiat = Fiat::load(root).unwrap();
        assert_eq!(
            fiat.estimate(10_000, 2, true).as_deref(),
            Some("≈ 4.25 USD (test estimate)")
        );
        assert_eq!(
            std::fs::read(root.join("network.json")).unwrap(),
            b"existing configuration"
        );
        let fiat = Fiat::update(root, |next| {
            next.preferences.currency = Currency::Jpy;
            Ok(())
        })
        .unwrap();
        assert_eq!(fiat.estimate(10_000, 2, false), None);
    }

    #[test]
    fn market_quotes_expire_and_recheck_consent_at_publication() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let expected = Preferences {
            enabled: true,
            currency: Currency::Eur,
            source: Source::Mempool,
        };
        let quote = Quote {
            currency: Currency::Eur,
            rate: Rate::parse("45200.12").unwrap(),
            observed_at: 100,
        };
        assert!(matches!(
            Fiat::store_market(root, expected, quote, 100),
            Err(Error::Consent)
        ));
        Fiat::update(root, |next| {
            next.preferences = expected;
            Ok(())
        })
        .unwrap();
        assert!(Fiat::store_market(root, expected, quote, 39).is_err());
        Fiat::store_market(root, expected, quote, 100).unwrap();
        let fiat = Fiat::load(root).unwrap();
        assert_eq!(fiat.quote(100 + QUOTE_LIFETIME), Some(quote));
        assert_eq!(fiat.quote(101 + QUOTE_LIFETIME), None);
        Fiat::update(root, |next| {
            next.preferences.enabled = false;
            Ok(())
        })
        .unwrap();
        assert!(Fiat::store_market(root, expected, quote, 100).is_err());
        assert_eq!(Fiat::load(root).unwrap().quote(101), None);
    }
}
