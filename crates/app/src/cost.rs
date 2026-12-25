//! Summarize the actual PSBT outputs. Never infer a payment amount from
//! a typed draft or count independently verified change as a payment.
use crate::model::{Invalid, Result};
use wallet_view::Page;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Cost {
    recipients: u64,
    fee: u64,
}
impl Cost {
    fn new(mut payments: impl Iterator<Item = u64>, fee: u64) -> Result<Self> {
        let recipients = payments
            .try_fold(0u64, u64::checked_add)
            .ok_or(Invalid("Invalid total."))?;
        if recipients
            .checked_add(fee)
            .is_none_or(|n| n > wallet_policy::MAX_MONEY)
        {
            return Err(Invalid("Payment and fee exceed the money supply."));
        }
        Ok(Self { recipients, fee })
    }
    pub fn single(r: &wallet_keys::PsbtReview) -> Result<Self> {
        Self::new(
            r.outputs
                .iter()
                .filter(|o| !o.change_verified)
                .map(|o| o.amount_sats),
            r.fee_sats,
        )
    }
    pub fn shared(r: &multisig::Review) -> Result<Self> {
        Self::new(
            r.outputs
                .iter()
                .filter(|o| o.change_index.is_none())
                .map(|o| o.value),
            r.fee,
        )
    }
    fn caution(self) -> Option<&'static str> {
        if self.recipients == 0 {
            Some("No external payment. Check the change, data outputs and miner fee.")
        } else if self.fee >= self.recipients {
            Some("The miner fee costs as much as the payment or more.")
        } else if u128::from(self.fee) * 2 >= u128::from(self.recipients) {
            Some("The fee is at least half the payment.")
        } else if u128::from(self.fee) * 10 >= u128::from(self.recipients) {
            Some("High fee. It costs at least 10% of the payment.")
        } else {
            None
        }
    }
    fn summary(self, money: impl Fn(u64) -> String) -> String {
        format!(
            "{} to recipients · {} miner fee",
            money(self.recipients),
            money(self.fee)
        )
    }
    pub fn show(self, p: &mut Page, money: impl Fn(u64) -> String) {
        p.intro = format!("{}\n{}", self.summary(money), p.intro);
        if let Some(caution) = self.caution() {
            p.banner = format!("{}\n{}", caution, p.banner).trim_end().into();
        }
    }
    pub fn confirmation(self, money: impl Fn(u64) -> String) -> String {
        format!(
            "{}.\n{}Enter your wallet password to sign. Broadcasting is separate.",
            self.summary(money),
            self.caution().map(|s| format!("{s}\n")).unwrap_or_default()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pages::format_sats;
    #[test]
    fn fee_is_compared_to_the_actual_payments() {
        let cost = |a, f| Cost::new([a].into_iter(), f).unwrap();
        assert!(cost(1001, 100).caution().is_none());
        assert!(cost(1000, 100).confirmation(format_sats).contains("10%"));
        assert!(cost(500, 250).confirmation(format_sats).contains("half"));
        assert!(cost(500, 500).confirmation(format_sats).contains("as much"));
        assert!(cost(300, 700).confirmation(format_sats).contains("as much"));
        assert!(
            cost(0, 320)
                .confirmation(format_sats)
                .contains("No external payment")
        );
        assert!(Cost::new([u64::MAX, 1].into_iter(), 0).is_err());
        assert!(Cost::new([wallet_policy::MAX_MONEY].into_iter(), 1).is_err());
        let mut p = Page {
            banner: "Existing warning.".into(),
            ..Default::default()
        };
        Cost::new([200, 300].into_iter(), 180)
            .unwrap()
            .show(&mut p, format_sats);
        assert_eq!(
            p.intro.trim(),
            "500 sats to recipients · 180 sats miner fee"
        );
        assert!(p.banner.contains("10%") && p.banner.contains("Existing warning."));
    }
}
