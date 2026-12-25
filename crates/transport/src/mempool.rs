//! Optional read-only mempool.space-compatible API. Aggregate statistics
//! require no wallet input. A txid can be queried only by an explicit call.
//! Replies never change spendable funds, block state, or a fee without review.
use super::{Duplex, Endpoint, Role, Router, http};
use serde::Deserialize;
use std::io::{self, ErrorKind};

use harbor_net::{ACTIVE, GENESIS, Profile};
pub const EXAMPLE: &str = match ACTIVE {
    Profile::Testnet4 => "https://mempool.space/testnet4/api",
    Profile::Signet => "https://mempool.space/signet/api",
    Profile::Mainnet => "https://mempool.space/api",
    Profile::Regtest => "https://regtest.example.invalid/regtest/api",
};
pub const ONION: &str = match ACTIVE {
    Profile::Testnet4 => {
        "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/testnet4/api"
    }
    Profile::Signet => {
        "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/signet/api"
    }
    Profile::Mainnet => "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/api",
    Profile::Regtest => "",
};
pub const PUBLIC_API_AVAILABLE: bool = !matches!(ACTIVE, Profile::Regtest);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    endpoint: Endpoint,
    prefix: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct Stats {
    pub fastest: u32,
    pub half_hour: u32,
    pub hour: u32,
    pub economy: u32,
    pub minimum: u32,
    pub count: u64,
    pub vbytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    Unknown,
    Unconfirmed,
    ClaimsMined { height: u32, hash: [u8; 32] },
}

fn bad() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "Invalid provider response")
}
fn input() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        "Enter an HTTPS API address or a v3 onion API",
    )
}
fn decode<T: serde::de::DeserializeOwned>(data: &[u8]) -> io::Result<T> {
    serde_json::from_slice(data).map_err(|_| bad())
}

impl Provider {
    pub fn parse(url: &str) -> io::Result<Self> {
        let (protocol, rest) = url.split_once("://").ok_or_else(input)?;
        let (name, path) = rest.split_once('/').ok_or_else(input)?;
        let path = path.strip_suffix('/').unwrap_or(path);
        if path.is_empty()
            || path.len() > 96
            || path.split('/').any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            })
        {
            return Err(input());
        }
        let (scheme, port) = match protocol {
            "https" => ("ssl", 443),
            "http" => ("tcp", 80),
            _ => return Err(input()),
        };
        let addr = if name.contains(':') {
            name.into()
        } else {
            format!("{name}:{port}")
        };
        Ok(Self {
            endpoint: Endpoint::parse(&format!("{scheme}://{addr}"))?,
            prefix: format!("/{path}"),
        })
    }
    pub fn host(&self) -> &str {
        self.endpoint.hostname()
    }
    fn get(
        &self,
        router: &mut impl Connect,
        role: Role,
        suffix: &str,
        cap: usize,
    ) -> io::Result<Vec<u8>> {
        let mut stream = router.open(role, &self.endpoint)?;
        http::get(
            &mut stream,
            &self.endpoint,
            &format!("{}{suffix}", self.prefix),
            cap,
        )
    }
    fn check(&self, router: &mut impl Connect, role: Role) -> io::Result<()> {
        let result = self.get(router, role, "/block-height/0", 72)?;
        if result.trim_ascii() != GENESIS.as_bytes() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Provider returned a different network genesis hash",
            ));
        }
        Ok(())
    }
    pub fn stats(&self, router: &mut Router) -> io::Result<Stats> {
        self.aggregate(router)
    }
    fn aggregate(&self, router: &mut impl Connect) -> io::Result<Stats> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Quote {
            fastest_fee: f64,
            half_hour_fee: f64,
            hour_fee: f64,
            economy_fee: f64,
            minimum_fee: f64,
        }
        #[derive(Deserialize)]
        struct Summary {
            count: u64,
            vsize: u64,
        }
        fn rate(v: f64) -> io::Result<u32> {
            if !(0.0..=10_000.0).contains(&v) {
                return Err(bad());
            }
            Ok(v.ceil() as u32)
        }
        let role = Role::FeeEstimates;
        self.check(router, role)?;
        let fees: Quote = decode(&self.get(router, role, "/v1/fees/recommended", 4096)?)?;
        let data: Summary = decode(&self.get(router, role, "/mempool", 128 * 1024)?)?;
        Ok(Stats {
            fastest: rate(fees.fastest_fee)?,
            half_hour: rate(fees.half_hour_fee)?,
            hour: rate(fees.hour_fee)?,
            economy: rate(fees.economy_fee)?,
            minimum: rate(fees.minimum_fee)?,
            count: data.count,
            vbytes: data.vsize,
        })
    }
    /// Exposes this transaction identifier to the selected server. No polling.
    pub fn status(&self, router: &mut Router, txid_display: [u8; 32]) -> io::Result<Report> {
        self.lookup(router, txid_display)
    }
    fn lookup(&self, router: &mut impl Connect, id: [u8; 32]) -> io::Result<Report> {
        #[derive(Deserialize)]
        struct Status {
            confirmed: bool,
            block_height: Option<u32>,
            block_hash: Option<String>,
        }
        self.check(router, Role::TransactionStatus)?;
        let request = format!("/tx/{}/status", hex::encode(id));
        let reply = match self.get(router, Role::TransactionStatus, &request, 4096) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Report::Unknown),
            Err(err) => return Err(err),
        };
        let state: Status = decode(&reply)?;
        match (state.confirmed, state.block_height, state.block_hash) {
            (false, None, None) => Ok(Report::Unconfirmed),
            (true, Some(height), Some(hash)) => {
                let mut digest = [0; 32];
                hex::decode_to_slice(hash, &mut digest).map_err(|_| bad())?;
                Ok(Report::ClaimsMined {
                    height,
                    hash: digest,
                })
            }
            _ => Err(bad()),
        }
    }
}

pub struct BitcoinPrice {
    pub rate: String,
    pub observed_at: u64,
}

/// Fetch the same public spot quote for every wallet and network. The selected
/// currency is used locally and is absent from the request.
pub fn bitcoin_price(router: &mut Router, currency: &str) -> io::Result<BitcoinPrice> {
    prices(router, currency)
}

fn prices(router: &mut impl Connect, currency: &str) -> io::Result<BitcoinPrice> {
    use serde_json::value::RawValue;

    #[derive(Deserialize)]
    #[serde(rename_all = "UPPERCASE")]
    struct Prices<'a> {
        #[serde(rename = "time")]
        time: u64,
        #[serde(borrow)]
        usd: Option<&'a RawValue>,
        #[serde(borrow)]
        eur: Option<&'a RawValue>,
        #[serde(borrow)]
        gbp: Option<&'a RawValue>,
        #[serde(borrow)]
        cad: Option<&'a RawValue>,
        #[serde(borrow)]
        aud: Option<&'a RawValue>,
        #[serde(borrow)]
        chf: Option<&'a RawValue>,
        #[serde(borrow)]
        jpy: Option<&'a RawValue>,
    }

    let provider = Provider::parse("https://mempool.space/api")?;
    let response = provider.get(router, Role::FiatQuotes, "/v1/prices", 4096)?;
    let prices: Prices<'_> = serde_json::from_slice(&response).map_err(|_| bad())?;
    let rate = match currency {
        "USD" => prices.usd,
        "EUR" => prices.eur,
        "GBP" => prices.gbp,
        "CAD" => prices.cad,
        "AUD" => prices.aud,
        "CHF" => prices.chf,
        "JPY" => prices.jpy,
        _ => None,
    }
    .ok_or_else(bad)?
    .get();
    Ok(BitcoinPrice {
        rate: rate.into(),
        observed_at: prices.time,
    })
}

trait Connect {
    fn open(&mut self, role: Role, endpoint: &Endpoint) -> io::Result<Box<dyn Duplex>>;
}
impl Connect for Router {
    fn open(&mut self, role: Role, endpoint: &Endpoint) -> io::Result<Box<dyn Duplex>> {
        self.connect(role, endpoint)
    }
}

/// Separate, explicitly selected block source. These calls do not subscribe to
/// a mempool or issue address-, script- or transaction-ID-based queries.
impl Provider {
    pub fn block_tip(&self, router: &mut Router) -> io::Result<u32> {
        self.check(router, Role::BlockApi)?;
        let wire = self.get(router, Role::BlockApi, "/blocks/tip/height", 16)?;
        let n = std::str::from_utf8(wire.trim_ascii())
            .map_err(|_| bad())?
            .parse::<u32>()
            .map_err(|_| bad())?;
        if n > 10_000_000 {
            return Err(bad());
        }
        Ok(n)
    }
    pub fn block_hash(&self, router: &mut Router, height: u32) -> io::Result<String> {
        let wire = self.get(
            router,
            Role::BlockApi,
            &format!("/block-height/{height}"),
            72,
        )?;
        let hash = wire.trim_ascii();
        if hash.len() != 64 || !hash.iter().all(u8::is_ascii_hexdigit) {
            return Err(bad());
        }
        Ok(std::str::from_utf8(hash)
            .map_err(|_| bad())?
            .to_ascii_lowercase())
    }
    /// Harbor per-block proof archive. The path contains just a public
    /// Bitcoin block hash. A separate Tor circuit avoids linking this request
    /// to block downloads, account history or individual transactions.
    pub fn block_proof(&self, router: &mut Router, display_hash: &str) -> io::Result<Vec<u8>> {
        if self.prefix != harbor_net::PROOF_PATH
            || display_hash.len() != 64
            || !display_hash
                .bytes()
                .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
        {
            return Err(bad());
        }
        self.get(
            router,
            Role::Accumulator,
            &format!("/{display_hash}.up"),
            16 * 1024 * 1024,
        )
    }
    pub fn block_bytes(&self, router: &mut Router, display_hash: &str) -> io::Result<Vec<u8>> {
        if display_hash.len() != 64 || !display_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        self.get(
            router,
            Role::BlockApi,
            &format!("/block/{display_hash}/raw"),
            4_000_000,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        io::{Cursor, Read, Write},
        sync::{Arc, Mutex},
    };
    type Transcript = Arc<Mutex<Vec<u8>>>;
    struct Wire(Cursor<Vec<u8>>, Transcript);
    impl Read for Wire {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.0.read(b)
        }
    }
    impl Write for Wire {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.1.lock().unwrap().write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[derive(Default)]
    struct Mock(VecDeque<String>, Vec<Role>, Transcript);
    impl Mock {
        fn reply(bodies: &[&str]) -> Self {
            Self(
                bodies.iter().map(|s| s.to_string()).collect(),
                Vec::new(),
                Transcript::default(),
            )
        }
        fn transcript(&self) -> String {
            String::from_utf8(self.2.lock().unwrap().clone()).unwrap()
        }
    }
    impl Connect for Mock {
        fn open(&mut self, role: Role, dst: &Endpoint) -> io::Result<Box<dyn Duplex>> {
            let profile_host = Provider::parse(EXAMPLE).unwrap();
            assert!(
                dst.hostname() == "mempool.space" || dst.hostname() == profile_host.host(),
                "unexpected fixture host: {}",
                dst.hostname()
            );
            self.1.push(role);
            let b = self.0.pop_front().expect("unexpected network call");
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{b}", b.len());
            Ok(Box::new(Wire(
                Cursor::new(response.into_bytes()),
                self.2.clone(),
            )))
        }
    }
    #[test]
    fn fiat_prices_use_a_fixed_public_request_and_a_separate_role() {
        let body = r#"{"time":1000,"USD":31235.654321,"EUR":30450,"JPY":3883838}"#;
        let mut usd = Mock::reply(&[body]);
        let mut jpy = Mock::reply(&[body]);
        let quote = prices(&mut usd, "USD").unwrap();
        assert_eq!(quote.rate, "31235.654321");
        assert_eq!(quote.observed_at, 1000);
        assert_eq!(prices(&mut jpy, "JPY").unwrap().rate, "3883838");
        assert_eq!(usd.1, [Role::FiatQuotes]);
        assert_eq!(jpy.transcript(), usd.transcript());
        assert_eq!(
            usd.transcript().lines().next(),
            Some("GET /api/v1/prices HTTP/1.1")
        );
        assert!(!usd.transcript().contains("/tx/"));
        assert!(prices(&mut Mock::reply(&[body]), "CHF").is_err());
        let duplicate = r#"{"time":1000,"USD":1,"USD":2}"#;
        assert!(prices(&mut Mock::reply(&[duplicate]), "USD").is_err());
    }

    #[test]
    fn stats_are_aggregate_and_read_only() {
        let p = Provider::parse(EXAMPLE).unwrap();
        let mut m = Mock::reply(&[
            GENESIS,
            r#"{"fastestFee":3.01,"halfHourFee":2,"hourFee":2,"economyFee":1,"minimumFee":0.1}"#,
            r#"{"count":9,"vsize":4555,"fee_histogram":[]}"#,
        ]);
        let s = p.aggregate(&mut m).unwrap();
        assert_eq!((s.count, s.vbytes, s.fastest, s.minimum), (9, 4555, 4, 1));
        assert_eq!(m.1, [Role::FeeEstimates; 3]);
        let log = m.transcript();
        let paths: Vec<_> = log.lines().filter(|x| x.starts_with("GET")).collect();
        assert_eq!(
            paths,
            [
                format!("GET {}/block-height/0 HTTP/1.1", harbor_net::ESPLORA_BASE),
                format!(
                    "GET {}/v1/fees/recommended HTTP/1.1",
                    harbor_net::ESPLORA_BASE
                ),
                format!("GET {}/mempool HTTP/1.1", harbor_net::ESPLORA_BASE)
            ]
        );
        assert!(!log.contains("POST") && !log.contains("/tx/"));
    }
    #[test]
    fn reject_wrong_genesis_before_disclosing_txid() {
        let p = Provider::parse(EXAMPLE).unwrap();
        let foreign = if harbor_net::MAINNET {
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
        } else {
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        };
        let mut m = Mock::reply(&[foreign]);
        assert!(p.lookup(&mut m, [23; 32]).is_err());
        assert!(!m.transcript().contains("/tx/"));
        let mut m = Mock::reply(&[GENESIS, r#"{"confirmed":false}"#]);
        assert_eq!(p.lookup(&mut m, [23; 32]).unwrap(), Report::Unconfirmed);
        assert_eq!(m.1, [Role::TransactionStatus; 2]);
        assert!(
            m.transcript()
                .contains(&format!("/tx/{}/status", "17".repeat(32)))
        );
    }
    #[test]
    fn reject_unsafe_provider_or_excessive_fee() {
        for url in [
            "http://mempool.space/testnet4/api",
            "https://127.0.0.1/api",
            "https://foo.org/../api",
            "https://foo.com/a?b=1",
            "https://foo.com/d\r\n",
        ] {
            assert!(Provider::parse(url).is_err());
        }
        let mut m = Mock::reply(&[
            GENESIS,
            r#"{"fastestFee":999999,"halfHourFee":2,"hourFee":2,"economyFee":1,"minimumFee":1}"#,
            r#"{"count":9,"vsize":4555}"#,
        ]);
        assert!(Provider::parse(EXAMPLE).unwrap().aggregate(&mut m).is_err());
    }
}
