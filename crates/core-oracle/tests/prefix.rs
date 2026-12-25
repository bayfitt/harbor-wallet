//! Independent offline oracle for a Testnet4 prefix. No shipped component
//! depends on Core. Never point this test at a running node or its datadir.
#![forbid(unsafe_code)]
use base64::{Engine, engine::general_purpose::STANDARD};
use chain::{
    Block, Hash256, OutPoint,
    filter::{BasicFilter, filter_header},
    headers::BlockHeader,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    io::{BufWriter, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn directory(name: &str) -> PathBuf {
    let path = PathBuf::from(env::var_os(name).unwrap_or_else(|| panic!("set {name}")));
    assert!(
        path.is_absolute() && path.is_dir(),
        "absolute directory required"
    );
    path
}

struct Offline {
    child: Child,
    addr: std::net::SocketAddr,
    auth: String,
}
impl Offline {
    fn start(root: &Path, file: &Path) -> Self {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let child = Command::new(directory("HARBOR_BITCOIN_DIR").join("bitcoind"))
            .args([
                "-testnet4",
                "-networkactive=0",
                "-listen=0",
                "-listenonion=0",
                "-dnsseed=0",
                "-fixedseeds=0",
                "-discover=0",
                "-connect=0",
                "-server=1",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-minimumchainwork=0",
                "-assumevalid=0",
                "-checkblocks=0",
                "-checklevel=4",
                "-blockfilterindex=basic",
                "-dbcache=48",
                "-par=1",
                "-disablewallet=1",
                "-persistmempool=0",
                "-printtoconsole=0",
            ])
            .arg(format!("-datadir={}", root.display()))
            .arg(format!("-loadblock={}", file.display()))
            .arg(format!("-rpcport={}", addr.port()))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut node = Self {
            child,
            addr,
            auth: String::new(),
        };
        let until = Instant::now() + Duration::from_secs(180);
        loop {
            node.wait_ready(until, root);
            if let Ok(cookie) = fs::read(root.join("testnet4/.cookie")) {
                node.auth = STANDARD.encode(cookie);
                if let Some(v) = node.try_batch("getnetworkinfo", &[json!([])]) {
                    assert_eq!(v[0]["networkactive"], false);
                    eprintln!("Offline Core {}", v[0]["version"]);
                    return node;
                }
            }
        }
    }
    fn wait_ready(&mut self, until: Instant, dir: &Path) {
        if self.child.try_wait().unwrap().is_some() || Instant::now() > until {
            let log = fs::read_to_string(dir.join("testnet4/debug.log")).unwrap_or_default();
            for line in log.lines().rev().take(9) {
                eprintln!("{line}");
            }
            panic!("Core did not finish importing the prefix");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    fn try_batch(&self, method: &str, params: &[Value]) -> Option<Vec<Value>> {
        let body = serde_json::to_vec(
            &params
                .iter()
                .enumerate()
                .map(|(i, p)| json!({"jsonrpc":"2.0","method":method,"params":p,"id":i}))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut stream = TcpStream::connect_timeout(&self.addr, Duration::from_secs(2)).ok()?;
        stream
            .set_read_timeout(Some(Duration::from_secs(180)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(stream,"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Basic {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",self.auth,body.len()).ok()?;
        stream.write_all(&body).ok()?;
        let mut raw = String::new();
        stream.take(16 << 20).read_to_string(&mut raw).ok()?;
        let (hdr, body) = raw.split_once("\r\n\r\n")?;
        if !hdr.starts_with("HTTP/1.1 200 ") {
            return None;
        }
        let mut result: Vec<Value> = serde_json::from_str(body).ok()?;
        assert_eq!(result.len(), params.len());
        result.sort_by_key(|v| v["id"].as_u64().unwrap());
        for (i, entry) in result.iter().enumerate() {
            assert_eq!(entry["id"], i);
            if entry["error"]["code"] == -28 {
                return None;
            }
            assert!(
                entry["error"].is_null(),
                "RPC {method} failed {}",
                entry["error"]
            );
        }
        Some(result.into_iter().map(|mut v| v["result"].take()).collect())
    }
    fn batch(&self, method: &str, params: &[Value]) -> Vec<Value> {
        params
            .chunks(64)
            .flat_map(|chunk| self.try_batch(method, chunk).expect("Core batch response"))
            .collect()
    }
    fn call(&self, method: &str, p: Value) -> Value {
        self.batch(method, &[p]).remove(0)
    }
}
impl Drop for Offline {
    fn drop(&mut self) {
        if !std::thread::panicking() && !self.auth.is_empty() {
            let _ = self.try_batch("stop", &[json!([])]);
            for _ in 0..150 {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug)]
struct Coin {
    txid: String,
    vout: u32,
    height: u32,
    mtp: u32,
    subsidy: bool,
    sats: u64,
    script: String,
}

/// Intentionally independent of the wallet's snapshot deserializer.
fn output_rows(bytes: &[u8]) -> Vec<Coin> {
    let mut reader = &bytes[8..];
    assert_eq!(&bytes[..8], b"HBUTXO4\x01");
    let mut result = vec![];
    let mut unique = HashSet::new();
    while !reader.is_empty() {
        let (head, tail) = reader.split_at(55);
        assert!(unique.insert(&head[..36]));
        let len = u16::from_le_bytes(head[53..55].try_into().unwrap()) as usize;
        assert!(len <= 10_000 && head[44] <= 1);
        let (script, rest) = tail.split_at(len);
        result.push(Coin {
            txid: hex::encode(head[..32].iter().rev().copied().collect::<Vec<_>>()),
            vout: u32::from_be_bytes(head[32..36].try_into().unwrap()),
            height: u32::from_le_bytes(head[36..40].try_into().unwrap()),
            mtp: u32::from_le_bytes(head[40..44].try_into().unwrap()),
            subsidy: head[44] == 1,
            sats: u64::from_le_bytes(head[45..53].try_into().unwrap()),
            script: hex::encode(script),
        });
        reader = rest;
    }
    result
}
fn sats(amount: &Value) -> u64 {
    // This bounded cross-check uses less than 4e13 sat, well below 2^53.
    let parsed = amount.as_f64().unwrap() * 1e8;
    assert!((0.0..4e13).contains(&parsed) && (parsed - parsed.round()).abs() < 0.01);
    parsed.round() as u64
}
fn elements(block: Block, coins: &mut HashMap<OutPoint, Vec<u8>>) -> Vec<Vec<u8>> {
    let mut items = vec![];
    for (position, tx) in block.transactions.into_iter().enumerate() {
        if position > 0 {
            for input in tx.inputs {
                let spent = coins.remove(&input.previous_output).unwrap();
                if !spent.is_empty() {
                    items.push(spent);
                }
            }
        }
        for (v, output) in tx.outputs.into_iter().enumerate() {
            let script = output.script_pubkey;
            if !script.is_empty() && script[0] != 0x6a {
                items.push(script.clone());
            }
            let id = OutPoint {
                txid: tx.txid,
                vout: v as u32,
            };
            assert!(coins.insert(id, script).is_none());
        }
    }
    items
}

#[test]
#[ignore = "requires independent Bitcoin Core, a Testnet4 block prefix and Harbor's exported snapshot"]
fn verify_every_header_filter_and_live_coin() {
    let blocks = directory("HARBOR_PREFIX");
    let snapshot = directory("HARBOR_SNAPSHOT");
    let meta: Value =
        serde_json::from_slice(&fs::read(snapshot.join("validated-tip.json")).unwrap()).unwrap();
    let height = meta["height"].as_u64().unwrap() as usize;
    assert!((1..=8000).contains(&height));
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("blocks.dat");
    let headers = fs::read(snapshot.join("headers.bin")).unwrap();
    assert_eq!(headers.len(), 80 * (height + 1));
    let hashes = headers
        .as_chunks::<80>()
        .0
        .iter()
        .map(|h| BlockHeader::parse(h).unwrap().hash())
        .collect::<Vec<_>>();
    assert_eq!(
        hashes[0].to_string(),
        "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
    );
    assert_eq!(meta["hash"], hashes[height].to_string());
    let block_path = |index: usize| blocks.join(format!("block-{index}.bin"));
    {
        let mut w = BufWriter::new(fs::File::create(&file).unwrap());
        for (index, hash) in hashes.iter().enumerate().skip(1) {
            let raw = fs::read(block_path(index)).unwrap();
            assert_eq!(Block::parse(&raw).unwrap().hash(), *hash);
            w.write_all(&[0x1c, 0x16, 0x3f, 0x28]).unwrap();
            w.write_all(&(raw.len() as u32).to_le_bytes()).unwrap();
            w.write_all(&raw).unwrap();
        }
        w.flush().unwrap();
    }
    let mut core = Offline::start(tmp.path(), &file);
    let until = Instant::now() + Duration::from_secs(300);
    loop {
        let chain = core.call("getblockchaininfo", json!([]));
        assert_eq!(chain["chain"], "testnet4");
        let indexes = core.call("getindexinfo", json!([]));
        if chain["blocks"] == height
            && indexes["basic block filter index"]["best_block_height"] == height
            && indexes["basic block filter index"]["synced"] == true
        {
            assert_eq!(chain["bestblockhash"], meta["hash"]);
            break;
        }
        core.wait_ready(until, tmp.path());
    }
    assert_eq!(core.call("verifychain", json!([4, 0])), true);
    let rows = output_rows(&fs::read(snapshot.join("coins.bin")).unwrap());
    let totals = core.call("gettxoutsetinfo", json!([]));
    assert_eq!(totals["txouts"], rows.len());
    assert_eq!(
        sats(&totals["total_amount"]),
        rows.iter().map(|row| row.sats).sum::<u64>()
    );
    let params = hashes
        .iter()
        .map(|h| json!([h.to_string()]))
        .collect::<Vec<_>>();
    let hinfo = core.batch("getblockheader", &params);
    let filters = core.batch("getblockfilter", &params);
    let mut previous = Hash256::ZERO;
    let mut coins = HashMap::new();
    let mut total_bytes = 0;
    let mut nchecked = 0;
    for (h, hash) in hashes.iter().enumerate() {
        assert_eq!(hinfo[h]["height"], h);
        assert_eq!(hinfo[h]["hash"], hash.to_string());
        assert!(hinfo[h]["confirmations"].as_u64().unwrap() > 0);
        let bytes = hex::decode(filters[h]["filter"].as_str().unwrap()).unwrap();
        let parsed = BasicFilter::parse(*hash, &bytes).unwrap();
        let raw = if h == 0 {
            hex::decode(
                core.call("getblock", json!([hash.to_string(), 0]))
                    .as_str()
                    .unwrap(),
            )
            .unwrap()
        } else {
            fs::read(block_path(h)).unwrap()
        };
        let items = elements(Block::parse(&raw).unwrap(), &mut coins);
        assert_eq!(
            BasicFilter::build(*hash, &items).unwrap().as_bytes(),
            bytes,
            "height {h}"
        );
        for item in &items {
            assert!(
                parsed.match_any([item.as_slice()]).unwrap(),
                "missing script at {h}"
            );
        }
        nchecked += items.len();
        previous = filter_header(parsed.filter_hash(), previous);
        assert_eq!(filters[h]["header"], previous.to_string(), "header at {h}");
        total_bytes += bytes.len();
    }
    let params = rows
        .iter()
        .map(|coin| json!([coin.txid, coin.vout, false]))
        .collect::<Vec<_>>();
    let answers = core.batch("gettxout", &params);
    for (row, answer) in rows.iter().zip(answers) {
        assert_eq!(answer["bestblock"], meta["hash"], "missing {row:?}");
        assert_eq!(answer["scriptPubKey"]["hex"], row.script);
        assert_eq!(answer["confirmations"], height + 1 - row.height as usize);
        assert_eq!(answer["coinbase"], row.subsidy);
        assert_eq!(sats(&answer["value"]), row.sats);
        assert_eq!(hinfo[row.height as usize - 1]["mediantime"], row.mtp);
    }
    eprintln!(
        "Core agrees at {} with {} UTXOs, {} headers and {} bytes of compact filters ({} script checks), final filter header {}",
        meta["hash"],
        rows.len(),
        hashes.len(),
        total_bytes,
        nchecked,
        previous
    );
}
