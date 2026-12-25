//! Spawn a disposable, network-disabled local Bitcoin Core node. Tests use
//! independent binaries supplied by the developer, never linked to the app.
#![allow(dead_code)]
use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    process::{Child, Command, Stdio},
};
use tempfile::TempDir;
pub struct Regtest {
    path: PathBuf,
    work: TempDir,
    child: Child,
    port: u16,
}
impl Regtest {
    pub fn start() -> Self {
        Self::start_with(&[])
    }

    pub fn start_with(options: &[&str]) -> Self {
        let path = PathBuf::from(
            std::env::var_os("HARBOR_BITCOIN_DIR")
                .expect("Set HARBOR_BITCOIN_DIR to a verified Core bin directory"),
        );
        assert!(path.is_absolute());
        let work = tempfile::tempdir().unwrap();
        let port = 30_000 + (getrandom::u32().unwrap() % 25_000) as u16;
        let child = Command::new(path.join("bitcoind"))
            .args([
                "-regtest",
                "-listen=0",
                "-networkactive=0",
                "-listenonion=0",
                "-dnsseed=0",
                "-discover=0",
                "-connect=0",
                "-disablewallet=1",
                "-server=1",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-dbcache=16",
                "-par=1",
                "-printtoconsole=0",
                "-logtimestamps=0",
            ])
            .args(options)
            .arg(format!("-datadir={}", work.path().display()))
            .arg(format!("-rpcport={port}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut node = Self {
            path,
            work,
            child,
            port,
        };
        for _ in 0..300 {
            assert!(
                node.child.try_wait().unwrap().is_none(),
                "regtest stopped unexpectedly"
            );
            if node.work.path().join("regtest/.cookie").is_file() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(node.work.path().join("regtest/.cookie").is_file());
        assert_eq!(node.json(&["getblockchaininfo"])["chain"], "regtest");
        assert_eq!(node.json(&["getnetworkinfo"])["networkactive"], false);
        node
    }
    fn cli(&self) -> Command {
        let mut c = Command::new(self.path.join("bitcoin-cli"));
        c.args([
            "-regtest",
            "-rpcconnect=127.0.0.1",
            "-rpcwait",
            "-rpcwaittimeout=20",
            "-rpcclienttimeout=30",
        ])
        .arg(format!("-datadir={}", self.work.path().display()))
        .arg(format!("-rpcport={}", self.port));
        c
    }
    pub fn raw(&self, args: &[&str]) -> String {
        let out = self.cli().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{} error: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().into()
    }
    pub fn json(&self, args: &[&str]) -> Value {
        Self::decode(args[0], &self.raw(args))
    }

    // Avoid the OS's per-argument length limit for large transaction fixtures.
    pub fn json_stdin(&self, method: &str, args: &[&str]) -> Value {
        let mut cli = self
            .cli()
            .args(["-stdin", method])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = cli.stdin.take().unwrap();
        for arg in args {
            writeln!(input, "{arg}").unwrap();
        }
        drop(input);
        let out = cli.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{method} error: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self::decode(method, std::str::from_utf8(&out.stdout).unwrap().trim())
    }

    fn decode(method: &str, response: &str) -> Value {
        // bitcoin-cli prints no bytes for a successful JSON null result.
        if response.is_empty() {
            return Value::Null;
        }
        serde_json::from_str(response)
            .unwrap_or_else(|error| panic!("{method} returned invalid JSON: {error}"))
    }
    pub fn fund(&self, script: &[u8]) -> String {
        let desc = format!("raw({})", hex::encode(script));
        let blocks = self.json(&["generatetodescriptor", "101", &desc]);
        let id = blocks[0].as_str().unwrap();
        let block = self.json(&["getblock", id, "2"]);
        let tx = &block["tx"][0];
        assert_eq!(tx["vout"][0]["scriptPubKey"]["hex"], hex::encode(script));
        assert_eq!(tx["vout"][0]["value"].as_f64(), Some(50.0));
        tx["txid"].as_str().unwrap().into()
    }
    pub fn mempool(&self, tx: &[u8]) -> Value {
        let list = json!([hex::encode(tx)]).to_string();
        self.json(&["testmempoolaccept", &list])[0].clone()
    }
    pub fn accepts(&self, tx: &[u8]) {
        let res = self.mempool(tx);
        assert_eq!(res["allowed"], true, "{res}")
    }
    pub fn rejects(&self, tx: &[u8]) {
        let res = self.mempool(tx);
        assert_eq!(res["allowed"], false, "{res}")
    }
    pub fn height(&self) -> u32 {
        self.json(&["getblockchaininfo"])["blocks"]
            .as_u64()
            .and_then(|height| u32::try_from(height).ok())
            .unwrap()
    }
    pub fn mine_to_script(&self, count: u32, script: &[u8]) -> Vec<String> {
        let count = count.to_string();
        let descriptor = format!("raw({})", hex::encode(script));
        self.json(&["generatetodescriptor", &count, &descriptor])
            .as_array()
            .unwrap()
            .iter()
            .map(|hash| hash.as_str().unwrap().to_owned())
            .collect()
    }
    pub fn block_raw_at(&self, height: u32) -> Vec<u8> {
        let height = height.to_string();
        let hash = self.raw(&["getblockhash", &height]);
        hex::decode(self.raw(&["getblock", &hash, "0"])).unwrap()
    }
}
impl Drop for Regtest {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            if !self
                .cli()
                .arg("stop")
                .output()
                .is_ok_and(|o| o.status.success())
            {
                let _ = self.child.kill();
            }
            let _ = self.child.wait();
        }
    }
}
