//! Offline pruned node and bootstrap producer. No wallet, signing
//! keys, balances, transaction relay, address API or mempool are required.
use crate::{Error, Result, db::State, files, history::History};
use chain::{Block, headers::BlockHeader};
use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::Path,
};
use transport::{Gate, Role, Router, mempool::Provider};
use wallet_state::{Anchor, Source, Watch};

pub struct PrunedNode {
    _guard: File,
    history: History,
    state: State,
}
impl PrunedNode {
    /// A producer always starts at the network genesis. It never silently
    /// republishes someone else's signed checkpoint as self-validated data.
    pub fn open(root: &Path) -> Result<Self> {
        fs::create_dir_all(root)?;
        let guard = files::exclusive(&root.join("worker.lck"))?;
        let watch = Watch {
            recipient: [0; 32],
            recipient_version: 1,
            recipient_xwing: None,
            generation: [0; 16],
            window: [0; 4],
            scripts: Default::default(),
            existing: Default::default(),
            bip352_known: Default::default(),
            after: Anchor::genesis(),
            source: Source::Blocks,
            trust: None,
            birthday: 0,
            sequence: 0,
            bip352_scan: None,
        };
        let history = History::load(root, &watch)?;
        let state = State::open(root, &history)?;
        Ok(Self {
            _guard: guard,
            history,
            state,
        })
    }
    pub fn tip(&self) -> &Anchor {
        self.state.at()
    }
    pub fn header_height(&self) -> u32 {
        self.history.height()
    }
    pub fn accept_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let block = Block::parse(bytes)?;
        self.accept(&block)
    }
    fn accept(&mut self, block: &Block) -> Result<()> {
        let next = self.tip().height.checked_add(1).ok_or(Error::Limit)?;
        if block.header.previous_block != self.tip().digest()? {
            return Err(Error::Fork);
        }
        if next > self.history.height() {
            self.history.extend(&[block.header])?
        }
        if self.history.hash(next)? != block.hash() {
            return Err(Error::Fork);
        }
        self.state.apply(&self.history, block)
    }
    /// State checked locally is the only authority for snapshot height. A
    /// valid chain header awaiting its full block cannot raise that height.
    pub fn export(&self, dir: &Path) -> Result<bootstrap::CoinFile> {
        if self.tip().height == 0 {
            return Err(Error::NeedCoins);
        }
        fs::create_dir(dir)?;
        let headers = File::create_new(dir.join("headers.bin"))?;
        let coins = File::create_new(dir.join("coins.bin"))?;
        let mut head = BufWriter::new(&headers);
        head.write_all(&BlockHeader::active_genesis().serialize())?;
        for h in 1..=self.tip().height {
            let row = self.history.chain.at_height(h).ok_or(Error::Fork)?;
            head.write_all(&row.header.serialize())?;
        }
        head.flush()?;
        headers.sync_all()?;
        let mut output = BufWriter::new(&coins);
        let info = self.state.export(&mut output)?;
        output.flush()?;
        coins.sync_all()?;
        files::save(&dir.join("validated-tip.json"), self.tip())?;
        File::open(dir)?.sync_all()?;
        Ok(info)
    }
    /// This method only requests complete blocks. The Tor destination sees
    /// the public heights requested and never a wallet or script identifier.
    pub fn pull_api(
        &mut self,
        router: &mut Router,
        gate: &Gate,
        provider: &str,
        limit: u32,
    ) -> Result<u32> {
        let p = Provider::parse(provider)?;
        let tip = p.block_tip(router)?;
        if self.tip().height > tip || self.tip().hash != p.block_hash(router, self.tip().height)? {
            return Err(Error::Fork);
        }
        let start = self.tip().height;
        let end = tip.min(start.saturating_add(limit));
        while self.tip().height < end {
            gate.check()?;
            let next = self.tip().height + 1;
            let expected = p.block_hash(router, next)?;
            let wire = p.block_bytes(router, &expected)?;
            let block = Block::parse(&wire)?;
            if block.hash().to_string() != expected {
                return Err(Error::Proof);
            }
            self.accept(&block)?;
        }
        Ok(self.tip().height - start)
    }
    pub fn pull_peer(
        &mut self,
        router: &mut Router,
        gate: &Gate,
        host: &str,
        limit: u32,
    ) -> Result<u32> {
        let mut peer =
            crate::scan::connect(router, Role::Block, &Some(crate::validate_peer(host)?))?;
        let start = self.tip().height;
        while self.tip().height - start < limit {
            gate.check()?;
            if self.tip().height == self.history.height() {
                peer.request_headers(&[self.history.chain.tip().hash], chain::Hash256::ZERO)?;
                let headers = peer.read_headers()?;
                if headers.is_empty() {
                    break;
                }
                if headers[0].previous_block != self.history.chain.tip().hash {
                    return Err(Error::Fork);
                }
                self.history.extend(&headers)?;
            }
            let first = self.tip().height + 1;
            let end = self.history.height().min(start.saturating_add(limit));
            for bytes in crate::scan::fetch(&mut peer, &self.history, first, end)? {
                gate.check()?;
                self.accept_bytes(&bytes)?;
            }
        }
        Ok(self.tip().height - start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "testnet4")]
    use crate::db;
    #[cfg(feature = "testnet4")]
    use k256::ecdsa::SigningKey;
    #[cfg(feature = "testnet4")]
    use std::io::Cursor;
    #[cfg(feature = "testnet4")]
    use wallet_state::{Creation, Session};
    const BLOCKS: [&[u8]; 8] = [
        include_bytes!("../../../fixtures/testnet4/block-1.bin"),
        include_bytes!("../../../fixtures/testnet4/block-2.bin"),
        include_bytes!("../../../fixtures/testnet4/block-3.bin"),
        include_bytes!("../../../fixtures/testnet4/block-4.bin"),
        include_bytes!("../../../fixtures/testnet4/block-5.bin"),
        include_bytes!("../../../fixtures/testnet4/block-6.bin"),
        include_bytes!("../../../fixtures/testnet4/block-7.bin"),
        include_bytes!("../../../fixtures/testnet4/block-8.bin"),
    ];
    #[test]
    fn headers_and_fixture_identity() {
        let mut chain = chain::headers::HeaderChain::testnet4().unwrap();
        for raw in BLOCKS {
            let block = Block::parse(raw).unwrap();
            chain.append(block.header, crate::time()).unwrap();
        }
        assert_eq!(
            chain.tip().hash.to_string(),
            "0000000032a6646a8daa73ee17a4bcd96617af516bfc00531c5dd1d8c75a719d"
        );
    }
    #[cfg(feature = "testnet4")]
    #[test]
    fn pruned_restart_and_trusted_transfer() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("node");
        let mut node = PrunedNode::open(&root).unwrap();
        assert!(PrunedNode::open(&root).is_err());
        assert!(node.accept_bytes(BLOCKS[1]).is_err());
        let mut altered = BLOCKS[0].to_vec();
        altered[143] ^= 1;
        assert!(node.accept_bytes(&altered).is_err());
        assert_eq!(node.tip().height, 0);
        for block in &BLOCKS[..6] {
            node.accept_bytes(block).unwrap()
        }
        assert!(node.accept_bytes(BLOCKS[5]).is_err());
        assert_eq!(node.tip().height, 6);
        drop(node);
        let node = PrunedNode::open(&root).unwrap();
        let transfer = dir.path().join("transfer");
        let info = node.export(&transfer).unwrap();
        assert!(node.export(&transfer).is_err());
        assert_eq!(info.count, 6);
        assert_eq!(
            fs::metadata(transfer.join("headers.bin")).unwrap().len(),
            7 * 80
        );
        let coins = fs::read(transfer.join("coins.bin")).unwrap();
        let signer = SigningKey::from_slice(&[42u8; 32]).unwrap();
        let now = crate::time();
        let manifest = bootstrap::issue(
            &signer,
            &node.history.chain,
            &bootstrap::Commitments {
                coins: Some(info),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        let phone = dir.path().join("phone");
        let mut session=Session::create(&phone,Creation::Software{words:"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",passphrase:""},"Public fixture only!").unwrap();
        let key = bootstrap::public(signer.verifying_key());
        session.pin(&manifest, &key, now).unwrap();
        let mut tampered = coins.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(db::import_coins(&session, Cursor::new(&tampered)).is_err());
        let watch = session.watch().unwrap();
        let mut history = History::load(&phone, &watch).unwrap();
        assert!(!history.dir.join("import.part").exists());
        assert!(!history.dir.join("pruned.redb").exists());
        db::import_coins(&session, Cursor::new(&coins)).unwrap();
        assert!(db::import_coins(&session, Cursor::new(&coins)).is_err());
        let mut state = State::open(&phone, &history).unwrap();
        assert_eq!(state.at(), node.tip());
        let mut resumed = Vec::new();
        assert_eq!(state.export(&mut resumed).unwrap(), info);
        assert_eq!(resumed, coins);
        for raw in &BLOCKS[6..] {
            let b = Block::parse(raw).unwrap();
            history.extend(&[b.header]).unwrap();
            state.apply(&history, &b).unwrap();
        }
        let mut full = node;
        for raw in &BLOCKS[6..] {
            full.accept_bytes(raw).unwrap();
        }
        assert_eq!(state.at(), full.tip());
        assert_eq!(
            state.export(std::io::sink()).unwrap(),
            full.state.export(std::io::sink()).unwrap()
        );
    }
}
