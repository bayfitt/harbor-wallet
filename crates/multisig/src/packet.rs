//! Restricted, independently reviewable BIP174 PSBTv0 for sortedmulti.
//! Requires all inputs to use one policy. Reject unknown fields instead of
//! quietly dropping them or letting the signer interpret ambiguous metadata.
use super::{Derived, Error, Policy, Result, Signer};
use chain::{OutPoint, Transaction, TxOutput, Txid, sha256d};
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use wallet_policy::MAX_MONEY;

// Parser and serialized PSBT frame resource cap. This is independent of the
// consensus limit below, which uses BIP141 transaction weight units.
const MAX_FRAME: usize = 1_048_576;
const MAX_TRANSACTION_WEIGHT: usize = 4_000_000;
// Wallet packet resource limits, independent of Bitcoin consensus limits.
const MAX_INS: usize = 64;
const MAX_OUTS: usize = 32;
type Map = BTreeMap<Vec<u8>, Vec<u8>>;
type Partials = BTreeMap<[u8; 33], Vec<u8>>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub branch: u32,
    pub index: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub address: String,
    pub value: u64,
    /// Exact scriptPubKey from the unsigned transaction. OP_RETURN outputs have no address.
    pub script_pubkey: Vec<u8>,
    pub change_index: Option<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    pub txid: String,
    pub inputs: Vec<Input>,
    /// Prevout details bound to the same checked input ordering as `inputs`.
    pub input_details: Vec<ReviewedInput>,
    pub outputs: Vec<Output>,
    pub fee: u64,
    pub signatures: usize,
    pub required: usize,
    pub id: [u8; 32],
    pub size_bound: usize,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedInput {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub branch: u32,
    pub index: u32,
    pub script_pubkey: Vec<u8>,
    pub sequence: u32,
}
#[derive(Clone)]
pub struct Packet {
    policy: Policy,
    tx: Transaction,
    unsigned: Vec<u8>,
    inputs: Vec<Input>,
    scripts: Vec<Derived>,
    outputs: Vec<Output>,
    partials: Vec<Partials>,
    fee: u64,
}
fn sum<I: Iterator<Item = u64>>(mut values: I) -> Result<u64> {
    values.try_fold(0u64, |s, n| {
        s.checked_add(n)
            .filter(|m| *m <= MAX_MONEY && n > 0)
            .ok_or(Error::Amount)
    })
}
fn put_len(out: &mut Vec<u8>, n: usize) {
    if n < 253 {
        out.push(n as u8)
    } else if n <= 65535 {
        out.push(253);
        out.extend((n as u16).to_le_bytes())
    } else {
        out.push(254);
        out.extend((n as u32).to_le_bytes())
    }
}
fn compact_size_len(n: usize) -> usize {
    match n {
        0..=252 => 1,
        253..=65535 => 3,
        _ => 5,
    }
}
fn field(out: &mut Vec<u8>, data: &[u8]) {
    put_len(out, data.len());
    out.extend(data)
}
fn outpoint(out: &mut Vec<u8>, p: &OutPoint) {
    out.extend(p.txid.0.as_wire_bytes());
    out.extend(p.vout.to_le_bytes())
}
fn tx_out(out: &mut Vec<u8>, value: u64, script: &[u8]) {
    out.extend(value.to_le_bytes());
    field(out, script)
}
fn get_u32(slice: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(
        slice.try_into().map_err(|_| Error::Packet)?,
    ))
}
fn take<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (v, rest) = data.split_at_checked(len).ok_or(Error::Packet)?;
    *data = rest;
    Ok(v)
}
fn read_field<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = match take(data, 1)?[0] {
        n @ 0..=252 => n as usize,
        253 => {
            let n =
                u16::from_le_bytes(take(data, 2)?.try_into().map_err(|_| Error::Packet)?) as usize;
            if n < 253 {
                return Err(Error::Packet);
            }
            n
        }
        254 => {
            let n = get_u32(take(data, 4)?)? as usize;
            if n < 65536 {
                return Err(Error::Packet);
            }
            n
        }
        _ => return Err(Error::Packet),
    };
    take(data, len)
}
fn read_map(data: &mut &[u8]) -> Result<Map> {
    let mut m = Map::new();
    loop {
        let k = read_field(data)?;
        if k.is_empty() {
            return Ok(m);
        }
        if m.len() >= 48
            || k.len() > 34
            || m.insert(k.to_vec(), read_field(data)?.to_vec()).is_some()
        {
            return Err(Error::Packet);
        }
    }
}
fn put_map(out: &mut Vec<u8>, map: Map) {
    for (k, v) in map {
        field(out, &k);
        field(out, &v)
    }
    out.push(0)
}
fn entry(ty: u8, k: &[u8]) -> Vec<u8> {
    let mut key = vec![ty];
    key.extend(k);
    key
}
fn origins(m: &mut Map, tag: u8, d: &Derived) {
    for (k, v) in &d.origins {
        m.insert(entry(tag, k), v.clone());
    }
}
fn hint(m: &Map, tag: u8) -> Result<(u32, u32)> {
    let (_, v) = m
        .iter()
        .find(|(k, _)| k.len() == 34 && k[0] == tag)
        .ok_or(Error::Mismatch)?;
    if !matches!(v.len(), 16 | 28) {
        return Err(Error::Mismatch);
    }
    Ok((
        get_u32(&v[v.len() - 8..v.len() - 4])?,
        get_u32(&v[v.len() - 4..])?,
    ))
}
impl Packet {
    /// Build one transaction with an explicit fee and exactly one payee.
    /// Dust-sized change is rejected. Re-enter the amount or fee to sweep.
    pub fn payment(
        policy: &Policy,
        inputs: &[Input],
        recipient: &str,
        amount: u64,
        fee: u64,
        change_index: u32,
    ) -> Result<Self> {
        Self::payment_with_data(policy, inputs, recipient, amount, fee, change_index, &[])
    }

    /// Build a payment with zero-value OP_RETURN outputs. Their scripts are preserved verbatim
    /// and become public if mined.
    pub fn payment_with_data(
        policy: &Policy,
        inputs: &[Input],
        recipient: &str,
        amount: u64,
        fee: u64,
        change_index: u32,
        data_scripts: &[&[u8]],
    ) -> Result<Self> {
        if inputs.is_empty() || inputs.len() > MAX_INS || amount < 330 || fee == 0 {
            return Err(Error::Amount);
        }
        if data_scripts.len() + 1 > MAX_OUTS
            || data_scripts
                .iter()
                .any(|script| script.first() != Some(&0x6a) || script.len() > MAX_FRAME)
        {
            return Err(Error::Packet);
        }
        let funds = sum(inputs.iter().map(|i| i.value))?;
        let rest =
            wallet_policy::available_change(funds, amount, fee, MAX_MONEY).ok_or(Error::Amount)?;
        if (1..330).contains(&rest) {
            return Err(Error::Amount);
        }
        if data_scripts.len() + 1 + usize::from(rest > 0) > MAX_OUTS {
            return Err(Error::Packet);
        }
        let mut raw = 2i32.to_le_bytes().to_vec();
        put_len(&mut raw, inputs.len());
        for coin in inputs {
            let prev = OutPoint {
                txid: Txid::from_display_hex(&coin.txid).map_err(|_| Error::Packet)?,
                vout: coin.vout,
            };
            outpoint(&mut raw, &prev);
            raw.push(0);
            raw.extend(0xfffffffdu32.to_le_bytes());
        }
        let mut changes = vec![None; 1 + data_scripts.len()];
        put_len(&mut raw, changes.len() + usize::from(rest > 0));
        tx_out(
            &mut raw,
            amount,
            &wallet_keys::testnet_address_to_script_pubkey(recipient)?,
        );
        for script in data_scripts {
            tx_out(&mut raw, 0, script);
        }
        if rest > 0 {
            tx_out(
                &mut raw,
                rest,
                &policy.derive(1, change_index)?.script_pubkey,
            );
            changes.push(Some(change_index));
        }
        raw.extend(0u32.to_le_bytes());
        Self::checked(policy, raw, inputs.to_vec(), changes)
    }
    fn checked(
        policy: &Policy,
        unsigned: Vec<u8>,
        inputs: Vec<Input>,
        changes: Vec<Option<u32>>,
    ) -> Result<Self> {
        let tx = Transaction::parse_with_limit(&unsigned, MAX_FRAME).map_err(|_| Error::Packet)?;
        if tx.version != 2
            || tx.lock_time != 0
            || tx.has_witness()
            || tx.inputs.len() != inputs.len()
            || tx.outputs.len() != changes.len()
            || inputs.is_empty()
            || inputs.len() > MAX_INS
            || changes.is_empty()
            || changes.len() > MAX_OUTS
            || changes.iter().flatten().count() > 1
        {
            return Err(Error::Packet);
        }
        let mut seen = HashSet::new();
        let mut scripts = Vec::new();
        for (i, c) in tx.inputs.iter().zip(&inputs) {
            let p = &i.previous_output;
            if !i.script_sig.is_empty()
                || !matches!(i.sequence, 0xffff_fffd..=0xffff_ffff)
                || !seen.insert(*p)
                || c.txid != p.txid.to_string()
                || c.vout != p.vout
                || p.vout == u32::MAX
            {
                return Err(Error::Packet);
            }
            scripts.push(policy.derive(c.branch, c.index)?);
        }
        let mut outputs = Vec::new();
        for (
            TxOutput {
                value_sats,
                script_pubkey,
            },
            change_index,
        ) in tx.outputs.iter().zip(changes)
        {
            if let Some(n) = change_index
                && policy.derive(1, n)?.script_pubkey != *script_pubkey
            {
                return Err(Error::Mismatch);
            }
            let address = if script_pubkey.first() == Some(&0x6a) {
                if *value_sats != 0 || change_index.is_some() {
                    return Err(Error::Packet);
                }
                String::new()
            } else {
                if *value_sats == 0 {
                    return Err(Error::Amount);
                }
                wallet_keys::script_pubkey_to_testnet_address(script_pubkey)?
            };
            outputs.push(Output {
                address,
                value: *value_sats,
                script_pubkey: script_pubkey.clone(),
                change_index,
            });
        }
        let debit = sum(inputs.iter().map(|i| i.value))?;
        let credit = outputs.iter().try_fold(0u64, |total, output| {
            total
                .checked_add(output.value)
                .filter(|value| *value <= MAX_MONEY)
                .ok_or(Error::Amount)
        })?;
        let fee = debit
            .checked_sub(credit)
            .filter(|f| *f > 0 && *f <= 100_000)
            .ok_or(Error::Amount)?;
        let partials = vec![Partials::new(); inputs.len()];
        Ok(Self {
            policy: policy.clone(),
            tx,
            unsigned,
            inputs,
            scripts,
            outputs,
            partials,
            fee,
        })
    }
    fn input_map(&self, n: usize) -> Map {
        let mut m = Map::new();
        let d = &self.scripts[n];
        let mut prev = Vec::new();
        tx_out(&mut prev, self.inputs[n].value, &d.script_pubkey);
        m.insert(vec![1], prev);
        for (k, v) in &self.partials[n] {
            m.insert(entry(2, k), v.clone());
        }
        m.insert(vec![3], 1u32.to_le_bytes().to_vec());
        m.insert(vec![5], d.witness_script.clone());
        origins(&mut m, 6, d);
        m
    }
    fn output_map(&self, n: usize) -> Result<Map> {
        let mut m = Map::new();
        if let Some(index) = self.outputs[n].change_index {
            let d = self.policy.derive(1, index)?;
            origins(&mut m, 2, &d);
            m.insert(vec![1], d.witness_script);
        }
        Ok(m)
    }
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let mut wire = b"psbt\xff".to_vec();
        put_map(&mut wire, Map::from([(vec![0], self.unsigned.clone())]));
        for n in 0..self.inputs.len() {
            put_map(&mut wire, self.input_map(n))
        }
        for n in 0..self.outputs.len() {
            put_map(&mut wire, self.output_map(n)?)
        }
        if wire.len() > MAX_FRAME {
            return Err(Error::Packet);
        }
        Ok(wire)
    }
    /// Reconstruct all input/output fields from the policy and transaction.
    /// PSBT keypath hints are not accepted until their scripts and origins match.
    pub fn parse(policy: &Policy, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_FRAME {
            return Err(Error::Packet);
        }
        let mut data = bytes.strip_prefix(b"psbt\xff").ok_or(Error::Packet)?;
        let mut global = read_map(&mut data)?;
        let raw = global.remove(&vec![0]).ok_or(Error::Packet)?;
        if !global.is_empty() {
            return Err(Error::Packet);
        }
        let tx = Transaction::parse_with_limit(&raw, MAX_FRAME).map_err(|_| Error::Packet)?;
        if tx.inputs.len() > MAX_INS || tx.outputs.len() > MAX_OUTS {
            return Err(Error::Packet);
        }
        let mut inputs = Vec::new();
        let mut maps = Vec::new();
        for item in &tx.inputs {
            let mut map = read_map(&mut data)?;
            let witness = map.get(&vec![1]).ok_or(Error::Packet)?;
            let value = u64::from_le_bytes(
                witness
                    .get(..8)
                    .ok_or(Error::Packet)?
                    .try_into()
                    .map_err(|_| Error::Packet)?,
            );
            let (branch, index) = hint(&map, 6)?;
            inputs.push(Input {
                txid: item.previous_output.txid.to_string(),
                vout: item.previous_output.vout,
                value,
                branch,
                index,
            });
            map.entry(vec![3])
                .or_insert_with(|| 1u32.to_le_bytes().to_vec());
            // Non-witness UTXO is redundant for segwit v0. Check the amount,
            // script, outpoint and txid before removing it from our template.
            if let Some(prev_raw) = map.remove(&vec![0]) {
                let prev = Transaction::parse_with_limit(&prev_raw, MAX_FRAME)
                    .map_err(|_| Error::Packet)?;
                let out = prev
                    .outputs
                    .get(item.previous_output.vout as usize)
                    .ok_or(Error::Mismatch)?;
                let mut serialized = Vec::new();
                tx_out(&mut serialized, out.value_sats, &out.script_pubkey);
                if prev.txid != item.previous_output.txid || map.get(&vec![1]) != Some(&serialized)
                {
                    return Err(Error::Mismatch);
                }
            }
            maps.push(map);
        }
        let mut changes = Vec::new();
        let mut outmaps = Vec::new();
        for _ in &tx.outputs {
            let map = read_map(&mut data)?;
            changes.push(if map.is_empty() {
                None
            } else {
                let (b, i) = hint(&map, 2)?;
                if b != 1 {
                    return Err(Error::Mismatch);
                }
                Some(i)
            });
            outmaps.push(map);
        }
        if !data.is_empty() {
            return Err(Error::Packet);
        }
        let mut packet = Self::checked(policy, raw, inputs, changes)?;
        for (n, map) in maps.into_iter().enumerate() {
            for (k, v) in &map {
                if k[0] == 2 {
                    let key = k[1..].try_into().map_err(|_| Error::Signature)?;
                    packet.add_signature(n, key, v)?;
                }
            }
            if map != packet.input_map(n) {
                return Err(Error::Mismatch);
            }
        }
        for (n, map) in outmaps.into_iter().enumerate() {
            if map != packet.output_map(n)? {
                return Err(Error::Mismatch);
            }
        }
        Ok(packet)
    }

    /// BIP143 with SIGHASH_ALL and no ANYONECANPAY. This wallet only signs
    /// scripts it derived. None can contain an OP_CODESEPARATOR instruction.
    fn digest(&self, n: usize) -> [u8; 32] {
        let input = &self.tx.inputs[n];
        let mut prev = Vec::new();
        let mut seq = Vec::new();
        for i in &self.tx.inputs {
            outpoint(&mut prev, &i.previous_output);
            seq.extend(i.sequence.to_le_bytes());
        }
        let mut outs = Vec::new();
        for o in &self.tx.outputs {
            tx_out(&mut outs, o.value_sats, &o.script_pubkey)
        }
        let mut bytes = self.tx.version.to_le_bytes().to_vec();
        bytes.extend(sha256d(&prev).0);
        bytes.extend(sha256d(&seq).0);
        outpoint(&mut bytes, &input.previous_output);
        field(&mut bytes, &self.scripts[n].witness_script);
        bytes.extend(self.inputs[n].value.to_le_bytes());
        bytes.extend(input.sequence.to_le_bytes());
        bytes.extend(sha256d(&outs).0);
        bytes.extend(self.tx.lock_time.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        sha256d(&bytes).0
    }
    fn add_signature(&mut self, n: usize, key: [u8; 33], encoded: &[u8]) -> Result<()> {
        if !self.scripts[n].origins.contains_key(&key)
            || encoded.len() > 73
            || self.partials[n].contains_key(&key)
        {
            return Err(Error::Signature);
        }
        let der = encoded.strip_suffix(&[1]).ok_or(Error::Signature)?;
        let sig = Signature::from_der(der).map_err(|_| Error::Signature)?;
        if !wallet_policy::canonical_signature_s(&sig.to_bytes())
            || sig.normalize_s() != sig
            || sig.to_der().as_bytes() != der
        {
            return Err(Error::Signature);
        }
        let vk = VerifyingKey::from_sec1_bytes(&key).map_err(|_| Error::Signature)?;
        vk.verify_prehash(&self.digest(n), &sig)
            .map_err(|_| Error::Signature)?;
        self.partials[n].insert(key, encoded.to_vec());
        Ok(())
    }
    pub fn review(&self) -> Result<Review> {
        let required = self.policy.threshold() as usize;
        if self.minimum_final_weight()? > MAX_TRANSACTION_WEIGHT {
            return Err(Error::Packet);
        }
        let witness_bytes = 2 + self
            .scripts
            .iter()
            .map(|s| {
                let len = s.witness_script.len();
                2 + required * 74 + len + if len < 253 { 1 } else { 3 }
            })
            .sum::<usize>();
        Ok(Review {
            txid: self.tx.txid.to_string(),
            inputs: self.inputs.clone(),
            input_details: self
                .inputs
                .iter()
                .zip(&self.tx.inputs)
                .zip(&self.scripts)
                .map(|((input, txin), derived)| ReviewedInput {
                    txid: input.txid.clone(),
                    vout: input.vout,
                    value: input.value,
                    branch: input.branch,
                    index: input.index,
                    script_pubkey: derived.script_pubkey.clone(),
                    sequence: txin.sequence,
                })
                .collect(),
            outputs: self.outputs.clone(),
            fee: self.fee,
            signatures: self
                .partials
                .iter()
                .map(BTreeMap::len)
                .min()
                .unwrap_or_default(),
            required,
            id: Sha256::digest(self.serialize()?).into(),
            size_bound: self.unsigned.len() + witness_bytes.div_ceil(4),
        })
    }
    pub fn sign(&self, signer: &Signer, reviewed: [u8; 32]) -> Result<Self> {
        if self.review()?.id != reviewed {
            return Err(Error::Review);
        }
        if !self.policy.has_signer(signer) {
            return Err(Error::Mismatch);
        }
        let mut signed = self.clone();
        for (n, input) in self.inputs.iter().enumerate() {
            let key = signer.derive_public_key(input.branch, input.index)?;
            let compact = signer.sign_digest(input.branch, input.index, self.digest(n))?;
            let sig = Signature::from_slice(&compact).map_err(|_| Error::Signature)?;
            let mut der = sig.normalize_s().to_der().as_bytes().to_vec();
            der.push(1);
            signed.add_signature(n, key, &der)?;
        }
        let review = signed.review()?;
        if review.signatures >= review.required {
            // The review estimate is exact once every input has its threshold
            // signatures. Extract also checks the final serialized bytes.
            signed.extract()?;
        }
        Ok(signed)
    }
    pub fn combine(&self, other: &Self) -> Result<Self> {
        if self.unsigned != other.unsigned
            || self.inputs != other.inputs
            || self.scripts != other.scripts
            || self.outputs != other.outputs
        {
            return Err(Error::Mismatch);
        }
        let mut out = self.clone();
        for (n, part) in other.partials.iter().enumerate() {
            for (key, signature) in part {
                if out.partials[n].get(key) != Some(signature) {
                    out.add_signature(n, *key, signature)?
                }
            }
        }
        Ok(out)
    }
    pub fn extract(&self) -> Result<Vec<u8>> {
        let threshold = self.policy.threshold() as usize;
        let last = self.unsigned.len() - 4;
        let mut raw = self.unsigned[..4].to_vec();
        raw.extend([0, 1]);
        raw.extend(&self.unsigned[4..last]);
        for (n, p) in self.partials.iter().enumerate() {
            if p.len() < threshold {
                return Err(Error::Pending);
            }
            put_len(&mut raw, threshold + 2);
            raw.push(0); // NULLDUMMY for CHECKMULTISIG.
            // BTreeMap iteration matches BIP67 order, including nonadjacent keys.
            for sig in p.values().take(threshold) {
                field(&mut raw, sig)
            }
            field(&mut raw, &self.scripts[n].witness_script);
        }
        raw.extend(&self.unsigned[last..]);
        let signed = Transaction::parse_with_limit(&raw, MAX_FRAME).map_err(|_| Error::Packet)?;
        if signed.txid != self.tx.txid || !signed.has_witness() {
            return Err(Error::Mismatch);
        }
        // BIP141 weight = 4 * stripped size + witness serialization delta.
        // The PSBT/raw frame cap above is a separate resource bound.
        let weight = self
            .unsigned
            .len()
            .checked_mul(4)
            .and_then(|base| {
                raw.len()
                    .checked_sub(self.unsigned.len())
                    .and_then(|witness_delta| base.checked_add(witness_delta))
            })
            .ok_or(Error::Packet)?;
        if weight > MAX_TRANSACTION_WEIGHT {
            return Err(Error::Packet);
        }
        Ok(raw)
    }

    /// Lower bound on final BIP141 weight. Existing signatures use their exact
    /// serialized lengths. Missing signatures contribute only their one-byte
    /// empty-length prefix, so this can reject impossible transactions early
    /// without rejecting one whose eventual signatures are short.
    fn minimum_final_weight(&self) -> Result<usize> {
        let threshold = self.policy.threshold() as usize;
        let mut witness_bytes = 2usize; // marker and flag
        for (partials, derived) in self.partials.iter().zip(&self.scripts) {
            let mut input_witness = compact_size_len(threshold + 2)
                .checked_add(1) // empty CHECKMULTISIG dummy
                .ok_or(Error::Packet)?;
            let mut present = 0usize;
            for signature in partials.values().take(threshold) {
                let item_size = compact_size_len(signature.len())
                    .checked_add(signature.len())
                    .ok_or(Error::Packet)?;
                input_witness = input_witness.checked_add(item_size).ok_or(Error::Packet)?;
                present += 1;
            }
            input_witness = input_witness
                .checked_add(threshold.saturating_sub(present)) // minimum signature prefixes
                .and_then(|size| size.checked_add(compact_size_len(derived.witness_script.len())))
                .and_then(|size| size.checked_add(derived.witness_script.len()))
                .ok_or(Error::Packet)?;
            witness_bytes = witness_bytes
                .checked_add(input_witness)
                .ok_or(Error::Packet)?;
        }
        self.unsigned
            .len()
            .checked_mul(4)
            .and_then(|base| base.checked_add(witness_bytes))
            .ok_or(Error::Packet)
    }
}
