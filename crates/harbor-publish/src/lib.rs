//! Offline publisher for a locally validated Bitcoin block archive.
//!
//! This tool never connects to a peer. It replays local raw blocks from the
//! selected profile's genesis, validates headers and blocks, then writes
//! BIP158 basic filters and proof-node evidence beside each block.
#![forbid(unsafe_code)]

use chain::{
    Block, Hash256, Network, OutPoint, Txid,
    filter::{BasicFilter, FilterHeaderChain, filter_header},
    headers::{BlockHeader, HeaderChain},
};
use proof_node::{Evidence, bridge::Bridge};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

pub const MAX_HEIGHT: u32 = 10_000_000;
pub const MAX_BATCH_BLOCKS: u32 = 10_000;
const DEFAULT_BATCH_BLOCKS: u32 = 100;
const MAX_FILTER_BYTES: usize = 2_000_000;
const INPUT_SUFFIX: &str = ".block";
const HEADERS_FILE: &str = "headers.bin";
const FILTER_HEADERS_FILE: &str = "filter-headers.bin";

#[derive(Debug, Error)]
pub enum Error {
    #[error("Local archive storage failed: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Chain(#[from] chain::Error),
    #[error(transparent)]
    Proof(#[from] proof_node::Error),
    #[error("Input must contain contiguous 8-digit block files starting at 00000000.block")]
    InputSequence,
    #[error("Input directory has no raw block files")]
    NoInput,
    #[error("Input path and output path must be different directories")]
    SameDirectory,
    #[error("Publisher output is not a private local directory")]
    OutputDirectory,
    #[error("Another publisher is using this archive")]
    Busy,
    #[error("Batch size must be between 1 and {MAX_BATCH_BLOCKS}")]
    BatchSize,
    #[error("Block height exceeds the local archive limit of {MAX_HEIGHT}")]
    HeightLimit,
    #[error("Selected profile genesis block is missing or inconsistent")]
    Genesis,
    #[error("The existing archive disagrees with validated input data")]
    InconsistentArchive,
    #[error("BIP158 inputs do not line up with the validated block evidence")]
    FilterInputs,
    #[error("Expected output record is missing or has an invalid width")]
    FlatFile,
    #[error("System clock is before the Unix epoch")]
    Clock,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug)]
pub struct PublishConfig {
    pub input_dir: PathBuf,
    pub output_dir: PathBuf,
    /// Number of new height records to publish in this invocation.
    pub batch_size: u32,
    /// Timestamp context for header future-time validation.
    pub adjusted_time: u64,
}

impl PublishConfig {
    pub fn new(input_dir: impl Into<PathBuf>, output_dir: impl Into<PathBuf>) -> Result<Self> {
        Ok(Self {
            input_dir: input_dir.into(),
            output_dir: output_dir.into(),
            batch_size: DEFAULT_BATCH_BLOCKS,
            adjusted_time: now()?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunReport {
    pub network: Network,
    pub processed_blocks: u32,
    pub tip_height: u32,
    pub complete: bool,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)?
        .as_secs())
}

/// Validate the local input prefix, replay prior records to rebuild the proof
/// bridge, and publish up to `batch_size` new heights. Existing files are
/// compared byte-for-byte and never silently replaced.
pub fn publish(config: &PublishConfig) -> Result<RunReport> {
    if config.batch_size == 0 || config.batch_size > MAX_BATCH_BLOCKS {
        return Err(Error::BatchSize);
    }
    let input_dir = config.input_dir.canonicalize()?;
    if !fs::metadata(&input_dir)?.is_dir() {
        return Err(Error::InputSequence);
    }
    let input_count = input_block_count(&input_dir)?;
    let output_dir = prepare_output_dir(&config.output_dir)?;
    if input_dir == output_dir {
        return Err(Error::SameDirectory);
    }
    let _lock = acquire_lock(&output_dir)?;

    let headers_path = output_dir.join(HEADERS_FILE);
    let filter_headers_path = output_dir.join(FILTER_HEADERS_FILE);
    let existing_headers = flat_record_count(&headers_path, 80)?;
    let existing_filter_headers = flat_record_count(&filter_headers_path, 32)?;
    if existing_headers != existing_filter_headers || existing_headers > input_count {
        return Err(Error::FlatFile);
    }

    let target_count = input_count.min(
        existing_headers
            .checked_add(config.batch_size)
            .ok_or(Error::HeightLimit)?,
    );
    let network = Network::active();
    let mut headers = HeaderChain::for_network(network)?;
    let mut filters = FilterHeaderChain::for_network(network);
    let mut bridge = Bridge::default();

    let mut prior_headers = if existing_headers == 0 {
        None
    } else {
        Some(File::open(&headers_path)?)
    };
    let mut prior_filter_headers = if existing_filter_headers == 0 {
        None
    } else {
        Some(File::open(&filter_headers_path)?)
    };
    let mut header_output = open_flat_writer(&headers_path)?;
    let mut filter_header_output = open_flat_writer(&filter_headers_path)?;
    let mut published_count = existing_headers;

    for height in 0..target_count {
        let raw_block = read_limited(
            &input_dir.join(block_name(height)),
            chain::block::MAX_BLOCK_BYTES,
        )?;
        let block = Block::parse(&raw_block)?;
        let evidence = if height == 0 {
            validate_genesis(&block, network)?;
            None
        } else {
            headers.append(block.header, config.adjusted_time)?;
            let proof = bridge.process(&headers, &block)?;
            if proof.height() != height || proof.block() != block.hash() {
                return Err(Error::InconsistentArchive);
            }
            Some(proof)
        };

        let elements = filter_elements(&block, evidence.as_ref())?;
        let filter = BasicFilter::build(block.hash(), &elements)?;
        if filter.as_bytes().len() > MAX_FILTER_BYTES {
            return Err(Error::InconsistentArchive);
        }
        let previous_filter_header = filters
            .tip()
            .map(|(_, _, header)| header)
            .unwrap_or(Hash256::ZERO);
        let filter_hash = filter.filter_hash();
        let claimed_filter_header = filter_header(filter_hash, previous_filter_header);
        let entry = headers.at_height(height).ok_or(Error::FlatFile)?;
        let filter_header = filters.append(entry, filter_hash, claimed_filter_header)?;

        let header_bytes = block.header.serialize();
        let filter_header_bytes = filter_header.0;
        let proof_bytes = evidence.map(|proof| proof.encode()).transpose()?;
        let committed = height < existing_headers;

        if committed {
            compare_flat_record(
                prior_headers.as_mut().ok_or(Error::FlatFile)?,
                height,
                &header_bytes,
            )?;
            compare_flat_record(
                prior_filter_headers.as_mut().ok_or(Error::FlatFile)?,
                height,
                &filter_header_bytes,
            )?;
        }

        store_artifact(
            &output_dir,
            height,
            "block",
            &raw_block,
            chain::block::MAX_BLOCK_BYTES,
            committed,
        )?;
        store_artifact(
            &output_dir,
            height,
            "filter",
            filter.as_bytes(),
            MAX_FILTER_BYTES,
            committed,
        )?;
        match proof_bytes {
            Some(proof) => store_artifact(
                &output_dir,
                height,
                "proof",
                &proof,
                proof_node::MAX_EVIDENCE,
                committed,
            )?,
            None => match fs::symlink_metadata(artifact_path(&output_dir, height, "proof")) {
                Ok(_) => return Err(Error::InconsistentArchive),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            },
        }

        if !committed {
            append_record(&mut header_output, height, 80, &header_bytes)?;
            append_record(&mut filter_header_output, height, 32, &filter_header_bytes)?;
            published_count = published_count.checked_add(1).ok_or(Error::HeightLimit)?;
        }
    }

    header_output.sync_all()?;
    filter_header_output.sync_all()?;
    File::open(&output_dir)?.sync_all()?;

    Ok(RunReport {
        network,
        processed_blocks: published_count - existing_headers,
        tip_height: target_count - 1,
        complete: target_count == input_count,
    })
}

fn validate_genesis(block: &Block, network: Network) -> Result<()> {
    if block.header != BlockHeader::for_network(network)
        || block.hash() != network.params().genesis_hash
        || block.transactions.len() != 1
    {
        return Err(Error::Genesis);
    }
    let coinbase = &block.transactions[0];
    if coinbase.inputs.len() != 1
        || coinbase.inputs[0].previous_output.txid != Txid(Hash256::ZERO)
        || coinbase.inputs[0].previous_output.vout != u32::MAX
    {
        return Err(Error::Genesis);
    }
    Ok(())
}

/// Build the BIP158 element list. External inputs come from validated proof
/// evidence; spends of outputs created earlier in this block use those local
/// output scripts. Coinbase's null input is excluded.
fn filter_elements(block: &Block, evidence: Option<&Evidence>) -> Result<Vec<Vec<u8>>> {
    let mut external_scripts = evidence
        .map(|proof| {
            proof
                .previous_output_scripts()
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
        .into_iter();
    let mut elements = Vec::new();
    let mut same_block = HashMap::<OutPoint, Vec<u8>>::new();

    for (tx_index, tx) in block.transactions.iter().enumerate() {
        if tx_index != 0 {
            for input in &tx.inputs {
                let script = match same_block.remove(&input.previous_output) {
                    Some(script) => script,
                    None => external_scripts.next().ok_or(Error::FilterInputs)?,
                };
                add_filter_element(&mut elements, &script);
            }
        }
        for (vout, output) in tx.outputs.iter().enumerate() {
            let outpoint = OutPoint {
                txid: tx.txid,
                vout: u32::try_from(vout).map_err(|_| Error::FilterInputs)?,
            };
            if same_block
                .insert(outpoint, output.script_pubkey.clone())
                .is_some()
            {
                return Err(Error::FilterInputs);
            }
            add_filter_element(&mut elements, &output.script_pubkey);
        }
    }
    if external_scripts.next().is_some() {
        return Err(Error::FilterInputs);
    }
    Ok(elements)
}

fn add_filter_element(elements: &mut Vec<Vec<u8>>, script: &[u8]) {
    if script.first() != Some(&0x6a) {
        elements.push(script.to_vec());
    }
}

fn input_block_count(input_dir: &Path) -> Result<u32> {
    let mut count = 0u64;
    let mut min_height = None::<u32>;
    let mut max_height = None::<u32>;
    for entry in fs::read_dir(input_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.ends_with(INPUT_SUFFIX) {
            continue;
        }
        let digits = name
            .strip_suffix(INPUT_SUFFIX)
            .ok_or(Error::InputSequence)?;
        if digits.len() != 8 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InputSequence);
        }
        let height = digits.parse::<u32>().map_err(|_| Error::HeightLimit)?;
        if height > MAX_HEIGHT || !entry.file_type()?.is_file() {
            return Err(Error::HeightLimit);
        }
        count = count.checked_add(1).ok_or(Error::HeightLimit)?;
        min_height = Some(min_height.map_or(height, |current| current.min(height)));
        max_height = Some(max_height.map_or(height, |current| current.max(height)));
    }
    let Some(max_height) = max_height else {
        return Err(Error::NoInput);
    };
    if min_height != Some(0) || count != u64::from(max_height) + 1 {
        return Err(Error::InputSequence);
    }
    u32::try_from(count).map_err(|_| Error::HeightLimit)
}

fn block_name(height: u32) -> String {
    format!("{height:08}.block")
}

fn artifact_path(output_dir: &Path, height: u32, extension: &str) -> PathBuf {
    output_dir.join(format!("{height:08}.{extension}"))
}

fn prepare_output_dir(path: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir() || metadata.permissions().mode() & 0o077 != 0 {
                return Err(Error::OutputDirectory);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            fs::create_dir_all(parent)?;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700).create(path)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(path.canonicalize()?)
}

fn acquire_lock(output_dir: &Path) -> Result<File> {
    let path = output_dir.join("publisher.lock");
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_file() => {}
        Ok(_) => return Err(Error::OutputDirectory),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.try_lock().map_err(|_| Error::Busy)?;
    Ok(file)
}

fn flat_record_count(path: &Path, width: u64) -> Result<u32> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() || !metadata.len().is_multiple_of(width) {
        return Err(Error::FlatFile);
    }
    let records = metadata.len() / width;
    if records > u64::from(MAX_HEIGHT) + 1 {
        return Err(Error::HeightLimit);
    }
    u32::try_from(records).map_err(|_| Error::HeightLimit)
}

fn open_flat_writer(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

fn compare_flat_record(file: &mut File, height: u32, expected: &[u8]) -> Result<()> {
    let offset = u64::from(height)
        .checked_mul(expected.len() as u64)
        .ok_or(Error::HeightLimit)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut actual = vec![0u8; expected.len()];
    file.read_exact(&mut actual)?;
    if actual != expected {
        return Err(Error::InconsistentArchive);
    }
    Ok(())
}

fn append_record(file: &mut File, height: u32, width: u64, record: &[u8]) -> Result<()> {
    let expected_len = u64::from(height)
        .checked_mul(width)
        .ok_or(Error::HeightLimit)?;
    if file.metadata()?.len() != expected_len || record.len() as u64 != width {
        return Err(Error::FlatFile);
    }
    file.write_all(record)?;
    Ok(())
}

fn store_artifact(
    output_dir: &Path,
    height: u32,
    extension: &str,
    expected: &[u8],
    max_size: usize,
    committed: bool,
) -> Result<()> {
    let path = artifact_path(output_dir, height, extension);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() || metadata.len() > max_size as u64 {
                return Err(Error::InconsistentArchive);
            }
            let actual = read_limited(&path, max_size)?;
            if actual != expected {
                return Err(Error::InconsistentArchive);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if committed {
                return Err(Error::InconsistentArchive);
            }
            atomic_write(&path, expected)
        }
        Err(error) => Err(error.into()),
    }
}

fn read_limited(path: &Path, max_size: usize) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() > max_size as u64 {
        return Err(Error::InconsistentArchive);
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::InconsistentArchive);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_size as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_size {
        return Err(Error::InconsistentArchive);
    }
    Ok(bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    static TEMP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = path.parent().ok_or(Error::OutputDirectory)?;
    let file_name = path
        .file_name()
        .ok_or(Error::OutputDirectory)?
        .to_string_lossy();
    let sequence = TEMP_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{sequence}",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)?;
    file.write_all(bytes)?;
    file.flush()?;
    drop(file);
    fs::rename(&temp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_inventory_requires_a_contiguous_genesis_prefix() {
        let root = tempfile::tempdir().unwrap();
        assert!(matches!(
            input_block_count(root.path()),
            Err(Error::NoInput)
        ));
        fs::write(root.path().join("00000000.block"), [1]).unwrap();
        fs::write(root.path().join("00000002.block"), [1]).unwrap();
        assert!(matches!(
            input_block_count(root.path()),
            Err(Error::InputSequence)
        ));
        fs::write(root.path().join("00000001.block"), [1]).unwrap();
        assert_eq!(input_block_count(root.path()).unwrap(), 3);
    }

    #[test]
    fn output_directory_must_already_be_private_if_it_exists() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("public-chain");
        fs::create_dir(&output).unwrap();
        fs::set_permissions(&output, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            prepare_output_dir(&output),
            Err(Error::OutputDirectory)
        ));
        fs::set_permissions(&output, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(prepare_output_dir(&output).unwrap(), output);
    }

    #[test]
    fn same_block_spend_scripts_are_included_in_the_filter_elements() {
        let coinbase = hex::decode(concat!(
            "0100000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffff0101ffffffff01",
            "01000000000000000160",
            "00000000"
        ))
        .unwrap();
        let coinbase_tx = chain::Transaction::parse(&coinbase).unwrap();
        let spend = {
            let mut raw = hex::decode("0100000001").unwrap();
            raw.extend_from_slice(&coinbase_tx.txid.0.0);
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 1]);
            raw.extend_from_slice(&1u64.to_le_bytes());
            raw.extend_from_slice(&[1, 0x52]);
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw
        };
        let spend_tx = chain::Transaction::parse(&spend).unwrap();
        let root =
            chain::block::compute_merkle_root(&[coinbase_tx.txid.0, spend_tx.txid.0]).unwrap();
        let mut header_bytes = [0u8; 80];
        header_bytes[..4].copy_from_slice(&1i32.to_le_bytes());
        header_bytes[36..68].copy_from_slice(&root.0);
        let header = BlockHeader::parse(&header_bytes).unwrap();
        let mut raw_block = header.serialize().to_vec();
        raw_block.push(2);
        raw_block.extend(coinbase);
        raw_block.extend(spend);
        let block = Block::parse(&raw_block).unwrap();

        let elements = filter_elements(&block, None).unwrap();
        assert_eq!(elements, [vec![0x60], vec![0x60], vec![0x52]]);
    }

    #[cfg(not(any(feature = "mainnet", feature = "signet", feature = "regtest")))]
    #[test]
    fn proof_bridge_evidence_drives_filter_and_sidecar_generation() {
        let mut headers = HeaderChain::for_network(Network::Testnet4).unwrap();
        let mut bridge = Bridge::default();
        let root = tempfile::tempdir().unwrap();
        let output = prepare_output_dir(&root.path().join("public-chain")).unwrap();
        let blocks: [&[u8]; 8] = [
            include_bytes!("../../../fixtures/testnet4/block-1.bin"),
            include_bytes!("../../../fixtures/testnet4/block-2.bin"),
            include_bytes!("../../../fixtures/testnet4/block-3.bin"),
            include_bytes!("../../../fixtures/testnet4/block-4.bin"),
            include_bytes!("../../../fixtures/testnet4/block-5.bin"),
            include_bytes!("../../../fixtures/testnet4/block-6.bin"),
            include_bytes!("../../../fixtures/testnet4/block-7.bin"),
            include_bytes!("../../../fixtures/testnet4/block-8.bin"),
        ];
        for (index, raw) in blocks.into_iter().enumerate() {
            let height = index as u32 + 1;
            let block = Block::parse(raw).unwrap();
            headers.append(block.header, 1_790_000_000).unwrap();
            let evidence = bridge.process(&headers, &block).unwrap();
            assert_eq!(evidence.height(), height);
            assert_eq!(
                evidence.previous_output_scripts().len(),
                evidence.previous_outputs()
            );
            let filter = BasicFilter::build(
                block.hash(),
                &filter_elements(&block, Some(&evidence)).unwrap(),
            )
            .unwrap();
            assert!(!filter.as_bytes().is_empty());
            let encoded = evidence.encode().unwrap();
            assert_eq!(Evidence::parse(&encoded).unwrap(), evidence);
            store_artifact(
                &output,
                height,
                "proof",
                &encoded,
                proof_node::MAX_EVIDENCE,
                false,
            )
            .unwrap();
            assert_eq!(
                read_limited(
                    &artifact_path(&output, height, "proof"),
                    proof_node::MAX_EVIDENCE
                )
                .unwrap(),
                encoded
            );
        }
    }

    #[cfg(feature = "mainnet")]
    #[test]
    fn mainnet_genesis_publishes_its_profile_filter_and_restarts() {
        const COINBASE: &str = concat!(
            "0100000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f3230303920",
            "4368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420",
            "666f722062616e6b73ffffffff01",
            "00f2052a01000000",
            "434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649",
            "f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac",
            "00000000"
        );
        let root = tempfile::tempdir().unwrap();
        let input = root.path().join("input");
        let output = root.path().join("public-chain");
        fs::create_dir(&input).unwrap();
        let mut raw = BlockHeader::for_network(Network::Mainnet)
            .serialize()
            .to_vec();
        raw.push(1);
        raw.extend(hex::decode(COINBASE).unwrap());
        let bad_input = root.path().join("bad-input");
        let bad_output = root.path().join("bad-public-chain");
        fs::create_dir(&bad_input).unwrap();
        let mut wrong_genesis = raw.clone();
        wrong_genesis[76] ^= 1;
        fs::write(bad_input.join("00000000.block"), wrong_genesis).unwrap();
        let bad_config = PublishConfig {
            input_dir: bad_input,
            output_dir: bad_output.clone(),
            batch_size: 1,
            adjusted_time: u64::MAX,
        };
        assert!(matches!(publish(&bad_config), Err(Error::Genesis)));
        assert_eq!(
            fs::metadata(bad_output.join(HEADERS_FILE)).unwrap().len(),
            0
        );
        assert!(!bad_output.join("00000000.block").exists());

        let parsed_genesis = Block::parse(&raw).unwrap();
        let genesis_script = parsed_genesis.transactions[0].outputs[0]
            .script_pubkey
            .clone();
        let testnet3_genesis = Hash256::from_display_hex(
            "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
        )
        .unwrap();
        assert_eq!(
            BasicFilter::build(testnet3_genesis, std::slice::from_ref(&genesis_script))
                .unwrap()
                .as_bytes(),
            hex::decode("019dfca8").unwrap()
        );
        let expected_filter = BasicFilter::build(parsed_genesis.hash(), &[genesis_script]).unwrap();
        fs::write(input.join("00000000.block"), &raw).unwrap();

        let config = PublishConfig {
            input_dir: input,
            output_dir: output.clone(),
            batch_size: 1,
            adjusted_time: u64::MAX,
        };
        let report = publish(&config).unwrap();
        assert_eq!(report.network, Network::Mainnet);
        assert_eq!(report.processed_blocks, 1);
        assert_eq!(report.tip_height, 0);
        assert!(report.complete);
        assert_eq!(fs::read(output.join("headers.bin")).unwrap(), raw[..80]);
        assert_eq!(fs::read(output.join("00000000.block")).unwrap(), raw);
        assert_eq!(
            fs::read(output.join("00000000.filter")).unwrap(),
            expected_filter.as_bytes()
        );
        assert!(!output.join("00000000.proof").exists());

        let again = publish(&config).unwrap();
        assert_eq!(again.processed_blocks, 0);
        let filter_header =
            chain::filter::filter_header(expected_filter.filter_hash(), Hash256::ZERO);
        assert_eq!(
            fs::read(output.join(FILTER_HEADERS_FILE)).unwrap(),
            filter_header.0
        );

        let filter = output.join("00000000.filter");
        let mut bytes = fs::read(&filter).unwrap();
        bytes[0] ^= 1;
        fs::write(filter, bytes).unwrap();
        assert!(matches!(publish(&config), Err(Error::InconsistentArchive)));
    }
}
