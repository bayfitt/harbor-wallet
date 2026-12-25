//! Build or independently verify a contiguous block sidecar archive.
//! This reference builder keeps the full forest in desktop RAM. It is not
//! linked into the mobile scanner.
#![forbid(unsafe_code)]
use chain::{Block, headers::HeaderChain};
use proof_node::{Evidence, MAX_EVIDENCE, State, bridge::Bridge};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn read(path: &Path, cap: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > cap {
        return Err("Oversized archive item".into());
    }
    Ok(bytes)
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let usage = "harbor-proofs build|verify BLOCK_DIRECTORY PROOF_DIRECTORY LAST_HEIGHT";
    let [operation, raw, dir, last] = args.as_slice() else {
        return Err(usage.into());
    };
    let last: u32 = last.parse()?;
    if !matches!(operation.as_str(), "build" | "verify") || last == 0 {
        return Err(usage.into());
    }
    let raw = Path::new(raw);
    let dir = Path::new(dir);
    let mut builder = if operation == "build" {
        fs::create_dir(dir)?;
        Some(Bridge::default())
    } else {
        None
    };
    let mut phone = State::genesis();
    let mut chain = HeaderChain::active()?;
    let mut heads = chain.tip().header.serialize().to_vec();
    let clock = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut served = 0u64;
    for height in 1..=last {
        let block = Block::parse(&read(&raw.join(format!("block-{height}.bin")), 4_000_000)?)?;
        chain.append(block.header, clock)?;
        heads.extend(block.header.serialize());
        let proof_path = dir.join(format!("{}.up", block.hash()));
        if let Some(source) = &mut builder {
            let evidence = source.process(&chain, &block)?.encode()?;
            write(&proof_path, &evidence)?;
        }
        let packet = read(&proof_path, MAX_EVIDENCE)?;
        served = served
            .checked_add(packet.len() as u64)
            .ok_or("archive size overflow")?;
        phone = phone.advance(&chain, &block, &Evidence::parse(&packet)?)?;
        if let Some(source) = &builder
            && source.state() != &phone
        {
            return Err("Archive and independent verifier disagree".into());
        }
    }
    let stump = phone.stump_bytes()?;
    if builder.is_some() {
        write(&dir.join("stump.bin"), &stump)?;
        write(&dir.join("headers.bin"), &heads)?;
        File::open(dir)?.sync_all()?;
    } else if read(&dir.join("stump.bin"), 4096)? != stump
        || read(&dir.join("headers.bin"), heads.len())? != heads
    {
        return Err("Final commitments differ".into());
    }
    println!(
        "{} height {} at {}. {} proof bytes, {} stump bytes, {} header bytes.",
        harbor_net::BADGE,
        phone.height(),
        phone.tip(),
        served,
        stump.len(),
        heads.len()
    );
    Ok(())
}
