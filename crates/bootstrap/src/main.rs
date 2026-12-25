//! Offline operator CLI. Signing keys are independent of any wallet seed.
#![forbid(unsafe_code)]
use bootstrap::{self as boot, Commitments, coins};
use chain::{
    Hash256,
    headers::{BlockHeader, HeaderChain},
};
use k256::ecdsa::SigningKey;
use std::{
    env,
    fs::{File, OpenOptions},
    io::{BufReader, Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn save(path: &str, data: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}
fn key(path: &str) -> Result<SigningKey> {
    let mut file = File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err("Key file must be private (0600)".into());
        }
    }
    if file.metadata()?.len() != 32 {
        return Err("Invalid signing key file".into());
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut *bytes)?;
    SigningKey::from_slice(&*bytes).map_err(|_| "Invalid signing key".into())
}
fn read(path: &str, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("File exceeds size limit".into());
    }
    Ok(data)
}
fn headers(path: &str, now: u64) -> Result<HeaderChain> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    if !(80..=800_000_000).contains(&size) || size % 80 != 0 {
        return Err("Expected concatenated Bitcoin headers beginning at genesis".into());
    }
    let mut r = BufReader::new(f);
    let mut buf = [0u8; 80];
    let mut chain = HeaderChain::active()?;
    r.read_exact(&mut buf)?;
    if buf != BlockHeader::active_genesis().serialize() {
        return Err("Wrong genesis header".into());
    }
    for _ in 1..(size / 80) {
        r.read_exact(&mut buf)?;
        chain.append(BlockHeader::parse(&buf)?, now)?;
    }
    Ok(chain)
}
fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    match args.as_slice(){
        [cmd,path] if cmd=="init"=>{
            let mut bytes=Zeroizing::new([0u8;32]);
            getrandom::fill(&mut *bytes).map_err(|_|"No system entropy")?;
            let secret=SigningKey::from_slice(&*bytes).map_err(|_|"Invalid entropy")?;
            save(path,&*bytes)?;
            println!("{}",boot::public(secret.verifying_key()));
        }
        [cmd,path] if cmd=="public"=>println!("{}",boot::public(key(path)?.verifying_key())),
        [cmd,path,raw,dest,extra @ ..] if cmd=="export"=>{
            let signer=key(path)?;
            let chain=headers(raw,now)?;
            let mut c=Commitments::default();
            for pair in extra.chunks(2){
                match pair {
                    [k,v] if k=="--filter" && c.filter.is_none()=> c.filter=Some(Hash256::from_display_hex(v)?),
                    [k,v] if k=="--stump" && c.stump.is_none()=> c.stump=Some(boot::parse_stump(&read(v,2200)?)?),
                    [k,v] if k=="--coins" && c.coins.is_none()=> c.coins=Some(coins::inspect(BufReader::new(File::open(v)?),chain.tip().height,|_|Ok(()))?),
                    _=>return Err("Invalid or repeated option".into())
                }
            }
            let bytes=boot::issue(&signer,&chain,&c,now)?;
            let check=boot::verify(&bytes,signer.verifying_key(),now,None)?;
            save(dest,&bytes)?;
            println!("Signed {} height {} hash {}. Share the public key separately.",harbor_net::BADGE,check.height(),check.tip());
        }
        [cmd,pubkey,source,rest @ ..] if cmd=="verify" && rest.len()<=1=>{
            let data=read(source,boot::MAX_FILE as u64)?;
            let cp=boot::verify(&data,&boot::parse_public(pubkey)?,now,None)?;
            if let Some(path)=rest.first(){
                cp.commitments().coins.ok_or("No UTXO digest in this manifest")?.stage(BufReader::new(File::open(path)?),cp.height(),|_| Ok(()))?;
                println!("UTXO file matches the signature");
            }
            println!("Trusted {} base at {} hash {}. Signer {}. Filter {}. Stump {}. UTXO commitment {}.",harbor_net::BADGE,cp.height(),cp.tip(),cp.signer(),cp.commitments().filter.is_some(),cp.commitments().stump.is_some(),cp.commitments().coins.is_some());
        }
        _=>return Err("harbor-bootstrap init KEY | public KEY | export KEY HEADERS NEW.hbr [--filter HASH] [--stump FILE] [--coins FILE] | verify PUBKEY FILE.hbr [COINS]".into())
    }
    Ok(())
}
