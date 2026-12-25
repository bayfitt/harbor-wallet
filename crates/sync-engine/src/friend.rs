//! One explicit transfer over the selected friend's network. No scripts,
//! account keys or addresses enter these requests. The server sees heights.
use crate::{Error, Result, Status, db, files, history::History, scan, time};
use chain::{
    Hash256,
    filter::{BasicFilter, filter_header},
};
use harbor_control::archive::{Asset, CHUNK};
use std::{
    io::{self, Read},
    path::Path,
};
use transport::{Gate, Router, broker::Reader};
use wallet_state::{
    Anchor, Watch,
    friend::{Action, Job},
    settings::Settings,
};

pub(super) fn run(
    root: &Path,
    ticket: &str,
    cfg: &Settings,
    status: &mut Status,
    gate: &Gate,
) -> Result<String> {
    let mut watch: Watch = files::json(&root.join("watch.json"), 4 * 1024 * 1024)?;
    if watch.source != cfg.source || watch.scripts.is_empty() {
        return Err(Error::Stale);
    }
    let job = Job::take(root, ticket, &watch, time())?;
    let allowed = || -> Result<()> {
        gate.check()?;
        if time() >= job.expires || Settings::load(root)? != *cfg {
            return Err(Error::Paused);
        }
        Ok(())
    };
    allowed()?;
    status.update(
        root,
        "Checking the selected peer’s private connection…",
        true,
        false,
    )?;
    let mut router;
    let mut reader = if let Some(lan) =
        Reader::local(&job.access, job.mode, gate).map_err(|_| Error::PrivateRoute)?
    {
        lan
    } else {
        allowed()?;
        router = Router::bootstrap(&root.join("arti"), gate.clone())?;
        Reader::onion(&mut router, &job.access).map_err(|_| Error::PrivateRoute)?
    };
    let route = reader.route;
    status.update(
        root,
        format!("Checking peer data over {route}…"),
        true,
        false,
    )?;
    let mut fetch = |asset, at, n| -> Result<(u64, Vec<u8>)> {
        allowed()?;
        let part = reader
            .fetch(&job.lease, asset, at, n)
            .map_err(|_| Error::PrivateRoute)?;
        allowed()?;
        Ok(part)
    };
    let outcome = (|| -> Result<String> {
        match job.action {
            Action::Scan => {
                let mut history = History::load(root, &watch)?;
                scan::friend(
                    root,
                    &mut watch,
                    status,
                    &mut history,
                    cfg,
                    gate,
                    &mut fetch,
                )?;
                Ok(format!(
                    "Peer sync over {route} reached block {} of {}.",
                    status.height, status.tip
                ))
            }
            Action::CompareFilters => {
                let history = History::load(root, &watch)?;
                compare(&history, &watch, &mut fetch)?;
                Ok(format!(
                    "Peer filter at block {} matches your saved Neutrino header. Earlier history was not rechecked.",
                    watch.after.height
                ))
            }
            Action::Checkpoint => {
                let (len, bytes) = fetch(Asset::Checkpoint, 0, CHUNK)?;
                if len != bytes.len() as u64 || bytes.len() > bootstrap::MAX_FILE {
                    return Err(Error::Limit);
                }
                // Download never pins. The wallet UI verifies an independently
                // supplied signer key and asks for approval before pinning.
                files::atomic(&root.join("peer-checkpoint.hbr"), &bytes, true)?;
                Ok("Checkpoint downloaded. Verify its signer in Trusted bootstrap before accepting.".into())
            }
            Action::Coins => {
                let history = History::load(root, &watch)?;
                let len = history
                    .checkpoint
                    .as_ref()
                    .and_then(|cp| cp.commitments().coins.as_ref())
                    .ok_or(Error::NeedCoins)?
                    .length;
                drop(history);
                let input = Parts {
                    len,
                    offset: 0,
                    buffer: Vec::new(),
                    position: 0,
                    fetch,
                };
                db::import_for_watch(root, &watch, input)?;
                Ok(format!(
                    "UTXO file matches the trusted checkpoint at block {}.",
                    watch.after.height
                ))
            }
        }
    })();
    reader.finish();
    outcome
}

type Resume = (Anchor, String, [u8; 16], [u32; 4]);
fn compare(
    history: &History,
    watch: &Watch,
    fetch: &mut impl FnMut(Asset, u64, u32) -> Result<(u64, Vec<u8>)>,
) -> Result<()> {
    let (anchor, digest, generation, window): Resume =
        files::json(&history.dir.join("filters-v2.json"), 1024)?;
    if anchor != watch.after
        || generation != watch.generation
        || window != watch.window
        || anchor.height == 0
    {
        return Err(Error::Stale);
    }
    let expected = Hash256::from_display_hex(&digest)?;
    let h = anchor.height;
    let (_, headers) = fetch(Asset::FilterHeaders, u64::from(h - 1) * 32, 64)?;
    if headers.len() != 64 || headers[32..] != expected.0 {
        return Err(Error::Disagree);
    }
    let previous = Hash256(headers[..32].try_into().map_err(|_| Error::Disagree)?);
    let (size, mut body) = fetch(Asset::Filter(h), 0, CHUNK)?;
    if !Asset::Filter(h).length_ok(size) || body.len() as u64 != u64::from(CHUNK).min(size) {
        return Err(Error::Limit);
    }
    while (body.len() as u64) < size {
        let offset = body.len() as u64;
        let (again, part) = fetch(Asset::Filter(h), offset, CHUNK)?;
        if size != again || part.len() as u64 != (size - offset).min(u64::from(CHUNK)) {
            return Err(Error::Limit);
        }
        body.extend_from_slice(&part);
    }
    let filter = BasicFilter::parse(history.hash(h)?, &body)?;
    if filter_header(filter.filter_hash(), previous) != expected {
        return Err(Error::Disagree);
    }
    Ok(())
}

struct Parts<F> {
    len: u64,
    offset: u64,
    buffer: Vec<u8>,
    position: usize,
    fetch: F,
}
impl<F: FnMut(Asset, u64, u32) -> Result<(u64, Vec<u8>)>> Read for Parts<F> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.position == self.buffer.len() {
            if self.offset == self.len {
                return Ok(0);
            }
            let (len, part) =
                (self.fetch)(Asset::Coins, self.offset, CHUNK).map_err(io::Error::other)?;
            if self.len != len
                || part.len() as u64 != (self.len - self.offset).min(u64::from(CHUNK))
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.buffer = part;
            self.offset += self.buffer.len() as u64;
            self.position = 0;
        }
        let n = dst.len().min(self.buffer.len() - self.position);
        dst[..n].copy_from_slice(&self.buffer[self.position..self.position + n]);
        self.position += n;
        Ok(n)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coins_stream_is_bounded_and_fails_on_truncation_or_changing_size() {
        let total = u64::from(CHUNK) + 123;
        for mode in 0..3 {
            let mut parts = Parts {
                len: total,
                offset: 0,
                buffer: Vec::new(),
                position: 0,
                fetch: move |asset, at: u64, n: u32| {
                    assert_eq!(asset, Asset::Coins);
                    assert_eq!(n, CHUNK);
                    let announced = if mode == 1 && at > 0 {
                        total + 1
                    } else {
                        total
                    };
                    let count =
                        (total - at).min(u64::from(n)) as usize - usize::from(mode == 2 && at > 0);
                    Ok((announced, vec![88; count]))
                },
            };
            let mut bytes = Vec::new();
            let result = parts.read_to_end(&mut bytes);
            if mode == 0 {
                assert_eq!(result.unwrap() as u64, total);
                assert!(bytes.iter().all(|b| *b == 88));
            } else {
                assert!(result.is_err());
            }
        }
    }
}
