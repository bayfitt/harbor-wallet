//! Completeness checks for the local Electrum history source.
//!
//! Electrum's standard history response cannot prove that an empty result is
//! complete. A local rbitcoin node exposes its script-hash watermark through
//! `getindexinfo scripthashindex`; other servers require an explicit operator
//! trust choice.

use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

use crate::{CompanionError, Result};

const RPC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RPC_OUTPUT: usize = 64 * 1024;

/// Completeness assurance for the selected Electrum history source.
#[derive(Clone, Debug)]
pub enum HistoryReadiness {
    /// Check a local rbitcoin node's scripthash-index watermark over its CLI.
    LocalRbitcoin {
        cli: PathBuf,
        data_dir: PathBuf,
        network: &'static str,
    },
    /// Trust the configured Electrum server to return complete history.
    ExplicitlyTrusted,
    #[cfg(test)]
    AlwaysBehind,
}

impl HistoryReadiness {
    pub(crate) fn check_through(&self, required_height: u32, expected_hash: &str) -> Result<()> {
        match self {
            Self::ExplicitlyTrusted => Ok(()),
            #[cfg(test)]
            Self::AlwaysBehind => Err(invalid(
                "local rbitcoin scripthash index is behind the validated chain tip",
            )),
            Self::LocalRbitcoin {
                cli,
                data_dir,
                network,
            } => {
                let output =
                    run_rbitcoin_cli(cli, data_dir, network, "getindexinfo", &["scripthashindex"])?;
                require_synced_through(&output, required_height)?;
                let height = required_height.to_string();
                let block_hash =
                    run_rbitcoin_cli(cli, data_dir, network, "getblockhash", &[&height])?;
                require_block_hash(&block_hash, expected_hash)
            }
        }
    }
}

fn run_rbitcoin_cli(
    cli: &Path,
    data_dir: &Path,
    network: &str,
    method: &str,
    params: &[&str],
) -> Result<Vec<u8>> {
    let mut child = Command::new(cli)
        .arg("--datadir")
        .arg(data_dir)
        .args(["--network", network, method])
        .args(params)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| invalid("local rbitcoin index status could not be started"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| invalid("local rbitcoin index status output is unavailable"))?;
    let reader = thread::spawn(move || read_capped(stdout));
    let deadline = Instant::now() + RPC_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = reader
                    .join()
                    .map_err(|_| invalid("local rbitcoin index status reader stopped"))?
                    .map_err(|_| invalid("local rbitcoin index status output is invalid"))?;
                if !status.success() {
                    return Err(invalid("local rbitcoin index status query failed"));
                }
                return Ok(output);
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(invalid("local rbitcoin index status query timed out"));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(invalid("local rbitcoin index status query failed"));
            }
        }
    }
}

fn read_capped(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 4096];
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Ok(output);
        }
        if output.len().saturating_add(read) > MAX_RPC_OUTPUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rbitcoin index status output exceeds its limit",
            ));
        }
        output.extend_from_slice(&chunk[..read]);
    }
}

fn require_synced_through(bytes: &[u8], required_height: u32) -> Result<()> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| invalid("local rbitcoin index status is malformed"))?;
    let index = value
        .get("scripthashindex")
        .ok_or_else(|| invalid("local rbitcoin does not expose scripthash-index readiness"))?;
    let synced = index
        .get("synced")
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid("local rbitcoin scripthash-index status is malformed"))?;
    let best_height = index
        .get("best_block_height")
        .and_then(Value::as_u64)
        .and_then(|height| u32::try_from(height).ok())
        .ok_or_else(|| invalid("local rbitcoin scripthash-index height is malformed"))?;
    if !synced || best_height < required_height {
        return Err(invalid(
            "local rbitcoin scripthash index is behind the validated chain tip",
        ));
    }
    Ok(())
}

fn require_block_hash(bytes: &[u8], expected_hash: &str) -> Result<()> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| invalid("local rbitcoin chain identity is malformed"))?
        .trim();
    let reported = serde_json::from_str::<Value>(output)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| output.to_owned());
    if reported.len() != 64
        || !reported.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !reported.eq_ignore_ascii_case(expected_hash)
    {
        return Err(invalid(
            "local rbitcoin chain does not match the Electrum header tip",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> CompanionError {
    CompanionError::Invalid(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_index_requires_synced_status_at_or_above_validated_tip() {
        assert!(
            require_synced_through(
                br#"{"scripthashindex":{"synced":true,"best_block_height":120}}"#,
                120,
            )
            .is_ok()
        );
        assert!(
            require_synced_through(
                br#"{"scripthashindex":{"synced":true,"best_block_height":121}}"#,
                120,
            )
            .is_ok()
        );
        assert!(
            require_synced_through(
                br#"{"scripthashindex":{"synced":false,"best_block_height":119}}"#,
                120,
            )
            .is_err()
        );
        assert!(
            require_synced_through(
                br#"{"scripthashindex":{"synced":true,"best_block_height":119}}"#,
                120,
            )
            .is_err()
        );
    }

    #[test]
    fn local_index_rejects_missing_or_malformed_status() {
        for response in [
            br#"{}"#.as_slice(),
            br#"{"scripthashindex":{}}"#.as_slice(),
            br#"{"scripthashindex":{"synced":"true","best_block_height":3}}"#.as_slice(),
            br#"{"scripthashindex":{"synced":true,"best_block_height":-1}}"#.as_slice(),
            b"not-json".as_slice(),
        ] {
            assert!(require_synced_through(response, 0).is_err());
        }
    }

    #[test]
    fn local_node_tip_hash_must_match_the_validated_electrum_header() {
        let expected = "ab".repeat(32);
        assert!(require_block_hash(expected.as_bytes(), &expected).is_ok());
        assert!(require_block_hash(format!("\"{expected}\"\n").as_bytes(), &expected).is_ok());
        assert!(require_block_hash("cd".repeat(32).as_bytes(), &expected).is_err());
        assert!(require_block_hash(b"not a block hash", &expected).is_err());
    }

    #[test]
    fn rpc_output_limit_is_enforced() {
        let oversized = vec![b'x'; MAX_RPC_OUTPUT + 1];
        assert!(read_capped(oversized.as_slice()).is_err());
        assert_eq!(read_capped(b"small".as_slice()).unwrap(), b"small");
    }
}
