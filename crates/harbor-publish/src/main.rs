use harbor_publish::{MAX_BATCH_BLOCKS, PublishConfig, publish};
use std::{
    env,
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

const USAGE: &str = "Usage: harbor-publish --input <raw-block-dir> [--output <public-chain-dir>] [--batch-size <1..10000>]\n\
Input uses contiguous files named 00000000.block, 00000001.block, and so on.\n\
The binary uses the selected build profile and performs no network access.";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("harbor-publish: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut input = None::<PathBuf>;
    let mut output = PathBuf::from("public-chain");
    let mut batch_size = 100u32;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--input" => {
                if input.is_some() {
                    return Err(USAGE.into());
                }
                input = Some(PathBuf::from(args.next().ok_or_else(|| USAGE.to_owned())?));
            }
            "--output" => {
                output = PathBuf::from(args.next().ok_or_else(|| USAGE.to_owned())?);
            }
            "--batch-size" => {
                batch_size = args
                    .next()
                    .ok_or_else(|| USAGE.to_owned())?
                    .parse::<u32>()
                    .map_err(|_| USAGE.to_owned())?;
            }
            _ => return Err(USAGE.to_owned()),
        }
    }
    let input = input.ok_or_else(|| USAGE.to_owned())?;
    if batch_size == 0 || batch_size > MAX_BATCH_BLOCKS {
        return Err(USAGE.to_owned());
    }
    let adjusted_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "System clock is before the Unix epoch".to_owned())?
        .as_secs();
    let config = PublishConfig {
        input_dir: input,
        output_dir: output,
        batch_size,
        adjusted_time,
    };
    let report = publish(&config).map_err(|error| error.to_string())?;
    println!(
        "profile={:?} processed={} tip={} complete={}",
        report.network, report.processed_blocks, report.tip_height, report.complete
    );
    Ok(())
}
