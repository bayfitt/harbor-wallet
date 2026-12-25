#![forbid(unsafe_code)]

use blind_pin::{http_server, oracle::Oracle};
use std::{env, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("harbor-pin: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        print_usage();
        return Err("select the serve command".into());
    };
    if command == "--help" || command == "-h" {
        print_usage();
        return Ok(());
    }
    if command != "serve" {
        print_usage();
        return Err("unknown command".into());
    }
    let mut private_key = None;
    let mut records_dir = None;
    while let Some(option) = args.next() {
        let path = args.next().ok_or("each option requires a following path")?;
        match option.as_str() {
            "--private-key" => private_key = Some(PathBuf::from(path)),
            "--records-dir" => records_dir = Some(PathBuf::from(path)),
            _ => return Err(format!("unknown option: {option}").into()),
        }
    }
    let private_key = private_key.ok_or("missing --private-key")?;
    let records_dir = records_dir.ok_or("missing --records-dir")?;
    let mut oracle = Oracle::open_from_files(private_key, records_dir)?;
    let listener = http_server::bind_loopback()?;
    let public_key = oracle.public_key_hex();
    eprintln!(
        "Jade PIN oracle ready at http://127.0.0.1:{}/ ({} · experimental)",
        http_server::jade_pin_port(),
        harbor_net::BADGE
    );
    eprintln!("Jade PIN server public key: {public_key}");
    http_server::serve_listener(listener, &mut oracle)?;
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage: harbor-pin serve --private-key <owner-only-key-file> --records-dir <owner-only-directory>\n\
         Serves only IPv4 loopback at port {} for the active network profile.\n\
         Generate or provision the pinned server key separately; this command never creates credentials.",
        http_server::jade_pin_port()
    );
}
