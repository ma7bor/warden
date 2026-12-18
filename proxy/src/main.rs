//! warden-proxy serve  --contract <file> --ledger <file> [--listen 127.0.0.1:8080] [--technique scan] [--stop-file <path>]
//! warden-proxy verify --contract <file> --ledger <file>

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::Path;
use std::process::ExitCode;

use warden::{parse, Gate, Technique};
use warden_proxy::ledger::{verify_text, Ledger};
use warden_proxy::{system_clock, Proxy};

const USAGE: &str = "usage: warden-proxy serve --contract FILE --ledger FILE [--listen ADDR] [--technique CLASS] [--stop-file PATH]\n       warden-proxy verify --contract FILE --ledger FILE";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("warden-proxy: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = args.split_first().ok_or(USAGE)?;
    let mut opts = HashMap::new();
    for pair in rest.chunks(2) {
        match pair {
            [k, v] if k.starts_with("--") => {
                opts.insert(k.trim_start_matches("--").to_string(), v.clone());
            }
            _ => return Err(USAGE.into()),
        }
    }
    let get = |k: &str| {
        opts.get(k)
            .cloned()
            .ok_or(format!("missing --{k}\n{USAGE}"))
    };
    let contract_path = get("contract")?;
    let contract_text =
        std::fs::read_to_string(&contract_path).map_err(|e| format!("{contract_path}: {e}"))?;
    let contract = parse(&contract_text).map_err(|e| format!("{contract_path}: {e:?}"))?;
    let ledger_path = get("ledger")?;

    match command.as_str() {
        "verify" => {
            let text =
                std::fs::read_to_string(&ledger_path).map_err(|e| format!("{ledger_path}: {e}"))?;
            let (last, count) =
                verify_text(&text, &contract_text).map_err(|e| format!("{ledger_path}: {e}"))?;
            println!("ok: {count} entries, chain head {last}");
            Ok(())
        }
        "serve" => {
            let technique = match opts.get("technique") {
                Some(t) => Technique::from_name(t).ok_or(format!("unknown technique {t}"))?,
                None => Technique::Recon,
            };
            let listen = opts
                .get("listen")
                .cloned()
                .unwrap_or("127.0.0.1:8080".into());
            let ledger = Ledger::open(Path::new(&ledger_path), &contract_text)?;
            let gate = Gate::new(contract).map_err(|e| format!("{e:?}"))?;
            let listener = TcpListener::bind(&listen).map_err(|e| format!("{listen}: {e}"))?;
            eprintln!(
                "warden-proxy: {listen}, technique {}, ledger {ledger_path}",
                technique.name()
            );
            let proxy = Proxy::new(gate, ledger, technique, system_clock());
            if let Some(stop) = opts.get("stop-file") {
                eprintln!("warden-proxy: kill switch armed, stops when {stop} exists");
                proxy.watch_stop_file(stop.into());
            }
            proxy.serve(listener);
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}
