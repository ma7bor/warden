//! warden-proxy keygen --role ROLE --out PREFIX           writes PREFIX.key (secret) and PREFIX.pub
//! warden-proxy sign   --contract FILE --key FILE         appends a signature to FILE.sig
//! warden-proxy serve  --contract FILE --ledger FILE [--signers FILE] [--listen ADDR]
//!                     [--technique CLASS] [--stop-file PATH] [--pause-after N]
//! warden-proxy verify --contract FILE --ledger FILE [--signers FILE]
//! warden-proxy report --contract FILE --ledger FILE      coverage: what was and wasn't tested

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::ExitCode;

use warden::{parse, Gate, Technique};
use warden_proxy::ledger::{verify_text, Ledger};
use warden_proxy::{report, sign, system_clock, Proxy, PAUSE_AFTER};

const USAGE: &str = "usage: warden-proxy keygen --role ROLE --out PREFIX
       warden-proxy sign   --contract FILE --key FILE
       warden-proxy serve  --contract FILE --ledger FILE [--signers FILE] [--listen ADDR] [--technique CLASS] [--stop-file PATH] [--pause-after N]
       warden-proxy verify --contract FILE --ledger FILE [--signers FILE]
       warden-proxy report --contract FILE --ledger FILE";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("warden-proxy: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

/// Write a new file; never overwrite (a key or signature lost that way can't come back).
fn create(path: &str, text: &str, private: bool) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut f = opts.open(path).map_err(|e| format!("{path}: {e}"))?;
    f.write_all(text.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{path}: {e}"))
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

    if command == "keygen" {
        let (role, out) = (get("role")?, get("out")?);
        let (secret, public) = sign::keygen(&role)?;
        create(&format!("{out}.key"), &format!("{secret}\n"), true)?;
        create(&format!("{out}.pub"), &format!("{public}\n"), false)?;
        println!("wrote {out}.key (keep it secret) and {out}.pub");
        return Ok(());
    }

    let contract_path = get("contract")?;
    let contract_text = read(&contract_path)?;
    let contract = parse(&contract_text).map_err(|e| format!("{contract_path}: {e:?}"))?;
    let sigs_path = format!("{contract_path}.sig");

    if command == "sign" {
        let line = sign::sign(&contract_text, &read(&get("key")?)?)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&sigs_path)
            .map_err(|e| format!("{sigs_path}: {e}"))?;
        writeln!(f, "{line}").map_err(|e| format!("{sigs_path}: {e}"))?;
        println!(
            "signed {contract_path} as {}",
            line.split(' ').nth(2).unwrap_or("?")
        );
        return Ok(());
    }

    // With --signers, the contract must carry a valid signature from each of them.
    if let Some(signers) = opts.get("signers") {
        let sigs = std::fs::read_to_string(&sigs_path).unwrap_or_default();
        let roles = sign::check(&contract_text, &sigs, &read(signers)?)
            .map_err(|e| format!("{contract_path}: {e}"))?;
        eprintln!("warden-proxy: contract signed by {}", roles.join(", "));
    }

    let ledger_path = get("ledger")?;
    match command.as_str() {
        "verify" => {
            let (last, count) = verify_text(&read(&ledger_path)?, &contract_text)
                .map_err(|e| format!("{ledger_path}: {e}"))?;
            println!("ok: {count} entries, chain head {last}");
            Ok(())
        }
        "report" => {
            let text = read(&ledger_path)?;
            verify_text(&text, &contract_text).map_err(|e| format!("{ledger_path}: {e}"))?;
            print!("{}", report::coverage(&contract, &text));
            Ok(())
        }
        "serve" => {
            if !opts.contains_key("signers") {
                eprintln!("warden-proxy: WARNING: contract signatures not checked (no --signers)");
            }
            let technique = match opts.get("technique") {
                Some(t) => Technique::from_name(t).ok_or(format!("unknown technique {t}"))?,
                None => Technique::Recon,
            };
            let pause_after = match opts.get("pause-after") {
                Some(n) => n
                    .parse()
                    .map_err(|_| format!("--pause-after: not a number: {n}"))?,
                None => PAUSE_AFTER,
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
            let proxy =
                Proxy::new(gate, ledger, technique, system_clock()).pause_after(pause_after);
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
