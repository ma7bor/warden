//! `warden check <contract>`: validate and print the canonical contract.
//! `warden shadow <contract> <plan>`: dry run a plan; nothing is sent.
//! `warden diff <old> <new>`: what changed, and whether the new scope is wider.
//!
//! A plan has one request per line: `<ip> <port> <unix-time> <technique> [<host name>]`.

use std::process::ExitCode;

use warden::{parse, render, shadow_named, widenings, Decision, Request, Technique};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check", contract] => check(contract),
        ["shadow", contract, plan] => run_shadow(contract, plan),
        ["diff", old, new] => diff(old, new),
        _ => Err(
            "usage: warden check <contract> | warden shadow <contract> <plan> | warden diff <old> <new>"
                .into(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("warden: {message}");
            ExitCode::FAILURE
        }
    }
}

fn load(path: &str) -> Result<warden::Contract, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    parse(&text).map_err(|e| format!("{path}: {e:?}"))
}

fn check(path: &str) -> Result<(), String> {
    print!("{}", render(&load(path)?));
    Ok(())
}

/// Line diff of the canonical texts, then the widening verdict. Any change
/// at all invalidates the old signatures, because they cover the exact text.
fn diff(old_path: &str, new_path: &str) -> Result<(), String> {
    let (old, new) = (load(old_path)?, load(new_path)?);
    let (old_text, new_text) = (render(&old), render(&new));
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    for l in old_lines.iter().filter(|l| !new_lines.contains(l)) {
        println!("- {l}");
    }
    for l in new_lines.iter().filter(|l| !old_lines.contains(l)) {
        println!("+ {l}");
    }
    let wider = widenings(&old, &new);
    if old_text == new_text {
        println!("-- identical");
    } else if wider.is_empty() {
        println!("-- changed, not wider; both parties must sign the new contract");
    } else {
        println!(
            "-- WIDER ({}); both parties must sign the new contract",
            wider.join(", ")
        );
    }
    Ok(())
}

fn run_shadow(contract_path: &str, plan_path: &str) -> Result<(), String> {
    let contract = load(contract_path)?;
    let text = std::fs::read_to_string(plan_path).map_err(|e| format!("{plan_path}: {e}"))?;
    let mut plan = Vec::new();
    for (n, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        plan.push(request(line).ok_or_else(|| {
            format!(
                "{plan_path}:{}: expected <ip> <port> <time> <technique> [<host>]",
                n + 1
            )
        })?);
    }
    let report = shadow_named(&contract, &plan);
    for ((r, name), d) in plan.iter().zip(&report.decisions) {
        let verdict = match d {
            Decision::Allow => "ALLOW".to_string(),
            Decision::Deny(reason) => format!("DENY {}", reason.name()),
        };
        println!(
            "{verdict:<22} {} {} {} {} {}",
            r.ip,
            r.port,
            r.time,
            r.technique.name(),
            name.as_deref().unwrap_or("-")
        );
    }
    let denied: Vec<String> = report
        .denied
        .iter()
        .map(|(r, n)| format!("{}={n}", r.name()))
        .collect();
    println!(
        "-- {} allowed, {} denied {}",
        report.allowed,
        plan.len() - report.allowed,
        denied.join(" ")
    );
    Ok(())
}

fn request(line: &str) -> Option<(Request, Option<String>)> {
    let mut f = line.split_whitespace();
    let r = Request {
        ip: f.next()?.parse().ok()?,
        port: f.next()?.parse().ok()?,
        time: f.next()?.parse().ok()?,
        technique: Technique::from_name(f.next()?)?,
    };
    let name = f
        .next()
        .map(|n| n.trim_end_matches('.').to_ascii_lowercase());
    f.next().is_none().then_some((r, name))
}
