//! warden-guard: run an agent in a cgroup whose sockets can reach only
//! warden-proxy.
//!
//! ```text
//! warden-guard --cgroup NAME --proxy ADDR --user UID:GID -- COMMAND [ARGS...]
//! ```
//!
//! Creates `/sys/fs/cgroup/NAME`, attaches the BPF programs from
//! `bpf/guard.bpf.c` to it, starts COMMAND inside it (the child moves itself
//! into the cgroup before it execs, so it has no window outside), waits, then
//! kills anything left in the cgroup, prints the refusal counters and exits
//! with COMMAND's status.
//!
//! COMMAND runs as UID:GID with no capabilities, no supplementary groups and
//! `no_new_privs` (via `setpriv`). That matters as much as the filter: a root
//! or capable agent could detach the programs (CAP_NET_ADMIN, CAP_BPF), open
//! packet sockets the cgroup hooks never see (CAP_NET_RAW), or move itself
//! to another cgroup. warden-guard refuses to start an agent as root.
//!
//! Run warden-proxy outside the cgroup: its own connections must not be
//! filtered. Needs root (or CAP_BPF + CAP_NET_ADMIN and a delegated cgroup).
//!
//! Limitation: the programs stay attached only while warden-guard runs. On a
//! normal exit it kills the cgroup first; if warden-guard itself is killed
//! with SIGKILL, the agent keeps running unfiltered. Pinning the links in
//! bpffs is the planned fix.

use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::thread;
use std::time::Duration;

use aya::maps::Array;
use aya::programs::{CgroupAttachMode, CgroupSock, CgroupSockAddr};
use aya::{include_bytes_aligned, Ebpf};

static BPF: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/guard.bpf.o"));

const SOCK_ADDR_PROGRAMS: [&str; 4] = ["connect4", "connect6", "sendmsg4", "sendmsg6"];
const COUNTERS: [&str; 4] = ["connect4", "connect6", "sendmsg", "sock_create"];
const HAS_IP4: u32 = 1;
const HAS_IP6: u32 = 2;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("warden-guard: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Args {
    cgroup: String,
    proxy: SocketAddr,
    user: (u32, u32),
    command: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    const USAGE: &str =
        "usage: warden-guard --cgroup NAME --proxy ADDR --user UID:GID -- COMMAND [ARGS...]";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let split = args.iter().position(|a| a == "--").ok_or(USAGE)?;
    let (opts, command) = (&args[..split], args[split + 1..].to_vec());
    let (mut cgroup, mut proxy, mut user) = (None, None, None);
    for pair in opts.chunks(2) {
        match pair {
            [k, v] if k == "--cgroup" => cgroup = Some(v.clone()),
            [k, v] if k == "--proxy" => {
                proxy = Some(
                    v.parse()
                        .map_err(|_| format!("--proxy: not an ip:port: {v}"))?,
                )
            }
            [k, v] if k == "--user" => {
                let parsed = v
                    .split_once(':')
                    .and_then(|(u, g)| Some((u.parse().ok()?, g.parse().ok()?)));
                user = Some(parsed.ok_or(format!("--user: expected UID:GID, got {v}"))?);
            }
            _ => return Err(USAGE.into()),
        }
    }
    let cgroup = cgroup.ok_or(USAGE)?;
    let user: (u32, u32) = user.ok_or(USAGE)?;
    if user.0 == 0 || user.1 == 0 {
        return Err("--user: refusing to run the agent as root".into());
    }
    let name_ok = !cgroup.is_empty()
        && cgroup
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !name_ok {
        return Err("--cgroup: use letters, digits, '-' and '_' only".into());
    }
    if command.is_empty() {
        return Err(USAGE.into());
    }
    Ok(Args {
        cgroup,
        proxy: proxy.ok_or(USAGE)?,
        user,
        command,
    })
}

/// The proxy address as the BPF `struct config` expects it.
fn config(proxy: SocketAddr) -> [u32; 7] {
    let port = u32::from(proxy.port().to_be());
    match proxy {
        SocketAddr::V4(a) => [
            HAS_IP4,
            u32::from_ne_bytes(a.ip().octets()),
            port,
            0,
            0,
            0,
            0,
        ],
        SocketAddr::V6(a) => {
            let ip = a.ip();
            if let Some(v4) = ip.to_ipv4_mapped() {
                return config(SocketAddr::from((v4, proxy.port())));
            }
            let o = ip.octets();
            let word = |i: usize| u32::from_ne_bytes([o[i], o[i + 1], o[i + 2], o[i + 3]]);
            [HAS_IP6, 0, port, word(0), word(4), word(8), word(12)]
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let args = parse_args()?;
    let dir = PathBuf::from("/sys/fs/cgroup").join(&args.cgroup);
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let cgroup = File::open(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;

    let mut bpf = Ebpf::load(BPF).map_err(|e| format!("loading BPF object: {e}"))?;
    {
        let map = bpf.map_mut("config").ok_or("no config map")?;
        let mut cfg: Array<_, [u32; 7]> = Array::try_from(map).map_err(|e| e.to_string())?;
        cfg.set(0, &config(args.proxy), 0)
            .map_err(|e| e.to_string())?;
    }
    for name in SOCK_ADDR_PROGRAMS {
        let prog: &mut CgroupSockAddr = bpf
            .program_mut(name)
            .ok_or(format!("no program {name}"))?
            .try_into()
            .map_err(|e| format!("{name}: {e}"))?;
        prog.load().map_err(|e| format!("{name}: {e}"))?;
        prog.attach(&cgroup, CgroupAttachMode::Single)
            .map_err(|e| format!("attaching {name}: {e}"))?;
    }
    let prog: &mut CgroupSock = bpf
        .program_mut("sock_create")
        .ok_or("no program sock_create")?
        .try_into()
        .map_err(|e| format!("sock_create: {e}"))?;
    prog.load().map_err(|e| format!("sock_create: {e}"))?;
    prog.attach(&cgroup, CgroupAttachMode::Single)
        .map_err(|e| format!("attaching sock_create: {e}"))?;

    eprintln!(
        "warden-guard: cgroup {} may connect only to {}",
        dir.display(),
        args.proxy
    );

    // The child joins the cgroup itself, drops to the agent user with no
    // capabilities, then execs: no moment outside the cgroup or with privileges.
    let procs = dir.join("cgroup.procs");
    let (uid, gid) = args.user;
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg("echo $$ > \"$0\" && exec \"$@\"")
        .arg(&procs)
        .arg("setpriv")
        .arg(format!("--reuid={uid}"))
        .arg(format!("--regid={gid}"))
        .args([
            "--clear-groups",
            "--no-new-privs",
            "--inh-caps=-all",
            "--bounding-set=-all",
            "--",
        ])
        .args(&args.command)
        .status()
        .map_err(|e| format!("starting {}: {e}", args.command[0]))?;

    kill_cgroup(&dir);
    report(&mut bpf);
    drop(bpf); // detaches the programs
    let _ = fs::remove_dir(&dir);
    Ok(ExitCode::from(
        status.code().unwrap_or(1).clamp(0, 255) as u8
    ))
}

/// Kill whatever the agent left behind, so nothing outlives the filter.
fn kill_cgroup(dir: &Path) {
    let _ = fs::write(dir.join("cgroup.kill"), "1");
    for _ in 0..50 {
        let procs = fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default();
        if procs.trim().is_empty() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn report(bpf: &mut Ebpf) {
    let Some(map) = bpf.map("denied") else { return };
    let Ok(denied) = Array::<_, u64>::try_from(map) else {
        return;
    };
    let counts: Vec<String> = COUNTERS
        .iter()
        .enumerate()
        .map(|(i, name)| format!("{name}={}", denied.get(&(i as u32), 0).unwrap_or(0)))
        .collect();
    eprintln!("warden-guard: refused {}", counts.join(" "));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_layout() {
        let c = config("127.0.0.1:8080".parse().unwrap());
        assert_eq!(c[0], HAS_IP4);
        assert_eq!(c[1].to_ne_bytes(), [127, 0, 0, 1]);
        assert_eq!((c[2] as u16).to_ne_bytes(), [0x1f, 0x90]); // 8080 in network order
        assert_eq!(config("[::ffff:127.0.0.1]:8080".parse().unwrap()), c);
        let v6 = config("[2001:db8::1]:443".parse().unwrap());
        assert_eq!(v6[0], HAS_IP6);
        assert_eq!(v6[1], 0);
        assert_eq!(v6[6].to_ne_bytes(), [0, 0, 0, 1]);
    }
}
