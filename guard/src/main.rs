//! warden-guard: run an agent in a cgroup whose sockets can reach only
//! warden-proxy.
//!
//! ```text
//! warden-guard --cgroup NAME --proxy ADDR --user UID:GID -- COMMAND [ARGS...]
//! warden-guard --cgroup NAME --contract FILE --ledger FILE [--signers FILE] [--technique T]
//!              [--stop-file PATH] [--pause-after N] [--model 127.0.0.1:PORT]
//!              --user UID:GID -- COMMAND [ARGS...]
//! warden-guard release --cgroup NAME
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
//! With `--contract`, warden-guard starts warden-proxy itself (outside the
//! cgroup, on a free local port), points the agent's HTTP(S)_PROXY at it and
//! stops it afterwards: one command for a fully governed run.
//!
//! Otherwise run warden-proxy outside the cgroup: its own connections must not be
//! filtered. Needs root (or CAP_BPF + CAP_NET_ADMIN and a delegated cgroup).
//!
//! Fail closed: the links are pinned under `/sys/fs/bpf/warden/NAME/`, so
//! the filter stays attached even if warden-guard itself is killed. The agent
//! then keeps running but still reaches only the proxy. `warden-guard release
//! --cgroup NAME` kills what is left in the cgroup and removes the pins.

use std::fs::{self, File};
use std::net::SocketAddr;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::Duration;

use aya::maps::Array;
use aya::programs::links::{FdLink, PinnedLink};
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
    proxy: Option<SocketAddr>,
    /// A loopback model endpoint (e.g. Ollama or a model relay) the agent may
    /// also reach directly; its traffic is not judged or logged by the gate.
    model: Option<SocketAddr>,
    /// warden-proxy options (`--contract` and friends): start our own proxy.
    serve: Vec<String>,
    user: (u32, u32),
    command: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    const USAGE: &str =
        "usage: warden-guard --cgroup NAME (--proxy ADDR | --contract FILE --ledger FILE \
         [--signers FILE] [--technique T] [--stop-file PATH] [--pause-after N]) \
         [--model 127.0.0.1:PORT] --user UID:GID -- COMMAND [ARGS...]";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let split = args.iter().position(|a| a == "--").ok_or(USAGE)?;
    let (opts, command) = (&args[..split], args[split + 1..].to_vec());
    let (mut cgroup, mut proxy, mut user, mut model) = (None, None, None, None);
    let mut serve = Vec::new();
    for pair in opts.chunks(2) {
        match pair {
            [k, v] if k == "--cgroup" => cgroup = Some(v.clone()),
            [k, v] if k == "--proxy" => {
                proxy = Some(
                    v.parse()
                        .map_err(|_| format!("--proxy: not an ip:port: {v}"))?,
                )
            }
            [k, v] if k == "--model" => {
                let addr: SocketAddr = v
                    .parse()
                    .map_err(|_| format!("--model: not an ip:port: {v}"))?;
                // A remote address could be a CDN that also fronts other sites.
                if !addr.ip().is_loopback() {
                    return Err(
                        "--model: must be a loopback address (run a local model or relay)".into(),
                    );
                }
                model = Some(addr);
            }
            [k, v] if k == "--user" => {
                let parsed = v
                    .split_once(':')
                    .and_then(|(u, g)| Some((u.parse().ok()?, g.parse().ok()?)));
                user = Some(parsed.ok_or(format!("--user: expected UID:GID, got {v}"))?);
            }
            [k, v]
                if [
                    "--contract",
                    "--ledger",
                    "--technique",
                    "--stop-file",
                    "--signers",
                    "--pause-after",
                ]
                .contains(&k.as_str()) =>
            {
                serve.extend([k.clone(), v.clone()])
            }
            _ => return Err(USAGE.into()),
        }
    }
    let cgroup = cgroup.ok_or(USAGE)?;
    let has = |flag: &str| serve.iter().any(|a| a == flag);
    match (proxy.is_some(), has("--contract")) {
        (true, false) if serve.is_empty() => {}
        (false, true) if has("--ledger") => {}
        _ => {
            return Err(format!(
                "give either --proxy, or --contract and --ledger\n{USAGE}"
            ))
        }
    }
    let user: (u32, u32) = user.ok_or(USAGE)?;
    if user.0 == 0 || user.1 == 0 {
        return Err("--user: refusing to run the agent as root".into());
    }
    if !valid_name(&cgroup) {
        return Err("--cgroup: use letters, digits, '-' and '_' only".into());
    }
    if command.is_empty() {
        return Err(USAGE.into());
    }
    Ok(Args {
        cgroup,
        proxy,
        model,
        serve,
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

fn cgroup_dir(name: &str) -> PathBuf {
    PathBuf::from("/sys/fs/cgroup").join(name)
}

fn pin_dir(name: &str) -> PathBuf {
    PathBuf::from("/sys/fs/bpf/warden").join(name)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Mount bpffs at /sys/fs/bpf if nothing is mounted there yet.
fn ensure_bpffs() -> Result<(), String> {
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    if mounts
        .lines()
        .any(|l| l.split(' ').nth(1) == Some("/sys/fs/bpf") && l.split(' ').nth(2) == Some("bpf"))
    {
        return Ok(());
    }
    let ok = Command::new("mount")
        .args(["-t", "bpf", "bpf", "/sys/fs/bpf"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        Err("bpffs is not mounted at /sys/fs/bpf and mounting it failed".into())
    }
}

/// Remove the pins: once no process holds the links, the programs detach.
fn remove_pins(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let _ = fs::remove_file(entry.path());
        }
    }
    let _ = fs::remove_dir(dir);
}

/// `warden-guard release --cgroup NAME`: clean up after a guard that was killed.
fn release(name: &str) -> Result<ExitCode, String> {
    if !valid_name(name) {
        return Err("--cgroup: use letters, digits, '-' and '_' only".into());
    }
    let dir = cgroup_dir(name);
    kill_cgroup(&dir);
    remove_pins(&pin_dir(name));
    let _ = fs::remove_dir(&dir);
    eprintln!("warden-guard: released {name}");
    Ok(ExitCode::SUCCESS)
}

/// warden-proxy started by warden-guard; stopped when dropped.
struct OwnProxy(Child);

impl Drop for OwnProxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start warden-proxy (next to this binary, else on PATH) on a free local port.
fn start_proxy(serve: &[String]) -> Result<(OwnProxy, SocketAddr), String> {
    // shortcut: the port could be taken between this probe and the proxy's bind; then startup fails cleanly below.
    let addr = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map_err(|e| format!("finding a free port: {e}"))?;
    let beside = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("warden-proxy")))
        .filter(|p| p.exists());
    let bin = beside.unwrap_or_else(|| PathBuf::from("warden-proxy"));
    let child = Command::new(&bin)
        .arg("serve")
        .args(serve)
        .arg("--listen")
        .arg(addr.to_string())
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("starting {}: {e}", bin.display()))?;
    let mut proxy = OwnProxy(child);
    for _ in 0..100 {
        if TcpStream::connect(addr).is_ok() {
            return Ok((proxy, addr));
        }
        if let Ok(Some(status)) = proxy.0.try_wait() {
            return Err(format!("warden-proxy exited: {status}"));
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err("warden-proxy did not start listening".into())
}

fn run() -> Result<ExitCode, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let [cmd, flag, name] = argv.as_slice() {
        if cmd == "release" && flag == "--cgroup" {
            return release(name);
        }
    }
    let args = parse_args()?;
    let (own_proxy, proxy) = match args.proxy {
        Some(addr) => (None, addr),
        None => {
            let (child, addr) = start_proxy(&args.serve)?;
            (Some(child), addr)
        }
    };
    let dir = cgroup_dir(&args.cgroup);
    let pins = pin_dir(&args.cgroup);
    ensure_bpffs()?;
    if pins.exists() {
        return Err(format!(
            "{} exists: cgroup {} is already guarded (run `warden-guard release --cgroup {}`)",
            pins.display(),
            args.cgroup,
            args.cgroup
        ));
    }
    fs::create_dir_all(&pins).map_err(|e| format!("{}: {e}", pins.display()))?;
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let cgroup = File::open(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;

    let mut bpf = Ebpf::load(BPF).map_err(|e| format!("loading BPF object: {e}"))?;
    {
        let map = bpf.map_mut("config").ok_or("no config map")?;
        let mut cfg: Array<_, [u32; 7]> = Array::try_from(map).map_err(|e| e.to_string())?;
        cfg.set(0, &config(proxy), 0).map_err(|e| e.to_string())?;
        if let Some(model) = args.model {
            cfg.set(1, &config(model), 0).map_err(|e| e.to_string())?;
        }
    }
    let mut pinned: Vec<PinnedLink> = Vec::new();
    let pin = |link: FdLink, name: &str| {
        link.pin(pins.join(name))
            .map_err(|e| format!("pinning {name}: {e}"))
    };
    for name in SOCK_ADDR_PROGRAMS {
        let prog: &mut CgroupSockAddr = bpf
            .program_mut(name)
            .ok_or(format!("no program {name}"))?
            .try_into()
            .map_err(|e| format!("{name}: {e}"))?;
        prog.load().map_err(|e| format!("{name}: {e}"))?;
        let id = prog
            .attach(&cgroup, CgroupAttachMode::Single)
            .map_err(|e| format!("attaching {name}: {e}"))?;
        let link: FdLink = prog
            .take_link(id)
            .map_err(|e| format!("{name}: {e}"))?
            .try_into()
            .map_err(|e| format!("{name}: {e}"))?;
        pinned.push(pin(link, name)?);
    }
    let prog: &mut CgroupSock = bpf
        .program_mut("sock_create")
        .ok_or("no program sock_create")?
        .try_into()
        .map_err(|e| format!("sock_create: {e}"))?;
    prog.load().map_err(|e| format!("sock_create: {e}"))?;
    let id = prog
        .attach(&cgroup, CgroupAttachMode::Single)
        .map_err(|e| format!("attaching sock_create: {e}"))?;
    let link: FdLink = prog
        .take_link(id)
        .map_err(|e| format!("sock_create: {e}"))?
        .try_into()
        .map_err(|e| format!("sock_create: {e}"))?;
    pinned.push(pin(link, "sock_create")?);

    let also = args
        .model
        .map(|m| format!(" and the model endpoint {m} (not judged or logged)"))
        .unwrap_or_default();
    eprintln!(
        "warden-guard: cgroup {} may connect only to {}{also}",
        dir.display(),
        proxy
    );

    // The child joins the cgroup itself, drops to the agent user with no
    // capabilities, then execs: no moment outside the cgroup or with privileges.
    let procs = dir.join("cgroup.procs");
    let (uid, gid) = args.user;
    let mut agent = Command::new("/bin/sh");
    if own_proxy.is_some() {
        let url = format!("http://{proxy}");
        for var in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
        ] {
            agent.env(var, &url);
        }
        agent.env_remove("NO_PROXY").env_remove("no_proxy");
    }
    let status = agent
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
    remove_pins(&pins);
    drop(pinned); // last references: the programs detach
    drop(bpf);
    drop(own_proxy);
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
