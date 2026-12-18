//! Compile the BPF program with clang (`$CLANG`, default `clang`).

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let src = "bpf/guard.bpf.c";
    println!("cargo:rerun-if-changed={src}");
    println!("cargo:rerun-if-env-changed=CLANG");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("guard.bpf.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".into());
    // linux/types.h pulls in asm/types.h, which lives under the host triplet.
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let status = Command::new(&clang)
        .args([
            "-target",
            "bpf",
            "-O2",
            "-g",
            "-Wall",
            "-Werror",
            "-Wno-unused-parameter",
        ])
        .arg(format!("-I/usr/include/{arch}-linux-gnu"))
        .args(["-c", src, "-o"])
        .arg(&out)
        .status()
        .unwrap_or_else(|e| {
            panic!("running {clang}: {e} (set CLANG to a clang with the BPF target)")
        });
    assert!(status.success(), "{clang} failed to compile {src}");
}
