use std::path::PathBuf;
use std::process::Command;

fn main() {
    // Only build eBPF objects when the "ebpf" feature is enabled
    #[cfg(feature = "ebpf")]
    {
        let bpf_dir = PathBuf::from("src/bpf");
        let out_dir = PathBuf::from(
            std::env::var("OUT_DIR").expect("OUT_DIR not set"),
        );

        // Compile the eBPF C program into a BPF object file
        let status = Command::new("clang")
            .args([
                "-g",
                "-O2",
                "-target",
                "bpf",
                "-c",
                bpf_dir.join("latency_trace.bpf.c").to_str().unwrap(),
                "-o",
                out_dir.join("latency_trace.bpf.o").to_str().unwrap(),
                "-I",
                bpf_dir.to_str().unwrap(),
            ])
            .status()
            .expect("failed to compile eBPF program; is clang installed?");

        assert!(status.success(), "eBPF compilation failed");

        println!("cargo:rerun-if-changed=src/bpf/latency_trace.bpf.c");
        println!("cargo:rerun-if-changed=src/bpf/latency_trace.h");
    }

    // Rebuild if any source changes
    println!("cargo:rerun-if-changed=src/");
}
