//! Give the `dalfox` binary a larger main-thread stack on Windows.
//!
//! The Windows default of 1 MiB is too small for the stack frame clap
//! generates to register the scan flags. Reserve 8 MiB for the main thread.
//!
//! The build script also applies to `cargo install dalfox`. The linker
//! setting targets the binary, and the OS commits pages as the stack grows.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target != "windows" {
        return;
    }

    match std::env::var("CARGO_CFG_TARGET_ENV")
        .unwrap_or_default()
        .as_str()
    {
        // MSVC's linker takes reserve[,commit]; commit is left at the default
        // so the process still starts with a small committed stack.
        "msvc" => println!("cargo:rustc-link-arg-bins=/STACK:8388608"),
        _ => println!("cargo:rustc-link-arg-bins=-Wl,--stack,8388608"),
    }
}
