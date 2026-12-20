//! Links the engine: the C library of cb2 with libsodium, BLAKE3 and liboqs
//! inside, which the crate has for every platform it supports.
//!
//! `CB2_LIB_DIR` names a folder with a `cb2_c` library of your own instead,
//! for a platform the crate has no engine for.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=CB2_LIB_DIR");
    println!("cargo:rerun-if-env-changed=CB2_ENGINES");
    if env::var_os("DOCS_RS").is_some() {
        return;
    }
    if let Some(own) = env::var_os("CB2_LIB_DIR") {
        println!("cargo:rustc-link-search=native={}", Path::new(&own).display());
        println!("cargo:rustc-link-lib=cb2_c");
        return;
    }
    let target = env::var("TARGET").expect("cargo sets TARGET");
    match target.as_str() {
        "aarch64-apple-darwin" => link_static("macosx-arm64", &["c++"]),
        "x86_64-apple-darwin" => link_static("macosx-x86_64", &["c++"]),
        "aarch64-unknown-linux-gnu" => link_static("linux-aarch64", &["m", "pthread"]),
        "x86_64-unknown-linux-gnu" => link_static("linux-x86_64", &["m", "pthread"]),
        "x86_64-pc-windows-msvc" | "x86_64-pc-windows-gnu" => ship_dll(),
        _ => panic!(
            "cb2-token has no engine for {target}. Build the C library (bindings/c in \
             https://github.com/Crdzbird/cb2) and name its folder in CB2_LIB_DIR."
        ),
    }
}

/// Where the engine of a platform is: in the crate as published, or where
/// the build scripts of the repository put it.
fn engine(platform: &str, file: &str) -> PathBuf {
    let here = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let own = env::var_os("CB2_ENGINES").map(PathBuf::from);
    let places = [own, Some(here.join("engines")), Some(here.join("../../engines"))];
    let found = places.into_iter().flatten().map(|place| place.join(platform).join(file)).find(|path| path.is_file());
    let path = found.unwrap_or_else(|| {
        panic!("no {file} for {platform}: in a clone of the repository run scripts/engine/build_engines.sh {platform}")
    });
    println!("cargo:rerun-if-changed={}", path.display());
    path
}

/// Links the engine from a folder that has nothing else in it: beside a
/// shared library of the same name some linkers would take that one.
fn link_static(platform: &str, system: &[&str]) {
    let out = out_dir();
    fs::copy(engine(platform, "libcb2_c.a"), out.join("libcb2_c.a")).expect("the engine can be copied to OUT_DIR");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=cb2_c");
    for library in system {
        println!("cargo:rustc-link-lib={library}");
    }
}

fn out_dir() -> PathBuf {
    PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"))
}

/// On Windows the engine goes beside the program as a DLL: it is built with
/// `MinGW`, whose static libraries the linker of Visual C++ cannot read.
/// Cargo finds it in `OUT_DIR` for run and test.
fn ship_dll() {
    let out = out_dir();
    let dll = engine("windows-x86_64", "cb2_c.dll");
    let profile = out.ancestors().nth(3).expect("OUT_DIR is inside the target folder");
    for folder in [out.as_path(), profile] {
        fs::copy(&dll, folder.join("cb2_c.dll")).expect("the DLL can be copied beside the program");
    }
    println!("cargo:rustc-link-search=native={}", out.display());
}
