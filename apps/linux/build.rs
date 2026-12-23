use std::{env, path::PathBuf, process::Command};

fn main() {
    // The tiny-skia glyph cache rasterizes variable fonts at their default
    // coordinates (Saira Thin), even when the layout requests ExtraBold.
    let source = "../android/app/src/main/res/font/saira.ttf";
    println!("cargo:rerun-if-changed={source}");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("Saira-Display.ttf");
    let status = Command::new("/usr/bin/python3")
        .args(["-I", "-m", "fontTools.varLib.instancer", source, "wght=800", "wdth=112", "-o"])
        .arg(output)
        .status()
        .expect("run Python 3 with python3-fonttools to instantiate Saira");
    assert!(status.success(), "could not instantiate Saira for the Linux display face");
}
