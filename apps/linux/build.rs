use std::{env, path::PathBuf, process::Command};

fn main() {
    // The tiny-skia glyph cache rasterizes variable fonts at their default
    // coordinates (Saira Thin), even when the layout requests ExtraBold.
    let source = "../android/app/src/main/res/font/saira.ttf";
    println!("cargo:rerun-if-changed={source}");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("Saira-Display.ttf");
    let status = Command::new("/usr/bin/python3")
        .args(["-I", "-c", r#"
import sys
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
font = TTFont(sys.argv[1], recalcTimestamp=False)
instantiateVariableFont(font, {'wght': 800, 'wdth': 112}, inplace=True)
# cosmic-text 0.12 requires an exact stretch match before family selection.
# Keep the 112% outlines but share the normal class with the CJK fallback.
font['OS/2'].usWidthClass = 5
font.save(sys.argv[2])
"#, source])
        .arg(output)
        .status()
        .expect("run Python 3 with python3-fonttools to instantiate Saira");
    assert!(status.success(), "could not instantiate Saira for the Linux display face");
}
