//! The words of the window are in `locales/`, a JSON file for each language. A key the source says
//! that `en.json` lacks, a language that lacks a key or a `{name}` of one, or a key nothing says
//! stops the build here, with the file and the key.

fn main() {
    weft_catalog::build::check("locales", &["src", "../../crates/settings_ui/src"]);
    println!("cargo:rerun-if-changed=build.rs");
}
