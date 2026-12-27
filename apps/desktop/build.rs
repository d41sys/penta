//! The words of the window are in `locales/`, a JSON file for each language. A key the source says
//! that `en.json` lacks, a language that lacks a key or a `{name}` of one, or a key nothing says
//! stops the build here, with the file and the key. The shared `ui.` words are kept whether or
//! not a pane says one yet.

fn main() {
    weft_catalog::build::check_with(
        "locales",
        &["src", "../../crates/settings_ui/src", "../../crates/ui/src"],
        |c| c.keep("ui."),
    );
    println!("cargo:rerun-if-changed=build.rs");
}
