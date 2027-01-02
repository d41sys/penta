//! Throwaway pictures.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use crate::App;
use std::path::PathBuf;
use weft::Runtime;
use weft::script::{Options, run};

pub fn dir() -> PathBuf {
    let d = PathBuf::from(std::env::var_os("XP_SHOTS").unwrap());
    std::fs::create_dir_all(&d).unwrap();
    d
}
pub fn go(rt: &mut Runtime<App>, src: &str) {
    let mut o = Options::new("pics", dir());
    o.pictures = true;
    for line in src.split('\n').filter(|l| !l.is_empty()) {
        if let Err(e) = run(rt, line, &o) {
            println!("PIC-ERR {line}: {e}");
        }
    }
}
pub fn view(rt: &mut Runtime<App>, w: u32, h: u32, dark: bool, vi: bool) {
    let d = if dark { "on" } else { "off" };
    let l = if vi { "vi" } else { "en" };
    go(
        rt,
        &format!("size {w} {h}\ndark {d}\nlanguage {l}\ntick 400"),
    );
}
pub fn shot(rt: &mut Runtime<App>, name: &str) {
    let d = dir();
    go(
        rt,
        &format!(
            "tick 500\ntree {0}/{name}.json\nshot {0}/{name}.png",
            d.display()
        ),
    );
}

/// Every state (`name`, before, after) at both widths, in light and dark, English and Vietnamese.
pub fn matrix(rt: &mut Runtime<App>, place: &str, states: &[(&str, &str, &str)]) {
    for (w, h) in [(1280, 800), (480, 820)] {
        for dark in [false, true] {
            for vi in [false, true] {
                view(rt, w, h, dark, vi);
                for (name, before, after) in states {
                    go(rt, "move 2 300\ntick 300");
                    go(rt, before);
                    let tone = if dark { "dark" } else { "light" };
                    let tongue = if vi { "vi" } else { "en" };
                    shot(rt, &format!("m-{place}-{w}-{tone}-{tongue}-{name}"));
                    go(rt, after);
                }
            }
        }
    }
}
