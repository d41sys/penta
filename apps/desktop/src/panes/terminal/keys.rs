//! What a key, a paste or the pointer sends to a program that reads the terminal raw: the
//! bytes xterm sends, since the shell runs with `TERM=xterm-256color`.

use vt100::{MouseProtocolEncoding, MouseProtocolMode};
use weft::{KeyEvent, Mods};

/// The bytes `ev` sends, or `None` for a key the window keeps (Cmd shortcuts, keys with no
/// byte). `app_cursor` is the program's application cursor mode (`CSI ? 1 h`): the arrows,
/// Home and End then send `ESC O x` instead of `ESC [ x`.
pub(super) fn raw_key_bytes(ev: &KeyEvent, app_cursor: bool) -> Option<Vec<u8>> {
    let m = ev.mods;
    if m.cmd {
        return None;
    }
    // xterm's modifier parameter: 1, plus 1 for Shift, 2 for Alt, 4 for Control.
    let modifier = 1 + u8::from(m.shift) + 2 * u8::from(m.alt) + 4 * u8::from(m.ctrl);
    let cursor = |c: char| -> Vec<u8> {
        if modifier > 1 {
            format!("\x1b[1;{modifier}{c}").into_bytes()
        } else if app_cursor {
            format!("\x1bO{c}").into_bytes()
        } else {
            format!("\x1b[{c}").into_bytes()
        }
    };
    let tilde = |n: u8| -> Vec<u8> {
        if modifier > 1 {
            format!("\x1b[{n};{modifier}~").into_bytes()
        } else {
            format!("\x1b[{n}~").into_bytes()
        }
    };
    let function = |c: char| -> Vec<u8> {
        if modifier > 1 {
            format!("\x1b[1;{modifier}{c}").into_bytes()
        } else {
            format!("\x1bO{c}").into_bytes()
        }
    };
    // Alt sends Escape before the key's own bytes.
    let alt = |bytes: &[u8]| -> Vec<u8> {
        if m.alt {
            [&[0x1b], bytes].concat()
        } else {
            bytes.to_vec()
        }
    };
    Some(match ev.key.as_str() {
        "ArrowUp" => cursor('A'),
        "ArrowDown" => cursor('B'),
        "ArrowRight" => cursor('C'),
        "ArrowLeft" => cursor('D'),
        "Home" => cursor('H'),
        "End" => cursor('F'),
        "Insert" => tilde(2),
        "Delete" => tilde(3),
        "PageUp" => tilde(5),
        "PageDown" => tilde(6),
        "F1" => function('P'),
        "F2" => function('Q'),
        "F3" => function('R'),
        "F4" => function('S'),
        "F5" => tilde(15),
        "F6" => tilde(17),
        "F7" => tilde(18),
        "F8" => tilde(19),
        "F9" => tilde(20),
        "F10" => tilde(21),
        "F11" => tilde(23),
        "F12" => tilde(24),
        "Enter" => alt(b"\r"),
        "Escape" => alt(&[0x1b]),
        "Tab" if m.shift => b"\x1b[Z".to_vec(),
        "Tab" => alt(b"\t"),
        "Backspace" if m.ctrl => alt(&[0x08]),
        "Backspace" => alt(&[0x7f]),
        "Space" if m.ctrl => alt(&[0x00]),
        "Space" => alt(b" "),
        key => {
            let mut chars = key.chars();
            let (Some(c), None) = (chars.next(), chars.next()) else {
                return None;
            };
            if m.ctrl {
                // Ctrl+A..Z and the few punctuation chords map onto the C0 controls.
                let byte = match c.to_ascii_lowercase() {
                    l @ 'a'..='z' => l as u8 - b'a' + 1,
                    '[' | '3' => 0x1b,
                    '\\' | '4' => 0x1c,
                    ']' | '5' => 0x1d,
                    '^' | '6' => 0x1e,
                    '_' | '-' | '7' => 0x1f,
                    '@' | '2' | ' ' => 0x00,
                    '?' | '8' => 0x7f,
                    _ => return None,
                };
                return Some(alt(&[byte]));
            }
            let mut buf = [0u8; 4];
            alt(c.encode_utf8(&mut buf).as_bytes())
        }
    })
}

/// What a paste of `text` sends to a program: line breaks as the Return key sends them, tabs,
/// and no other control character (no Escape, so no sequence at all, no Delete, no C1 control
/// such as U+009B, which some terminals read as `ESC [`): a paste is text, never keys that edit
/// or end it. When the program turned bracketed paste on (`CSI ? 2004 h`) it goes between the
/// markers, which then cannot be in it.
pub(super) fn paste_bytes(text: &str, bracketed: bool) -> Vec<u8> {
    let body: String = text
        .replace("\r\n", "\r")
        .replace('\n', "\r")
        .chars()
        .filter(|c| matches!(c, '\t' | '\r') || !c.is_control())
        .collect();
    if !bracketed {
        return body.into_bytes();
    }
    format!("\x1b[200~{body}\x1b[201~").into_bytes()
}

/// A mouse button, as xterm numbers them in its reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Button {
    Left,
    Right,
}

impl Button {
    fn code(self) -> u16 {
        match self {
            Button::Left => 0,
            Button::Right => 2,
        }
    }
}

/// What the pointer did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PointerKind {
    Press(Button),
    Release(Button),
    /// It moved to another cell, with the button held, if one is.
    Motion(Option<Button>),
    Wheel {
        up: bool,
    },
}

/// A pointer event over the grid: `col` and `row` count cells from the top left, from 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Pointer {
    pub kind: PointerKind,
    pub col: u16,
    pub row: u16,
    pub mods: Mods,
}

/// The report of `p` to a program that turned mouse reporting on, in its encoding, or `None`
/// when its mode does not ask for this kind of event (or a default-encoded position is past
/// column or row 223, which that encoding cannot carry).
pub(super) fn mouse_bytes(
    p: Pointer,
    mode: MouseProtocolMode,
    encoding: MouseProtocolEncoding,
) -> Option<Vec<u8>> {
    use MouseProtocolMode as M;
    let wanted = match p.kind {
        PointerKind::Press(_) | PointerKind::Wheel { .. } => mode != M::None,
        PointerKind::Release(_) => {
            matches!(mode, M::PressRelease | M::ButtonMotion | M::AnyMotion)
        }
        PointerKind::Motion(Some(_)) => matches!(mode, M::ButtonMotion | M::AnyMotion),
        PointerKind::Motion(None) => mode == M::AnyMotion,
    };
    if !wanted {
        return None;
    }
    let release = matches!(p.kind, PointerKind::Release(_));
    let mut code = match p.kind {
        PointerKind::Press(b) => b.code(),
        // Only SGR says which button went up; the older encodings send "released" (3).
        PointerKind::Release(b) if encoding == MouseProtocolEncoding::Sgr => b.code(),
        PointerKind::Release(_) => 3,
        PointerKind::Motion(b) => 32 + b.map_or(3, Button::code),
        PointerKind::Wheel { up } => {
            if up {
                64
            } else {
                65
            }
        }
    };
    // X10 mode (`CSI ? 9 h`) reports no modifiers.
    if mode != M::Press {
        code +=
            4 * u16::from(p.mods.shift) + 8 * u16::from(p.mods.alt) + 16 * u16::from(p.mods.ctrl);
    }
    let (x, y) = (p.col + 1, p.row + 1);
    match encoding {
        MouseProtocolEncoding::Sgr => {
            let end = if release { 'm' } else { 'M' };
            Some(format!("\x1b[<{code};{x};{y}{end}").into_bytes())
        }
        MouseProtocolEncoding::Default => {
            let byte = |v: u16| u8::try_from(32 + v).ok();
            Some(vec![0x1b, b'[', b'M', byte(code)?, byte(x)?, byte(y)?])
        }
        // `CSI ? 1005 h`: each value as the UTF-8 character 32 + value, up to xterm's 2015.
        MouseProtocolEncoding::Utf8 => {
            let mut out = b"\x1b[M".to_vec();
            for v in [code, x, y] {
                let c = char::from_u32(u32::from(32 + v)).filter(|_| v <= 2015)?;
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            Some(out)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn at(kind: PointerKind, col: u16, row: u16) -> Pointer {
        Pointer {
            kind,
            col,
            row,
            mods: Mods::default(),
        }
    }

    #[test]
    fn the_pointer_is_reported_as_the_program_asked() {
        use MouseProtocolEncoding as E;
        use MouseProtocolMode as M;
        let press = at(PointerKind::Press(Button::Left), 9, 4);
        let release = at(PointerKind::Release(Button::Left), 9, 4);
        let drag = at(PointerKind::Motion(Some(Button::Left)), 10, 4);
        let hover = at(PointerKind::Motion(None), 10, 4);
        let wheel_up = at(PointerKind::Wheel { up: true }, 0, 0);
        let wheel_down = at(PointerKind::Wheel { up: false }, 0, 0);

        // Nothing while the program has not asked.
        assert_eq!(mouse_bytes(press, M::None, E::Sgr), None);
        assert_eq!(mouse_bytes(wheel_up, M::None, E::Sgr), None);

        // SGR (1006): the button, 1-based cell, M for down and m for up.
        assert_eq!(
            mouse_bytes(press, M::PressRelease, E::Sgr),
            Some(b"\x1b[<0;10;5M".to_vec())
        );
        assert_eq!(
            mouse_bytes(release, M::PressRelease, E::Sgr),
            Some(b"\x1b[<0;10;5m".to_vec())
        );
        assert_eq!(
            mouse_bytes(wheel_up, M::PressRelease, E::Sgr),
            Some(b"\x1b[<64;1;1M".to_vec())
        );
        assert_eq!(
            mouse_bytes(wheel_down, M::PressRelease, E::Sgr),
            Some(b"\x1b[<65;1;1M".to_vec())
        );
        let mut right = at(PointerKind::Press(Button::Right), 0, 0);
        right.mods.ctrl = true;
        right.mods.shift = true;
        assert_eq!(
            mouse_bytes(right, M::PressRelease, E::Sgr),
            Some(b"\x1b[<22;1;1M".to_vec())
        );

        // Motion only in the modes that ask for it: 1002 with a button held, 1003 always.
        assert_eq!(mouse_bytes(drag, M::PressRelease, E::Sgr), None);
        assert_eq!(
            mouse_bytes(drag, M::ButtonMotion, E::Sgr),
            Some(b"\x1b[<32;11;5M".to_vec())
        );
        assert_eq!(mouse_bytes(hover, M::ButtonMotion, E::Sgr), None);
        assert_eq!(
            mouse_bytes(hover, M::AnyMotion, E::Sgr),
            Some(b"\x1b[<35;11;5M".to_vec())
        );

        // X10 (9): presses only, without modifiers, as bytes of 32 + value.
        assert_eq!(
            mouse_bytes(press, M::Press, E::Default),
            Some(vec![0x1b, b'[', b'M', 32, 32 + 10, 32 + 5])
        );
        assert_eq!(mouse_bytes(release, M::Press, E::Default), None);
        assert_eq!(
            mouse_bytes(right, M::Press, E::Default),
            Some(vec![0x1b, b'[', b'M', 32 + 2, 33, 33])
        );
        // The default encoding says "released" (3) without the button.
        assert_eq!(
            mouse_bytes(release, M::PressRelease, E::Default),
            Some(vec![0x1b, b'[', b'M', 32 + 3, 32 + 10, 32 + 5])
        );
        // Past column 223 the default encoding cannot say where; UTF-8 (1005) can.
        let far = at(PointerKind::Press(Button::Left), 299, 0);
        assert_eq!(mouse_bytes(far, M::PressRelease, E::Default), None);
        let mut utf8 = b"\x1b[M ".to_vec();
        utf8.extend_from_slice("\u{14c}!".as_bytes());
        assert_eq!(mouse_bytes(far, M::PressRelease, E::Utf8), Some(utf8));
    }

    fn key(k: &str, app_cursor: bool, f: fn(&mut weft::Mods)) -> Option<Vec<u8>> {
        let mut ev = KeyEvent::new(k);
        f(&mut ev.mods);
        raw_key_bytes(&ev, app_cursor)
    }

    const NONE: fn(&mut weft::Mods) = |_| {};

    #[test]
    fn keys_become_the_bytes_xterm_sends() {
        assert_eq!(key("q", false, NONE), Some(b"q".to_vec()));
        assert_eq!(key("Enter", false, NONE), Some(b"\r".to_vec()));
        assert_eq!(key("Backspace", false, NONE), Some(vec![0x7f]));
        assert_eq!(key("ArrowUp", false, NONE), Some(b"\x1b[A".to_vec()));
        assert_eq!(key("c", false, |m| m.ctrl = true), Some(vec![0x03]));
        assert_eq!(key("C", false, |m| m.ctrl = true), Some(vec![0x03]));
        assert_eq!(key("b", false, |m| m.alt = true), Some(b"\x1bb".to_vec()));
        assert_eq!(key("é", false, NONE), Some("é".as_bytes().to_vec()));
        assert_eq!(
            key("Tab", false, |m| m.shift = true),
            Some(b"\x1b[Z".to_vec())
        );
        // Cmd chords stay with the window (copy, paste, the palette).
        assert_eq!(key("v", false, |m| m.cmd = true), None);
        assert_eq!(key("F13", false, NONE), None);
    }

    #[test]
    fn full_screen_keys_follow_the_cursor_mode_and_modifiers() {
        // Application cursor mode (vim, less) switches the arrows, Home and End to SS3.
        assert_eq!(key("ArrowUp", true, NONE), Some(b"\x1bOA".to_vec()));
        assert_eq!(key("Home", true, NONE), Some(b"\x1bOH".to_vec()));
        assert_eq!(key("End", false, NONE), Some(b"\x1b[F".to_vec()));
        // A modifier is a parameter in either mode.
        assert_eq!(
            key("ArrowRight", true, |m| m.ctrl = true),
            Some(b"\x1b[1;5C".to_vec())
        );
        assert_eq!(
            key("ArrowLeft", false, |m| m.shift = true),
            Some(b"\x1b[1;2D".to_vec())
        );
        assert_eq!(key("PageDown", false, NONE), Some(b"\x1b[6~".to_vec()));
        assert_eq!(
            key("PageUp", false, |m| m.shift = true),
            Some(b"\x1b[5;2~".to_vec())
        );
        assert_eq!(key("F1", false, NONE), Some(b"\x1bOP".to_vec()));
        assert_eq!(key("F5", false, NONE), Some(b"\x1b[15~".to_vec()));
        assert_eq!(key("F12", false, NONE), Some(b"\x1b[24~".to_vec()));
        assert_eq!(
            key("F3", false, |m| m.alt = true),
            Some(b"\x1b[1;3R".to_vec())
        );
        assert_eq!(key("Escape", false, NONE), Some(vec![0x1b]));
        assert_eq!(
            key("x", false, |m| {
                m.ctrl = true;
                m.alt = true;
            }),
            Some(vec![0x1b, 0x18])
        );
    }

    #[test]
    fn a_paste_is_bracketed_only_when_the_program_asked() {
        assert_eq!(paste_bytes("a\nb", false), b"a\rb".to_vec());
        assert_eq!(
            paste_bytes("ls\r\n", true),
            b"\x1b[200~ls\r\x1b[201~".to_vec()
        );
        // A pasted end marker cannot close the paste and run what follows it: no Escape is
        // left in the text, so neither can one rebuilt from the pieces of another.
        assert_eq!(
            paste_bytes("x\x1b[201~rm -rf ~\n", true),
            b"\x1b[200~x[201~rm -rf ~\r\x1b[201~".to_vec()
        );
        let nested = paste_bytes("\x1b[20\x1b[201~1~rm -rf ~\n", true);
        assert_eq!(nested, b"\x1b[200~[20[201~1~rm -rf ~\r\x1b[201~".to_vec());
        assert_eq!(nested.iter().filter(|b| **b == 0x1b).count(), 2);
        // Delete, Ctrl+U, a bell and a C1 CSI go too; tabs stay.
        assert_eq!(
            paste_bytes("a\x7fb\x15c\x07\u{9b}d\te", false),
            b"abcd\te".to_vec()
        );
    }
}
