//! What dynamic analysis can do from an app that is not root, has no Apple entitlement and
//! leaves SIP on: one row per technique with what it needs, and whether its tool is installed.
//! The table is fixed text; only the tool's presence is looked up, off the UI thread, through
//! the finder every pane uses (`tools::find_on_path`).

use weft::Cx;
use weft::kit::Tone;

use crate::panes::tools;

/// What a technique needs beyond the tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Root,
    Entitlement,
    Sip,
}

impl Need {
    /// The word for it; "Root" and "SIP" are names and stay as they are.
    fn label<'a>(self, cx: &'a Cx) -> &'a str {
        match self {
            Self::Root => "Root",
            Self::Entitlement => cx.text("dynamic_re.need.entitlement"),
            Self::Sip => "SIP",
        }
    }
}

pub struct Capability {
    pub id: &'static str,
    /// The catalog key of its name.
    pub technique: &'static str,
    pub needs: &'static [Need],
    /// The program to find on PATH; `None` for a technique Penta has no command for.
    pub tool: Option<&'static str>,
    /// The catalog key of what to expect of it.
    pub note: &'static str,
}

pub const CAPABILITIES: [Capability; 12] = [
    Capability {
        id: "lldb-launch",
        technique: "dynamic_re.kind.lldb_launch",
        needs: &[],
        tool: Some("lldb"),
        note: "dynamic_re.note.lldb_launch",
    },
    Capability {
        id: "lldb-attach",
        technique: "dynamic_re.kind.lldb_attach",
        needs: &[Need::Entitlement, Need::Sip],
        tool: Some("lldb"),
        note: "dynamic_re.note.lldb_attach",
    },
    Capability {
        id: "frida-spawn",
        technique: "dynamic_re.cap.frida_spawn",
        needs: &[Need::Entitlement, Need::Sip],
        tool: Some("frida"),
        note: "dynamic_re.note.frida_spawn",
    },
    Capability {
        id: "frida-trace",
        technique: "dynamic_re.kind.frida_trace",
        needs: &[Need::Entitlement, Need::Sip],
        tool: Some("frida-trace"),
        note: "dynamic_re.note.frida_trace",
    },
    Capability {
        id: "dtruss",
        technique: "dynamic_re.kind.dtruss",
        needs: &[Need::Root, Need::Sip],
        tool: Some("dtruss"),
        note: "dynamic_re.note.dtruss",
    },
    Capability {
        id: "dtrace",
        technique: "dynamic_re.kind.dtrace",
        needs: &[Need::Root, Need::Sip],
        tool: Some("dtrace"),
        note: "dynamic_re.note.dtrace",
    },
    Capability {
        id: "sample",
        technique: "dynamic_re.kind.sample",
        needs: &[],
        tool: Some("sample"),
        note: "dynamic_re.note.sample",
    },
    Capability {
        id: "fs-usage",
        technique: "dynamic_re.kind.fs_usage",
        needs: &[Need::Root],
        tool: Some("fs_usage"),
        note: "dynamic_re.note.fs_usage",
    },
    Capability {
        id: "log-stream",
        technique: "dynamic_re.kind.log_stream",
        needs: &[],
        tool: Some("log"),
        note: "dynamic_re.note.log_stream",
    },
    Capability {
        id: "dyld-insert",
        technique: "dynamic_re.cap.dyld_insert",
        needs: &[Need::Entitlement, Need::Sip],
        tool: None,
        note: "dynamic_re.note.dyld_insert",
    },
    Capability {
        id: "endpoint-security",
        technique: "dynamic_re.cap.endpoint_security",
        needs: &[Need::Entitlement, Need::Root],
        tool: None,
        note: "dynamic_re.note.endpoint_security",
    },
    Capability {
        id: "hook-protected",
        technique: "dynamic_re.cap.hook_protected",
        needs: &[Need::Entitlement, Need::Sip],
        tool: None,
        note: "dynamic_re.note.hook_protected",
    },
];

/// The tools of [`CAPABILITIES`] and the session builder, once each.
pub const TOOLS: [&str; 8] = [
    "lldb",
    "frida",
    "frida-trace",
    "dtruss",
    "dtrace",
    "sample",
    "fs_usage",
    "log",
];

/// How to get a tool that is not on PATH.
pub fn install_hint<'a>(cx: &'a Cx, bin: &str) -> &'a str {
    match bin {
        "lldb" => cx.text("dynamic_re.install.xcode"),
        "frida" | "frida-trace" => cx.text("dynamic_re.install.frida"),
        _ => cx.text("dynamic_re.install.macos"),
    }
}

/// Which of [`TOOLS`] were found, or `None` while the look-up runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Installed(Option<Vec<(&'static str, bool)>>);

impl Installed {
    /// Looks every tool up. Blocking: the login shell may be asked for its PATH.
    pub fn probe() -> Vec<(&'static str, bool)> {
        TOOLS
            .iter()
            .map(|&bin| (bin, tools::find_on_path(bin).is_some()))
            .collect()
    }

    pub fn set(&mut self, found: Vec<(&'static str, bool)>) {
        self.0 = Some(found);
    }

    pub fn clear(&mut self) {
        self.0 = None;
    }

    /// Whether `bin` is installed; `None` while it is not known.
    pub fn of(&self, bin: &str) -> Option<bool> {
        self.0
            .as_ref()
            .map(|t| t.iter().any(|(b, found)| *b == bin && *found))
    }
}

/// The words and tone of a row's status.
pub fn status(cap: &Capability, installed: &Installed) -> (&'static str, Tone) {
    match cap.tool {
        None => ("Not supported", Tone::Danger),
        Some(bin) => match installed.of(bin) {
            None => ("Checking", Tone::Neutral),
            Some(true) => ("Installed", Tone::Success),
            Some(false) => ("Not installed", Tone::Warning),
        },
    }
}

/// The catalog key of the word [`status`] gives.
pub fn status_key(words: &str) -> &'static str {
    match words {
        "Not supported" => "dynamic_re.status.unsupported",
        "Checking" => "dynamic_re.status.checking",
        "Installed" => "dynamic_re.status.installed",
        _ => "dynamic_re.status.missing",
    }
}

/// The needs of a row as one line.
pub fn needs(cx: &Cx, cap: &Capability) -> String {
    if cap.needs.is_empty() {
        cx.text("dynamic_re.need.none").to_string()
    } else {
        cap.needs
            .iter()
            .map(|n| n.label(cx))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_a_row_names_is_looked_up_and_each_row_says_why() {
        for cap in &CAPABILITIES {
            if let Some(bin) = cap.tool {
                assert!(TOOLS.contains(&bin), "{bin}");
            }
            assert!(!cap.note.is_empty());
        }
        for kind in super::super::build::Kind::ALL {
            assert!(TOOLS.contains(&kind.bin()), "{}", kind.bin());
            assert!(CAPABILITIES.iter().any(|c| c.tool == Some(kind.bin())));
        }
    }

    #[test]
    fn a_tool_is_checking_until_the_look_up_answers() {
        let mut installed = Installed::default();
        let lldb = &CAPABILITIES[0];
        assert_eq!(status(lldb, &installed), ("Checking", Tone::Neutral));
        installed.set(vec![("lldb", true), ("frida", false)]);
        assert_eq!(status(lldb, &installed), ("Installed", Tone::Success));
        assert_eq!(
            status(&CAPABILITIES[2], &installed),
            ("Not installed", Tone::Warning)
        );
        assert_eq!(status(&CAPABILITIES[9], &installed).0, "Not supported");
    }
}
