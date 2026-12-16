//! What dynamic analysis can do from an app that is not root, has no Apple entitlement and
//! leaves SIP on: one row per technique with what it needs, and whether its tool is installed.
//! The table is fixed text; only the tool's presence is looked up, off the UI thread, through
//! the finder every pane uses (`tools::find_on_path`).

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
    pub const fn label(self) -> &'static str {
        match self {
            Self::Root => "Root",
            Self::Entitlement => "Apple entitlement",
            Self::Sip => "SIP",
        }
    }
}

pub struct Capability {
    pub id: &'static str,
    pub technique: &'static str,
    pub needs: &'static [Need],
    /// The program to find on PATH; `None` for a technique Penta has no command for.
    pub tool: Option<&'static str>,
    pub note: &'static str,
}

pub const CAPABILITIES: [Capability; 12] = [
    Capability {
        id: "lldb-launch",
        technique: "lldb: launch a program",
        needs: &[],
        tool: Some("lldb"),
        note: "Starts a program you name under the debugger. Works without root on your own and non-hardened builds; Apple's own programs refuse it.",
    },
    Capability {
        id: "lldb-attach",
        technique: "lldb: attach to a process",
        needs: &[Need::Entitlement, Need::Sip],
        tool: Some("lldb"),
        note: "The target has to allow it (get-task-allow, or no hardened runtime). A hardened program without it, and every Apple program with SIP on, cannot be attached.",
    },
    Capability {
        id: "frida-spawn",
        technique: "frida: start or attach, load a script",
        needs: &[Need::Entitlement, Need::Sip],
        tool: Some("frida"),
        note: "The same task-port rules as lldb: debuggable and non-hardened programs only.",
    },
    Capability {
        id: "frida-trace",
        technique: "frida-trace: trace functions",
        needs: &[Need::Entitlement, Need::Sip],
        tool: Some("frida-trace"),
        note: "Hooks the functions you name in a program you may debug. Same limits as frida.",
    },
    Capability {
        id: "dtruss",
        technique: "dtruss: trace system calls",
        needs: &[Need::Root, Need::Sip],
        tool: Some("dtruss"),
        note: "Runs under sudo. DTrace refuses Apple's protected programs while SIP is on.",
    },
    Capability {
        id: "dtrace",
        technique: "dtrace: one probe",
        needs: &[Need::Root, Need::Sip],
        tool: Some("dtrace"),
        note: "Runs under sudo. Same SIP limit as dtruss.",
    },
    Capability {
        id: "sample",
        technique: "sample: profile a process",
        needs: &[],
        tool: Some("sample"),
        note: "Works on your own processes without root. Hardened programs have not been tried.",
    },
    Capability {
        id: "fs-usage",
        technique: "fs_usage: file system activity",
        needs: &[Need::Root],
        tool: Some("fs_usage"),
        note: "Runs under sudo; macOS refuses it otherwise.",
    },
    Capability {
        id: "log-stream",
        technique: "log stream: unified log",
        needs: &[],
        tool: Some("log"),
        note: "Most entries are visible without root; some options need it.",
    },
    Capability {
        id: "dyld-insert",
        technique: "Inject a library (DYLD_INSERT_LIBRARIES)",
        needs: &[Need::Entitlement, Need::Sip],
        tool: None,
        note: "Not supported. macOS ignores it for hardened programs without allow-dyld-environment-variables and for Apple programs.",
    },
    Capability {
        id: "endpoint-security",
        technique: "Watch every process (Endpoint Security)",
        needs: &[Need::Entitlement, Need::Root],
        tool: None,
        note: "Not supported. It needs an entitlement only Apple grants and a root system extension.",
    },
    Capability {
        id: "hook-protected",
        technique: "Hook Apple or hardened apps",
        needs: &[Need::Entitlement, Need::Sip],
        tool: None,
        note: "Not supported. SIP and the hardened runtime refuse it unless you turn them off, which Penta does not ask for.",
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
pub fn install_hint(bin: &str) -> &'static str {
    match bin {
        "lldb" => "Install the Xcode command line tools: xcode-select --install",
        "frida" | "frida-trace" => "Install Frida's tools: pip install frida-tools",
        _ => "This program comes with macOS but was not found on PATH.",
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

/// The needs of a row as one line.
pub fn needs(cap: &Capability) -> String {
    if cap.needs.is_empty() {
        "Nothing extra".to_string()
    } else {
        cap.needs
            .iter()
            .map(|n| n.label())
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
