//! The workspace profile: which panes a workspace lists. It hides panes from the lists only; every
//! pane stays one search away, and an open one stays open.

/// Which kind of work a workspace is for. A new workspace is for Web and API testing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WorkspaceProfile {
    #[default]
    WebApi,
    ReverseEngineering,
    BlueOps,
    GrcPrivacy,
    /// Every pane.
    All,
}

impl WorkspaceProfile {
    pub const ALL: [WorkspaceProfile; 5] = [
        WorkspaceProfile::WebApi,
        WorkspaceProfile::ReverseEngineering,
        WorkspaceProfile::BlueOps,
        WorkspaceProfile::GrcPrivacy,
        WorkspaceProfile::All,
    ];

    /// The name it is saved under.
    pub fn id(self) -> &'static str {
        match self {
            WorkspaceProfile::WebApi => "web_api",
            WorkspaceProfile::ReverseEngineering => "reverse_engineering",
            WorkspaceProfile::BlueOps => "blue_ops",
            WorkspaceProfile::GrcPrivacy => "grc_privacy",
            WorkspaceProfile::All => "all",
        }
    }

    pub fn from_id(id: &str) -> Option<WorkspaceProfile> {
        WorkspaceProfile::ALL.into_iter().find(|p| p.id() == id)
    }
}
