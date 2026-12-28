//! What the pane holds: the framework the workspace chose, its posture, the filters of each
//! tab, and the actions that change them. Everything slow (reading, saving, importing, finding
//! dangling links, rendering) runs on the host and comes back through `App::spawn`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use domain::grc::catalogue::Catalogue;
use domain::grc::posture::{
    self, ControlState, EvidenceLink, EvidenceRef, GapKind, ImplStatus, Posture, date_of_ms,
};
use weft::kit::Tone;

use super::checks::Checks;
use super::host::{Candidate, Entry, Opened, Source};
use crate::App;
use crate::host::now_ms;
use ui::listing::{Cache, Listing, stamp};
use ui::{Held, SplitState};

/// The sub-tabs, in the header's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Controls,
    Evidence,
    Gaps,
    Export,
    Checks,
}

impl Tab {
    pub const ALL: [Tab; 5] = [
        Self::Controls,
        Self::Evidence,
        Self::Gaps,
        Self::Export,
        Self::Checks,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Self::Controls => "policy.tab.controls",
            Self::Evidence => "policy.tab.evidence",
            Self::Gaps => "policy.tab.gaps",
            Self::Export => "policy.tab.export",
            Self::Checks => "policy.tab.checks",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

/// Where a region's data is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Load {
    #[default]
    Idle,
    Loading,
    Ready,
    Failed(String),
}

/// A listed gap: the control's place in the catalogue and why it is one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct GapRow {
    pub(super) index: usize,
    pub(super) kinds: Vec<domain::grc::posture::GapKind>,
}

/// The framework the workspace chose.
pub struct Open {
    pub cat: Arc<Catalogue>,
    pub posture: Posture,
}

impl From<Opened> for Open {
    fn from(o: Opened) -> Open {
        Open {
            cat: Arc::new(o.catalogue),
            posture: o.posture,
        }
    }
}

/// The formats Export writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    #[default]
    Oscal,
    Csv,
    Markdown,
}

impl Format {
    pub const ALL: [Format; 3] = [Self::Oscal, Self::Csv, Self::Markdown];

    pub const fn key(self) -> &'static str {
        match self {
            Self::Oscal => "policy.format.oscal",
            Self::Csv => "policy.format.csv",
            Self::Markdown => "policy.format.markdown",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Oscal => "json",
            Self::Csv => "csv",
            Self::Markdown => "md",
        }
    }

    pub const fn language(self) -> &'static str {
        match self {
            Self::Oscal => "json",
            Self::Csv => "text",
            Self::Markdown => "markdown",
        }
    }
}

/// A rendered export.
pub struct Preview {
    pub format: Format,
    pub text: Arc<str>,
    pub version: u64,
}

/// The catalogue file being imported.
#[derive(Default)]
pub struct Import {
    pub path: String,
    pub busy: bool,
    pub error: Option<String>,
}

pub struct State {
    pub tab: Tab,
    pub load: Load,
    pub entries: Vec<Entry>,
    pub open: Option<Open>,
    /// A framework is being read.
    pub opening: bool,
    /// Changes whenever something a listing shows changes: a status, a link, a review date.
    pub rev: u64,
    pub link_counts: HashMap<EvidenceLink, usize>,
    pub dangling: HashSet<EvidenceLink>,
    pub dangling_gen: u64,

    saving: bool,
    save_again: bool,

    // Controls.
    pub framework_open: bool,
    pub family_open: bool,
    /// The header's filter panel of Controls and Gaps.
    pub filters_open: bool,
    pub status_open: bool,
    pub source_open: bool,
    pub family: Option<usize>,
    pub status: Option<ImplStatus>,
    pub query: String,
    /// The control chosen in Controls and Gaps: where Evidence links.
    pub selected: Option<String>,
    pub date_draft: Option<String>,
    pub status_pick_open: bool,
    pub controls_split: SplitState,
    pub(super) controls: Cache<usize>,
    pub import: Option<Import>,

    // Evidence.
    pub source: Source,
    pub candidates: Rc<Vec<Candidate>>,
    pub cand_load: Load,
    pub cand_gen: u64,
    pub cand_query: String,
    pub cand_selected: Option<String>,
    pub file_path: String,
    /// The path asked for is not a file of this workspace.
    pub file_missing: bool,
    pub(super) evidence: Cache<usize>,

    // Gaps.
    pub gap_family_open: bool,
    pub gap_kind_open: bool,
    pub gap_family: Option<usize>,
    pub gap_kind: Option<GapKind>,
    pub gap_query: String,
    pub(super) gaps: Cache<GapRow>,

    // Export.
    pub format: Format,
    pub format_open: bool,
    pub filename: String,
    pub filename_edited: bool,
    pub preview: Option<Preview>,
    pub preview_busy: bool,
    pub preview_error: Option<String>,
    pub overwrite: Option<String>,
    pub last_saved: Option<String>,

    pub checks: Checks,
}

impl Default for State {
    fn default() -> Self {
        State {
            tab: Tab::Controls,
            load: Load::Idle,
            entries: Vec::new(),
            open: None,
            opening: false,
            rev: 0,
            link_counts: HashMap::new(),
            dangling: HashSet::new(),
            dangling_gen: 0,
            saving: false,
            save_again: false,
            framework_open: false,
            family_open: false,
            filters_open: false,
            status_open: false,
            source_open: false,
            family: None,
            status: None,
            query: String::new(),
            selected: None,
            date_draft: None,
            status_pick_open: false,
            controls_split: SplitState::default(),
            controls: Cache::default(),
            import: None,
            source: Source::Findings,
            candidates: Rc::new(Vec::new()),
            cand_load: Load::Idle,
            cand_gen: 0,
            cand_query: String::new(),
            cand_selected: None,
            file_path: String::new(),
            file_missing: false,
            evidence: Cache::default(),
            gap_family_open: false,
            gap_kind_open: false,
            gap_family: None,
            gap_kind: None,
            gap_query: String::new(),
            gaps: Cache::default(),
            format: Format::Oscal,
            format_open: false,
            filename: String::new(),
            filename_edited: false,
            preview: None,
            preview_busy: false,
            preview_error: None,
            overwrite: None,
            last_saved: None,
            checks: Checks::default(),
        }
    }
}

pub fn today() -> String {
    date_of_ms(now_ms())
}

impl State {
    /// The controls the Controls table lists, held until its stamp changes.
    pub(super) fn controls_listing(&self) -> Option<Rc<Held<Listing<usize>>>> {
        let open = self.open.as_ref()?;
        let key = stamp((
            &open.cat.id,
            self.rev,
            self.family,
            self.status,
            &self.query,
        ));
        Some(self.controls.get(key, || {
            let needle = self.query.trim().to_lowercase();
            let mut rows = Vec::new();
            for (at, c) in open.cat.controls.iter().enumerate() {
                if self.family.is_some_and(|f| usize::from(c.family) != f) {
                    continue;
                }
                if self
                    .status
                    .is_some_and(|s| open.posture.status_of(&c.id) != s)
                {
                    continue;
                }
                if !needle.is_empty()
                    && !c.id.to_lowercase().contains(&needle)
                    && !c.title.to_lowercase().contains(&needle)
                {
                    continue;
                }
                rows.push(at);
            }
            Listing::new(rows, |&at| open.cat.controls[at].id.clone())
        }))
    }

    /// The gaps the Gaps table lists.
    pub(super) fn gaps_listing(&self) -> Option<Rc<Held<Listing<GapRow>>>> {
        let open = self.open.as_ref()?;
        let today = today();
        let key = stamp((
            &open.cat.id,
            self.rev,
            self.dangling_gen,
            self.gap_family,
            self.gap_kind,
            &self.gap_query,
            &today,
        ));
        Some(self.gaps.get(key, || {
            let needle = self.gap_query.trim().to_lowercase();
            let mut rows = Vec::new();
            for g in posture::gaps(&open.cat, &open.posture, &today, &self.dangling) {
                let c = &open.cat.controls[g.index];
                if self.gap_family.is_some_and(|f| usize::from(c.family) != f) {
                    continue;
                }
                if self.gap_kind.is_some_and(|k| !g.kinds.contains(&k)) {
                    continue;
                }
                if !needle.is_empty()
                    && !c.id.to_lowercase().contains(&needle)
                    && !c.title.to_lowercase().contains(&needle)
                {
                    continue;
                }
                rows.push(GapRow {
                    index: g.index,
                    kinds: g.kinds,
                });
            }
            Listing::new(rows, |g| open.cat.controls[g.index].id.clone())
        }))
    }

    /// The candidates the Evidence table lists.
    pub(super) fn evidence_listing(&self) -> Rc<Held<Listing<usize>>> {
        let key = stamp((self.cand_gen, self.rev, &self.cand_query));
        self.evidence.get(key, || {
            let needle = self.cand_query.trim().to_lowercase();
            let mut rows = Vec::new();
            for (at, c) in self.candidates.iter().enumerate() {
                if !needle.is_empty()
                    && !c.label.to_lowercase().contains(&needle)
                    && !c.detail.to_lowercase().contains(&needle)
                {
                    continue;
                }
                rows.push(at);
            }
            Listing::new(rows, |&at| self.candidates[at].link.reference())
        })
    }

    pub fn selected_state(&self) -> Option<&ControlState> {
        let open = self.open.as_ref()?;
        open.posture.get(self.selected.as_deref()?)
    }

    pub fn default_filename(&self, format: Format) -> String {
        let id = self.open.as_ref().map_or("grc", |o| o.cat.id.as_str());
        format!("{id}-posture.{}", format.extension())
    }

    /// The control chosen, when the open catalogue has it.
    pub fn selected_control(&self) -> Option<&domain::grc::catalogue::CatControl> {
        let open = self.open.as_ref()?;
        let at = open.cat.position(self.selected.as_deref()?)?;
        open.cat.controls.get(at)
    }
}

// ---- Loading ---------------------------------------------------------------------------------

/// Reads the frameworks on offer and the workspace's choice.
pub fn load(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.policy_grc.load = Load::Loading;
    app.spawn(host.grc_load(), |app, _, result| match result {
        Ok(loaded) => {
            let st = &mut app.policy_grc;
            st.entries = loaded.entries;
            st.open = loaded.opened.map(Open::from);
            st.load = Load::Ready;
            changed(app);
            refresh_dangling(app);
        }
        Err(e) => {
            let e = e.words(app);
            app.policy_grc.load = Load::Failed(app.format("policy.load_failed", &[("e", &e)]));
        }
    });
}

/// The pane was shown: reads the workspace's state the first time.
pub fn opened(app: &mut App) {
    if app.policy_grc.load == Load::Idle {
        load(app);
    }
}

/// Makes the framework `id` the workspace's.
pub fn choose_framework(app: &mut App, id: &str) {
    if app.policy_grc.open.as_ref().is_some_and(|o| o.cat.id == id) {
        return;
    }
    let Some(host) = app.host.clone() else {
        return;
    };
    app.policy_grc.opening = true;
    app.spawn(host.grc_open(id.to_string()), |app, _, result| {
        let st = &mut app.policy_grc;
        st.opening = false;
        match result {
            Ok(opened) => {
                st.open = Some(opened.into());
                reset_filters(st);
                changed(app);
                refresh_dangling(app);
            }
            Err(e) => {
                let e = e.words(app);
                app.toast(Tone::Danger, app.format("policy.open_failed", &[("e", &e)]));
            }
        }
    });
}

fn reset_filters(st: &mut State) {
    st.family = None;
    st.status = None;
    st.query.clear();
    st.selected = None;
    st.date_draft = None;
    st.gap_family = None;
    st.gap_kind = None;
    st.gap_query.clear();
    st.preview = None;
    st.filename_edited = false;
    st.filename = String::new();
}

/// Imports the catalogue file the dialog names.
pub fn import(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(draft) = app.policy_grc.import.as_mut() else {
        return;
    };
    if draft.busy || draft.path.trim().is_empty() {
        return;
    }
    draft.busy = true;
    draft.error = None;
    let path = draft.path.clone();
    app.spawn(host.grc_import(path), |app, _, result| match result {
        Ok((entries, opened)) => {
            let st = &mut app.policy_grc;
            st.entries = entries;
            st.open = Some(opened.into());
            st.import = None;
            reset_filters(st);
            changed(app);
            refresh_dangling(app);
            app.toast(Tone::Success, app.text("policy.imported"));
        }
        Err(e) => {
            let e = e.words(app);
            if let Some(draft) = app.policy_grc.import.as_mut() {
                draft.busy = false;
                draft.error = Some(e);
            }
        }
    });
}

// ---- Posture edits ----------------------------------------------------------------------------

/// What a listing shows has changed: bumps the revision and recounts the links.
fn changed(app: &mut App) {
    let st = &mut app.policy_grc;
    st.rev += 1;
    st.link_counts = st
        .open
        .as_ref()
        .map(|o| o.posture.link_counts())
        .unwrap_or_default();
    st.preview = None;
}

/// Changes the chosen framework's state of the control `id`; `shown` says that what a table
/// lists changed (a status, a link, a date) rather than only a note.
pub fn edit(app: &mut App, id: &str, shown: bool, f: impl FnOnce(&mut ControlState)) {
    let Some(open) = app.policy_grc.open.as_mut() else {
        return;
    };
    if !open.posture.edit(id, f) {
        app.toast(Tone::Warning, app.text("policy.posture_full"));
        return;
    }
    if shown {
        changed(app);
    }
    save(app);
}

pub fn set_status(app: &mut App, id: &str, status: ImplStatus) {
    edit(app, id, true, |s| s.status = status);
}

pub fn link(app: &mut App, control: &str, evidence: EvidenceRef) {
    let Some(open) = app.policy_grc.open.as_mut() else {
        return;
    };
    if !open.posture.link(control, evidence) {
        app.toast(Tone::Warning, app.text("policy.already_linked"));
        return;
    }
    changed(app);
    save(app);
    refresh_dangling(app);
}

pub fn unlink(app: &mut App, control: &str, link: &EvidenceLink) {
    let Some(open) = app.policy_grc.open.as_mut() else {
        return;
    };
    open.posture.unlink(control, link);
    changed(app);
    save(app);
    refresh_dangling(app);
}

/// Writes the posture, one write at a time: an edit during a write is written when it ends.
fn save(app: &mut App) {
    let st = &mut app.policy_grc;
    if st.saving {
        st.save_again = true;
        return;
    }
    let Some(open) = st.open.as_ref() else {
        return;
    };
    let Some(host) = app.host.clone() else {
        return;
    };
    let (id, json) = (open.cat.id.clone(), open.posture.to_json());
    st.saving = true;
    st.save_again = false;
    app.spawn(host.grc_save_posture(id, json), |app, _, result| {
        let again = {
            let st = &mut app.policy_grc;
            st.saving = false;
            std::mem::take(&mut st.save_again)
        };
        if let Err(e) = result {
            app.toast(Tone::Danger, app.format("policy.save_failed", &[("e", &e)]));
        }
        if again {
            save(app);
        }
    });
}

/// Finds which links point at nothing now.
pub fn refresh_dangling(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(open) = app.policy_grc.open.as_ref() else {
        return;
    };
    let id = open.cat.id.clone();
    let links: Vec<EvidenceLink> = app.policy_grc.link_counts.keys().cloned().collect();
    app.spawn(host.grc_dangling(links), move |app, _, dangling| {
        let dangling = match dangling {
            Ok(d) => d,
            Err(e) => {
                app.toast(
                    Tone::Danger,
                    app.format("policy.links_unchecked", &[("e", &e)]),
                );
                return;
            }
        };
        let st = &mut app.policy_grc;
        if st.open.as_ref().is_none_or(|o| o.cat.id != id) {
            return;
        }
        let dangling: HashSet<EvidenceLink> = dangling.into_iter().collect();
        if dangling != st.dangling {
            st.dangling = dangling;
            st.dangling_gen += 1;
        }
    });
}

/// Reads what can be linked from the chosen source.
pub fn load_candidates(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let source = app.policy_grc.source;
    if source == Source::Files {
        app.policy_grc.candidates = Rc::new(Vec::new());
        app.policy_grc.cand_load = Load::Ready;
        app.policy_grc.cand_gen += 1;
        return;
    }
    app.policy_grc.cand_load = Load::Loading;
    app.spawn(host.grc_candidates(source), move |app, _, result| {
        let st = &mut app.policy_grc;
        if st.source != source {
            return;
        }
        match result {
            Ok(list) => {
                st.candidates = Rc::new(list);
                st.cand_load = Load::Ready;
                st.cand_gen += 1;
                st.cand_selected = None;
            }
            Err(e) => st.cand_load = Load::Failed(e),
        }
    });
}

pub fn set_source(app: &mut App, source: Source) {
    if app.policy_grc.source != source {
        app.policy_grc.source = source;
        app.policy_grc.cand_query.clear();
        app.policy_grc.file_missing = false;
        load_candidates(app);
    }
}

pub fn select_control(app: &mut App, id: String) {
    let st = &mut app.policy_grc;
    if st.selected.as_deref() != Some(id.as_str()) {
        st.date_draft = None;
        st.selected = Some(id);
    }
}

pub fn select_tab(app: &mut App, tab: Tab) {
    app.policy_grc.filters_open = false;
    app.policy_grc.tab = tab;
    match tab {
        Tab::Evidence => {
            if app.policy_grc.cand_load == Load::Idle {
                load_candidates(app);
            }
        }
        Tab::Export => super::export::render(app),
        Tab::Controls | Tab::Gaps => refresh_dangling(app),
        Tab::Checks => {}
    }
}
