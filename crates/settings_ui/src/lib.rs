//! What the Settings pane is built from, for any app state `S`: groups of rows that the
//! pane's search filters, and the controls a row ends in ([`page`]).
//!
//! The sections themselves still live with the desktop app: each reads and writes the app's
//! own state. A section moves here once it reaches that state through a trait.

pub mod page;
