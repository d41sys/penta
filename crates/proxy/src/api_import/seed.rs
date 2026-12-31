//! The one way an imported request comes to exist: nothing a file wrote can name a secret of
//! this workspace to be filled in when it is sent.

use std::borrow::Cow;

use domain::sanitize_re_text;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedApiEndpoint {
    pub method: String,
    pub path: String,
    /// The address its request is sent to. What may be said of it is `shown`.
    pub url: String,
    /// The address without its query and login, and with `{name}` for what a variable of the
    /// file put in its path, any of which may be a credential. `path` is written the same way.
    pub shown: String,
    pub summary: String,
    pub sample_body: String,
    /// The headers its request is sent with. A credential may be among them, so they are never
    /// written out.
    #[serde(default, skip_serializing)]
    pub headers: Vec<(String, String)>,
    /// Variables the file gives no value: a request that needs one is not sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<String>,
    /// A vault handle was broken apart. Private, so that only [`Written::seal`] makes one.
    #[serde(skip)]
    pub(super) defused: Defused,
}

/// Whether [`Written::seal`] broke a handle; no other module can name a value of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Defused(bool);

impl Defused {
    pub(super) const fn any(self) -> bool {
        self.0
    }
}

/// A request as a file wrote it.
pub(super) struct Written {
    pub method: String,
    pub path: String,
    pub url: String,
    /// The address with the names of the variables in its path, when there are any.
    pub named: Option<String>,
    pub summary: String,
    pub sample_body: String,
    pub headers: Vec<(String, String)>,
    pub unresolved: Vec<String>,
    /// The file has variables (a Postman collection): a `{{name}}` left over has no value.
    /// Anywhere else it is text, sent as it is written.
    pub variables: bool,
}

impl Written {
    /// In this order: the address as `Url::parse` will read it, control and bidirectional
    /// characters out of what is shown, handles broken apart, then what has no value.
    pub(super) fn seal(self) -> ImportedApiEndpoint {
        let Self {
            method,
            path,
            url,
            named,
            summary,
            mut sample_body,
            mut headers,
            mut unresolved,
            variables,
        } = self;
        let url: String = url
            .trim_matches(|c: char| c <= ' ')
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect();
        let shown = super::shown_url(named.as_deref().unwrap_or(&url));
        let path = match named {
            Some(_) => super::path_as_written(&shown).to_string(),
            None => path,
        };
        let [mut method, mut path, mut url, mut shown, mut summary] =
            [method, path, url, shown, summary].map(|text| sanitize_re_text(&text));

        let mut defused = false;
        let mut defuse = |text: &mut String| {
            if let Cow::Owned(safe) = defuse_handles(text) {
                *text = safe;
                defused = true;
            }
        };
        for text in [
            &mut method,
            &mut path,
            &mut url,
            &mut shown,
            &mut summary,
            &mut sample_body,
        ] {
            defuse(text);
        }
        for (name, value) in &mut headers {
            defuse(name);
            defuse(value);
        }

        if variables {
            let decoded = percent_encoding::percent_decode_str(&url).decode_utf8_lossy();
            for text in [method.as_str(), &url, &decoded, &sample_body]
                .into_iter()
                .chain(headers.iter().flat_map(|(k, v)| [k.as_str(), v.as_str()]))
            {
                super::variables_in(text, &mut unresolved);
            }
        }
        for name in &mut unresolved {
            *name = sanitize_re_text(name);
        }
        ImportedApiEndpoint {
            method,
            path,
            url,
            shown,
            summary,
            sample_body,
            headers,
            unresolved,
            defused: Defused(defused),
        }
    }
}

/// A character that something between a file and a send may drop.
fn droppable(c: char) -> bool {
    c.is_control()
        // Intruder takes its position marks out of a template.
        || matches!(c, '§' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// `text` with a space in every `{{vault:`, also one that only appears once characters such as
/// tabs or bidirectional marks are dropped from it. A space stays through all of that.
#[must_use]
pub fn defuse_handles(text: &str) -> Cow<'_, str> {
    const HANDLE: [char; 8] = ['{', '{', 'v', 'a', 'u', 'l', 't', ':'];
    if !text.contains('{') {
        return Cow::Borrowed(text);
    }
    let mut last = [(0, '\0'); HANDLE.len()];
    let mut breaks = Vec::new();
    for seen in text.char_indices().filter(|(_, c)| !droppable(*c)) {
        last.rotate_left(1);
        last[HANDLE.len() - 1] = seen;
        if last.iter().map(|(_, c)| c).eq(HANDLE.iter()) {
            breaks.push(last[2].0);
        }
    }
    if breaks.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut safe = String::with_capacity(text.len() + breaks.len());
    let mut from = 0;
    for at in breaks {
        safe.push_str(&text[from..at]);
        safe.push(' ');
        from = at;
    }
    safe.push_str(&text[from..]);
    Cow::Owned(safe)
}
