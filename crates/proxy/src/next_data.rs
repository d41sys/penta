//! The JSON a Next.js page carries for its own scripts: `<script id="__NEXT_DATA__">` holds the
//! data the page was rendered from (`props`) and the route that rendered it (`page`). Pages of
//! the App Router have no such element.

use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex;
use serde::Deserialize;
use serde_json::Value;

static ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is-u)<script\s(?:[^>]*[\s"'/])?id\s*=\s*["']?(?-i:__NEXT_DATA__)(?:["'\s/][^>]*)?>(.*?)</script"#,
    )
    .unwrap_or_else(|_| unreachable!())
});

#[derive(Deserialize)]
struct Route {
    page: String,
}

#[derive(Deserialize)]
struct Rendered {
    props: Value,
}

/// Where the element stands in `page`, without the end of its closing tag.
pub(crate) fn element(page: &[u8]) -> Option<Range<usize>> {
    ELEMENT.find(page).map(|found| found.range())
}

fn read<T: for<'de> Deserialize<'de>>(page: &[u8]) -> Option<T> {
    let json = ELEMENT.captures(page)?.get(1)?;
    serde_json::from_slice(json.as_bytes()).ok()
}

/// The route that rendered `page`, such as `/users/[name]`.
pub(crate) fn route(page: &[u8]) -> Option<String> {
    read::<Route>(page).map(|data| data.page)
}

/// The data `page` was rendered from.
pub(crate) fn props(page: &[u8]) -> Option<Value> {
    read::<Rendered>(page).map(|data| data.props)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_element_is_found_however_its_tag_is_written() {
        let json = r#"{"props":{"pageProps":{"a":1}},"page":"/u/[name]","buildId":"x"}"#;
        for tag in [
            r#"<script id="__NEXT_DATA__" type="application/json">"#,
            r#"<script type="application/json" nonce="q" crossorigin="anonymous" id="__NEXT_DATA__">"#,
            "<SCRIPT\n  ID = '__NEXT_DATA__'>",
            "<script id=__NEXT_DATA__>",
        ] {
            let page = format!("<!doctype html><script>1</script>{tag}{json}</script></html>");
            assert_eq!(
                route(page.as_bytes()).as_deref(),
                Some("/u/[name]"),
                "{tag}"
            );
            assert_eq!(
                props(page.as_bytes()),
                Some(serde_json::json!({ "pageProps": { "a": 1 } })),
                "{tag}"
            );
        }
    }

    #[test]
    fn other_scripts_and_broken_json_are_no_next_data() {
        for page in [
            r#"<script>var x = "__NEXT_DATA__"</script>"#,
            r#"<script data-id="__NEXT_DATA__">{"page":"/","props":{}}</script>"#,
            r#"<script id="__NEXT_DATA__2">{"page":"/","props":{}}</script>"#,
            r#"<script id="__NEXT_DATA__">{"page":"/","props":</script>"#,
            r#"<script id="__NEXT_DATA__">{"page":"/","props":{}}"#,
        ] {
            assert_eq!(route(page.as_bytes()), None, "{page}");
            assert_eq!(props(page.as_bytes()), None, "{page}");
        }
    }
}
