//! What the app itself wrote into a chat, worded for the window. The chat keeps it in English
//! (it is saved, and read in either language), so it is recognised by its English shape here.
//! Anything else, a provider's or an agent's own words, stays as written.

use std::borrow::Cow;

use weft::Cx;

use super::acp::reason_words;

/// The English shapes and the catalog key of each. A `{name}` stands for the words that vary,
/// and the catalog uses the same names.
const SHAPES: &[(&str, &str)] = &[
    (
        "Ollama is not running at {at}. Start it or pick another provider.",
        "agent.said.ollama_down",
    ),
    (
        "{name} can't be reached at {at}. Check its endpoint in Settings › Agents or pick another provider.",
        "agent.said.unreachable",
    ),
    (
        "{name} refused the API key. Update it in Settings › Agents or pick another provider.",
        "agent.said.bad_key",
    ),
    (
        "{name} does not know this model or endpoint. Check them in Settings › Agents or pick another model.",
        "agent.said.unknown_model",
    ),
    (
        "{name} is rate limiting requests. Wait a minute, or pick another provider.",
        "agent.said.rate_limited",
    ),
    (
        "{name} did not answer in time. Try again, or pick another provider.",
        "agent.said.timeout",
    ),
    ("{name} returned an error.", "agent.said.provider_error"),
    (
        "This turn used {used} of the {limit} tokens a run may spend. Raise the limit in Settings > Agents > Run limits, or start a new chat.",
        "agent.said.budget",
    ),
    (
        "The agent was stopped because it was going in circles: {reason}. Say what it should try instead.",
        "agent.said.circles",
    ),
    (
        "This chat's provider is no longer linked. Pick another model, or link it again in Settings > Agents.",
        "agent.said.unlinked",
    ),
    (
        "Agent settings could not be read: {error}",
        "agent.said.settings_unread",
    ),
    (
        "The agent stopped. Send the message again to start a new session.",
        "agent.said.stopped",
    ),
    (
        "The agent stopped: {why}. Send the message again to start a new session.",
        "agent.said.stopped_why",
    ),
    ("The agent stopped: {why}.", "agent.said.stopped_at"),
    ("The agent ended the turn: {why}.", "agent.said.ended"),
    (
        "A new session starts for this chat: the agent does not remember the earlier messages.",
        "agent.said.new_session",
    ),
    (
        "Penta's proxy is off: this agent's web traffic will not be recorded. Start the proxy, then send again.",
        "agent.said.proxy_off",
    ),
    (
        "Penta's tools are unavailable in this session: Penta's command-line program was not found next to the app.",
        "agent.said.no_cli",
    ),
    (
        "Penta's tools are unavailable in this session: {why}.",
        "agent.said.no_tools",
    ),
    (
        "Declined {title}: this chat is not in Act mode",
        "agent.said.declined",
    ),
    (
        "No ACP agent is running. Start a session first.",
        "agent.acp.not_started",
    ),
    (
        "No ACP agent '{id}' is linked. Add it in Settings > Agents.",
        "agent.said.not_linked_add",
    ),
    ("No ACP agent '{id}' is linked.", "agent.said.not_linked"),
    (
        "{name}: stopped before it finished starting.",
        "agent.said.stopped_starting",
    ),
];

/// Appended to a reply's detail when the model took no reasoning effort.
const NO_EFFORT: &str =
    "\n\nThis model does not take a reasoning effort, so the request was repeated without it.";

pub(super) fn said<'a>(cx: &Cx, words: &'a str) -> Cow<'a, str> {
    if let Some(before) = words.strip_suffix(NO_EFFORT) {
        let note = cx.text("agent.said.no_effort");
        return format!("{}\n\n{note}", said(cx, before)).into();
    }
    // A provider's own words follow the app's, and stay as they are.
    if let Some((plain, cause)) = words.split_once(" Cause: ") {
        return format!("{} Cause: {cause}", said(cx, plain)).into();
    }
    // What was answered for a gated call: the reason is one of the gate's own.
    for (verb, key) in [
        ("Allowed ", "agent.said.allowed"),
        ("Blocked ", "agent.said.blocked"),
    ] {
        if let Some((title, reason)) = words.strip_prefix(verb).and_then(|w| w.rsplit_once(": ")) {
            let reason = reason_words(cx, reason);
            return cx
                .format(key, &[("title", &title), ("reason", &reason)])
                .into();
        }
    }
    for (shape, key) in SHAPES {
        if let Some(found) = unfill(shape, words) {
            let args: Vec<(&str, &dyn std::fmt::Display)> = found
                .iter()
                .map(|(name, value)| (*name, value as &dyn std::fmt::Display))
                .collect();
            return cx.format(key, &args).into();
        }
    }
    words.into()
}

/// The words that fill each `{name}` of `shape` to give `words`, if they have that shape.
pub(super) fn unfill<'s, 'w>(shape: &'s str, words: &'w str) -> Option<Vec<(&'s str, &'w str)>> {
    let Some((head, mut shape)) = shape.split_once('{') else {
        return (shape == words).then(Vec::new);
    };
    let mut words = words.strip_prefix(head)?;
    let mut found = Vec::new();
    loop {
        let (name, rest) = shape.split_once('}')?;
        let Some((between, next)) = rest.split_once('{') else {
            found.push((name, words.strip_suffix(rest)?));
            return Some(found);
        };
        let (value, after) = words.split_once(between)?;
        found.push((name, value));
        (words, shape) = (after, next);
    }
}

#[cfg(test)]
mod tests {
    use super::unfill;

    #[test]
    fn a_shape_gives_back_what_fills_it_and_refuses_other_words() {
        let shape = "{name} can't be reached at {at}. Check it.";
        assert_eq!(
            unfill(shape, "Ollama can't be reached at 127.0.0.1:1. Check it."),
            Some(vec![("name", "Ollama"), ("at", "127.0.0.1:1")])
        );
        assert_eq!(unfill(shape, "Ollama can't be reached."), None);
        assert_eq!(unfill("Stopped.", "Stopped."), Some(Vec::new()));
        assert_eq!(unfill("Stopped.", "Stopped"), None);
    }
}
