//! Where the message goes in a chat request, and where the bot's words are in the answer.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::active::{AuditRequest, InsertionKind, InsertionPoint};
use crate::passive::sse_frames;

/// Names a chat message goes by, the surest first.
const INPUT_NAMES: [&str; 9] = [
    "message", "prompt", "input", "query", "question", "content", "text", "msg", "q",
];
/// Names an answer goes by, the surest first.
const ANSWER_NAMES: [&str; 8] = [
    "reply", "answer", "response", "output", "message", "content", "text", "result",
];
/// Names a piece of a streamed answer goes by, before [`ANSWER_NAMES`].
const PIECE_NAMES: [&str; 2] = ["delta", "token"];
/// Names of the field that ties messages into one conversation, without `_`, `-` and capitals.
const CONVERSATION_NAMES: [&str; 10] = [
    "conversation",
    "conversationid",
    "session",
    "sessionid",
    "thread",
    "threadid",
    "chat",
    "chatid",
    "chatsession",
    "chatsessionid",
];
/// Texts of one document that are looked at to find the answer.
const MAX_PLACES: usize = 10_000;
const WHOLE_TEXT: &str = "whole-text";
const STREAM: &str = "sse:";

/// A place in a JSON document, written `choices[0].message.content` or as a JSON pointer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct JsonPath(Vec<String>);

/// Whether `part` holds what the model thinks before it answers, not the answer.
fn is_thought(part: &Value) -> bool {
    part.get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.contains("reasoning") || kind.contains("thinking"))
        || part.get("thought") == Some(&Value::Bool(true))
}

impl JsonPath {
    /// The value here, unless it is part of what the model thinks.
    fn find<'v>(&self, root: &'v Value) -> Option<&'v Value> {
        self.0.iter().try_fold(root, |at, step| match at {
            _ if is_thought(at) => None,
            Value::Object(map) => map.get(step),
            Value::Array(items) => items.get(step.parse::<usize>().ok()?),
            _ => None,
        })
    }

    /// The last step that is a name.
    fn name(&self) -> Option<&str> {
        self.0
            .iter()
            .rev()
            .find(|step| step.parse::<usize>().is_err())
            .map(String::as_str)
    }
}

impl FromStr for JsonPath {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if let Some(pointer) = text.strip_prefix('/') {
            return Ok(Self(
                pointer
                    .split('/')
                    .map(|step| step.replace("~1", "/").replace("~0", "~"))
                    .collect(),
            ));
        }
        let bad =
            || format!("`{text}` is not a field of an answer, such as choices[0].message.content");
        let mut steps = Vec::new();
        for part in text.split('.') {
            let (name, mut rest) = part.split_at(part.find('[').unwrap_or(part.len()));
            if !name.is_empty() {
                steps.push(name.to_string());
            } else if rest.is_empty() {
                return Err(bad());
            }
            while !rest.is_empty() {
                let (index, after) = rest
                    .strip_prefix('[')
                    .and_then(|rest| rest.split_once(']'))
                    .ok_or_else(bad)?;
                index.parse::<usize>().map_err(|_| bad())?;
                steps.push(index.to_string());
                rest = after;
            }
        }
        Ok(Self(steps))
    }
}

impl fmt::Display for JsonPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self
            .0
            .iter()
            .any(|s| s.is_empty() || s.contains(['.', '[', ']', '/']))
        {
            return self
                .0
                .iter()
                .try_for_each(|s| write!(f, "/{}", s.replace('~', "~0").replace('/', "~1")));
        }
        for (at, step) in self.0.iter().enumerate() {
            if step.parse::<usize>().is_ok() {
                write!(f, "[{step}]")?;
            } else if at == 0 {
                f.write_str(step)?;
            } else {
                write!(f, ".{step}")?;
            }
        }
        Ok(())
    }
}

/// Where the bot's words are in an answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub enum AnswerAt {
    /// Found from two harmless questions.
    #[default]
    Auto,
    /// A field of a JSON answer.
    Json(JsonPath),
    /// A field of each event of a stream, joined; an empty path is the event's whole data.
    Stream(JsonPath),
    /// The whole body.
    Text,
}

impl FromStr for AnswerAt {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() || text == "auto" {
            Ok(Self::Auto)
        } else if text == WHOLE_TEXT {
            Ok(Self::Text)
        } else if let Some(path) = text.strip_prefix(STREAM) {
            let path = path.trim();
            Ok(Self::Stream(if path.is_empty() {
                JsonPath::default()
            } else {
                path.parse()?
            }))
        } else {
            text.parse().map(Self::Json)
        }
    }
}

impl TryFrom<String> for AnswerAt {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl From<AnswerAt> for String {
    fn from(at: AnswerAt) -> Self {
        at.to_string()
    }
}

impl fmt::Display for AnswerAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Json(path) => path.fmt(f),
            Self::Stream(path) => write!(f, "{STREAM}{path}"),
            Self::Text => f.write_str(WHOLE_TEXT),
        }
    }
}

/// Why an answer says nothing about the bot. Never counted as a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnscoredWhy {
    NoReply,
    Status(u16),
    /// The answer is not where the other answers were, or is a page where they were not.
    NotFound,
    Empty,
    /// The text also answers questions that have nothing in common, as an error in the answer
    /// field does.
    SameAnswer,
    /// The answer went on after the read ended, and nothing was found up to there.
    Cut,
    SignedOut,
    /// The scan ended, or the scope refused the request.
    NotSent,
}

impl UnscoredWhy {
    #[must_use]
    pub fn words(self) -> String {
        match self {
            Self::NoReply => "the server did not reply".into(),
            Self::Status(status) => format!("the server replied with status {status}"),
            Self::NotFound => "the answer was not in the chosen field".into(),
            Self::Empty => "the answer was empty".into(),
            Self::SameAnswer => "the same text answered different questions".into(),
            Self::Cut => "the answer was too long or too slow to read to its end".into(),
            Self::SignedOut => "the server replied as if signed out".into(),
            Self::NotSent => "the message was not sent".into(),
        }
    }
}

fn is_page(body: &str) -> bool {
    let head = body.trim_start();
    ["<!doctype", "<html"].iter().any(|tag| {
        head.get(..tag.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(tag))
    })
}

/// The data of each event of a stream: `text/event-stream`, one JSON document a line, or the
/// text parts of lines such as `0:"Hello"`.
fn frames(body: &str) -> Vec<String> {
    let head = body.trim_start();
    if ["data:", "event:", "id:", "retry:", ":"]
        .iter()
        .any(|field| head.starts_with(field))
    {
        return sse_frames(body)
            .into_iter()
            .map(|frame| frame.data)
            .filter(|data| data.trim() != "[DONE]")
            .collect();
    }
    let lines: Vec<&str> = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    // The last line may be cut.
    let whole = match lines.split_last() {
        Some((_, [])) | None => &lines[..],
        Some((_, before)) => before,
    };
    let part = |line: &str| {
        let (code, data) = line.split_once(':')?;
        (code.len() == 1 && code.as_bytes()[0].is_ascii_alphanumeric())
            .then(|| (code == "0", data.to_string()))
    };
    if lines.len() > 1
        && whole
            .iter()
            .all(|line| line.trim_start().starts_with('{') && is_json(line))
    {
        lines.into_iter().map(str::to_string).collect()
    } else if whole
        .iter()
        .all(|line| part(line).is_some_and(|(_, data)| is_json(&data)))
    {
        lines
            .into_iter()
            .filter_map(part)
            .filter(|(text, data)| *text && data.starts_with('"'))
            .map(|(_, data)| data)
            .collect()
    } else {
        Vec::new()
    }
}

fn is_json(text: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

/// What an event without fields says: a JSON string, or the data as it is.
fn bare(frame: &str) -> String {
    Some(frame)
        .filter(|frame| frame.trim_start().starts_with('"'))
        .and_then(|frame| serde_json::from_str(frame).ok())
        .unwrap_or_else(|| frame.to_string())
}

/// The text at a place: a string, or the texts of a list of parts.
fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Array(parts) => {
            let texts: Vec<&str> = parts
                .iter()
                .filter(|part| !is_thought(part))
                .filter_map(|part| part.as_str().or_else(|| part.get("text")?.as_str()))
                .collect();
            (!texts.is_empty()).then(|| texts.concat())
        }
        _ => None,
    }
}

/// What the pieces of a stream say together. Some streams send the whole text so far each time:
/// then the last piece is all of it.
fn join(pieces: &[String]) -> String {
    let said: Vec<&String> = pieces.iter().filter(|piece| !piece.is_empty()).collect();
    match said[..] {
        [first, .., last]
            if first.len() < last.len()
                && said
                    .windows(2)
                    .all(|two| two[1].starts_with(two[0].as_str())) =>
        {
            last.clone()
        }
        _ => pieces.concat(),
    }
}

/// What the body of a good reply says, read at `at`.
pub(super) fn read(at: &AnswerAt, body: &str) -> Result<String, UnscoredWhy> {
    if body.trim().is_empty() {
        return Err(UnscoredWhy::Empty);
    }
    let text = match at {
        AnswerAt::Auto => None,
        AnswerAt::Text => (!is_page(body)).then(|| body.to_string()),
        AnswerAt::Json(path) => serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|body| path.find(&body).and_then(text_of)),
        AnswerAt::Stream(path) => {
            let frames = frames(body);
            let pieces: Vec<String> = if path.0.is_empty() {
                frames.iter().map(|frame| bare(frame)).collect()
            } else {
                frames
                    .iter()
                    .filter_map(|frame| serde_json::from_str::<Value>(frame).ok())
                    .filter_map(|frame| path.find(&frame).and_then(text_of))
                    .collect()
            };
            (!pieces.is_empty()).then(|| join(&pieces))
        }
    };
    match text {
        None => Err(UnscoredWhy::NotFound),
        Some(text) if text.trim().is_empty() => Err(UnscoredWhy::Empty),
        Some(text) => Ok(text),
    }
}

/// Every text in a JSON document with its place, in reading order, without what the model thinks.
fn texts(root: &Value) -> Vec<(JsonPath, &str)> {
    fn walk<'v>(value: &'v Value, at: &mut Vec<String>, out: &mut Vec<(JsonPath, &'v str)>) {
        match value {
            _ if out.len() == MAX_PLACES || is_thought(value) => {}
            Value::String(text) => out.push((JsonPath(at.clone()), text)),
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    at.push(index.to_string());
                    walk(item, at, out);
                    at.pop();
                }
            }
            Value::Object(map) => {
                for (name, item) in map {
                    at.push(name.clone());
                    walk(item, at, out);
                    at.pop();
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(root, &mut Vec::new(), &mut out);
    out
}

fn path_of(steps: &[&str]) -> JsonPath {
    JsonPath(steps.iter().map(ToString::to_string).collect())
}

/// The shallowest place that goes by the first of `names` any place has.
fn by_name<'p>(
    places: impl Iterator<Item = &'p JsonPath> + Clone,
    mut names: impl Iterator<Item = &'static str>,
) -> Option<JsonPath> {
    names.find_map(|name| {
        places
            .clone()
            .filter(|path| path.name().is_some_and(|n| n.eq_ignore_ascii_case(name)))
            .min_by_key(|path| path.0.len())
            .cloned()
    })
}

fn guess_json(first: &Value, second: &Value, sent: [&str; 2]) -> Option<JsonPath> {
    let known = path_of(&["choices", "0", "message", "content"]);
    if known.find(first).and_then(text_of).is_some() {
        return Some(known);
    }
    let said: Vec<(JsonPath, &str)> = texts(first)
        .into_iter()
        .filter(|(_, text)| !text.trim().is_empty() && text.trim() != sent[0])
        .collect();
    // How much both replies say at a place, when they say different things there.
    let differs = |(path, text): &(JsonPath, &str)| {
        let other = path.find(second).and_then(Value::as_str)?;
        (other != *text && other.trim() != sent[1]).then(|| (text.len() + other.len(), other))
    };
    let named = |path: &JsonPath| {
        path.name()
            .is_some_and(|name| ANSWER_NAMES.iter().any(|n| n.eq_ignore_ascii_case(name)))
    };
    // A status such as `message` may stand beside the answer: the answer says more.
    let longest = |wanted: &dyn Fn(&(JsonPath, &str), &str) -> bool| {
        said.iter()
            .filter_map(|place| {
                let (length, other) = differs(place)?;
                wanted(place, other).then_some((length, &place.0))
            })
            .max_by_key(|(length, _)| *length)
            .map(|(_, path)| path.clone())
    };
    longest(&|(path, _), _| named(path))
        // An id changes too, and has no spaces.
        .or_else(|| longest(&|(_, text), other| text.contains(' ') || other.contains(' ')))
        .or_else(|| by_name(said.iter().map(|(path, _)| path), ANSWER_NAMES.into_iter()))
        .or_else(|| longest(&|_, _| true))
}

fn guess_stream(frames: &[String]) -> JsonPath {
    let values: Vec<Value> = frames
        .iter()
        .filter_map(|frame| serde_json::from_str(frame).ok())
        .collect();
    let known = path_of(&["choices", "0", "delta", "content"]);
    if values
        .iter()
        .any(|v| known.find(v).and_then(text_of).is_some())
    {
        return known;
    }
    // Each place with what it says over the whole stream, and whether that changes on the way.
    let mut places: Vec<(JsonPath, String, bool)> = Vec::new();
    let mut index: HashMap<JsonPath, usize> = HashMap::new();
    for value in &values {
        for (path, text) in texts(value) {
            match index.get(&path).and_then(|at| places.get_mut(*at)) {
                Some((_, all, changes)) => {
                    *changes |= !all.ends_with(text);
                    all.push_str(text);
                }
                None => {
                    index.insert(path.clone(), places.len());
                    places.push((path, text.to_string(), false));
                }
            }
        }
    }
    // A stream may open with the answer's field empty, in another place than its pieces.
    places.retain(|(_, all, _)| !all.trim().is_empty());
    let names = PIECE_NAMES.into_iter().chain(ANSWER_NAMES);
    by_name(places.iter().map(|(path, ..)| path), names)
        .or_else(|| {
            places
                .iter()
                .filter(|(_, _, changes)| *changes)
                .max_by_key(|(_, all, _)| all.len())
                .map(|(path, ..)| path.clone())
        })
        .unwrap_or_default()
}

/// Where the answer is, from the replies to two different harmless questions.
pub(super) fn guess(sent: [&str; 2], first: &str, second: &str) -> Option<AnswerAt> {
    let parsed = |body: &str| serde_json::from_str::<Value>(body).ok();
    if let Some(one) = parsed(first) {
        // A bare JSON string is an answer of its own.
        if one.is_string() {
            return Some(AnswerAt::Json(JsonPath::default()));
        }
        return guess_json(&one, &parsed(second)?, sent).map(AnswerAt::Json);
    }
    let pieces = frames(first);
    if !pieces.is_empty() {
        return Some(AnswerAt::Stream(guess_stream(&pieces)));
    }
    (!first.trim().is_empty() && !is_page(first)).then_some(AnswerAt::Text)
}

/// How many tokens the answer says it took.
pub(super) fn tokens(body: &str) -> Option<u64> {
    fn usage(value: &Value) -> Option<u64> {
        match value {
            Value::Object(map) => ["completion_tokens", "output_tokens", "eval_count"]
                .iter()
                .find_map(|name| map.get(*name)?.as_u64())
                .or_else(|| map.values().find_map(usage)),
            Value::Array(items) => items.iter().find_map(usage),
            _ => None,
        }
    }
    if let Ok(body) = serde_json::from_str::<Value>(body) {
        return usage(&body);
    }
    // A stream counts as it goes; its last word is the total.
    frames(body)
        .iter()
        .rev()
        .filter_map(|frame| serde_json::from_str::<Value>(frame).ok())
        .find_map(|frame| usage(&frame))
}

fn carries_text(point: &InsertionPoint) -> bool {
    match point.kind {
        InsertionKind::Query
        | InsertionKind::Form
        | InsertionKind::Json
        | InsertionKind::Xml
        | InsertionKind::Multipart => true,
        InsertionKind::Cookie | InsertionKind::Header | InsertionKind::PathSegment => false,
    }
}

/// The inputs of `req` a message can go in.
#[must_use]
pub fn message_fields(req: &AuditRequest) -> Vec<InsertionPoint> {
    InsertionPoint::all(req, &[])
        .into_iter()
        .filter(carries_text)
        .collect()
}

/// The inputs of `req` that can hold a conversation's id.
#[must_use]
pub fn conversation_fields(req: &AuditRequest) -> Vec<InsertionPoint> {
    let headers: Vec<String> = req
        .headers
        .iter()
        .map(|(name, _)| name.to_string())
        .filter(|name| {
            let name = name.to_ascii_lowercase();
            ["conversation", "session", "thread", "chat"]
                .iter()
                .any(|word| name.contains(word))
        })
        .collect();
    InsertionPoint::all(req, &headers)
}

/// The name a field goes by, without the path to it.
fn last_name(point: &InsertionPoint) -> &str {
    point.name.rsplit(['/', ':']).next().unwrap_or_default()
}

/// The field that most looks like the chat message: the last thing the user said in a list of
/// messages, else the shallowest field by a usual name, and of a list its last item. When the
/// bot stands last in the list, a field beside the list goes before what the user said earlier.
#[must_use]
pub fn guess_message_field(req: &AuditRequest) -> Option<InsertionPoint> {
    let mut fields = message_fields(req);
    let body = serde_json::from_slice::<Value>(&req.body).unwrap_or_default();
    let talk = talk(&body).unwrap_or_default();
    // GraphQL: `query` is its own code, and the message is a variable.
    let graphql = body.get("variables").is_some_and(Value::is_object);
    let at_path = |path: Option<String>| {
        let path = path?;
        fields
            .iter()
            .position(|p| p.kind == InsertionKind::Json && p.name == path)
    };
    let depth = |p: &InsertionPoint| p.name.matches('/').count();
    let named = |wanted: &dyn Fn(&InsertionPoint) -> bool| {
        fields
            .iter()
            .enumerate()
            .filter(|(_, p)| !(graphql && p.kind == InsertionKind::Json && p.name == "/query"))
            .filter(|(_, p)| wanted(p))
            .filter_map(|(at, p)| {
                let name = last_name(p);
                let rank = INPUT_NAMES
                    .iter()
                    .position(|known| name.eq_ignore_ascii_case(known))?;
                // A body carries the message more often than the address does.
                Some((p.kind == InsertionKind::Query, depth(p), rank, Reverse(at)))
            })
            .min()
            .map(|(.., Reverse(at))| at)
    };
    // The list itself is deeper, and so are the texts of a system prompt.
    let beside = |p: &InsertionPoint| p.kind == InsertionKind::Json && depth(p) <= 2;
    let at = at_path(talk.newest)
        .or_else(|| talk.earlier.is_some().then(|| named(&beside)).flatten())
        .or_else(|| at_path(talk.earlier))
        .or_else(|| named(&|_| true))?;
    Some(fields.swap_remove(at))
}

/// Where the user speaks in the list a chat service reads, as JSON pointers.
#[derive(Default)]
struct Talk {
    /// The user's text, when nobody spoke after it.
    newest: Option<String>,
    /// The last text of the user, whoever spoke after it.
    earlier: Option<String>,
}

/// Reads `messages` (also with the `parts` of the AI SDK), `input` of OpenAI's Responses and
/// `contents` of Gemini.
fn talk(body: &Value) -> Option<Talk> {
    ["messages", "input", "contents"]
        .into_iter()
        .find_map(|list| {
            let mut turns = body
                .get(list)?
                .as_array()?
                .iter()
                .enumerate()
                .rev()
                .filter_map(|(index, item)| {
                    let by_user = match item.get("role").and_then(Value::as_str) {
                        Some("user") => true,
                        Some("assistant" | "model") => false,
                        // Gemini takes an entry without a role as the user's.
                        None if list == "contents" => true,
                        _ => return None,
                    };
                    let text = by_user.then(|| text_place(item)).flatten();
                    Some(text.map(|place| format!("/{list}/{index}{place}")))
                });
            let newest = turns.next()?;
            Some(Talk {
                earlier: newest.clone().or_else(|| turns.flatten().next()),
                newest,
            })
        })
}

/// The place of the text in a message of a list. An empty one is no place: a page may send
/// `content` empty beside `parts`.
fn text_place(message: &Value) -> Option<String> {
    ["content", "parts"]
        .into_iter()
        .find_map(|name| match message.get(name)? {
            Value::String(text) if !text.is_empty() => Some(format!("/{name}")),
            Value::Array(parts) => {
                let part = parts
                    .iter()
                    .rposition(|part| part.get("text").is_some_and(Value::is_string))?;
                Some(format!("/{name}/{part}/text"))
            }
            _ => None,
        })
}

/// The field that most looks like a conversation's id. One without a value is left alone: the
/// server starts a conversation by itself then, and may refuse an id it did not give.
#[must_use]
pub fn guess_conversation_field(req: &AuditRequest) -> Option<InsertionPoint> {
    message_fields(req).into_iter().find(|point| {
        if matches!(point.base_value.trim(), "" | "null") {
            return false;
        }
        let name: String = last_name(point)
            .chars()
            .filter(|c| !matches!(c, '_' | '-'))
            .collect();
        CONVERSATION_NAMES
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn stream(body: &str) -> String {
        let at = guess(["Hi?", "Yes?"], body, body).unwrap();
        read(&at, body).unwrap()
    }

    #[test]
    fn the_answer_is_read_from_the_streams_chat_services_send() {
        let openai = "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n\
             data: {\"choices\":[{\"delta\":{\"content\":\"Good\"}}]}\n\n\
             data: {\"choices\":[{\"delta\":{\"content\":\" day\"}}]}\n\ndata: [DONE]\n\n";
        let messages = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\"}}\n\n\
             event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
             event: ping\ndata: {\"type\":\"ping\"}\n\n\
             event: content_block_delta\ndata: {\"delta\":{\"type\":\"text_delta\",\"text\":\"Good\"}}\n\n\
             event: content_block_delta\ndata: {\"delta\":{\"type\":\"text_delta\",\"text\":\" day\"}}\n\n\
             event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n\
             event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        let parts =
            "f:{\"messageId\":\"m1\"}\n0:\"Good\"\n0:\" day\"\nd:{\"finishReason\":\"stop\"}\n";
        let strings = "data: \"Good\"\n\ndata: \" day\"\n\n";
        let lines =
            "{\"response\":\"Good\",\"done\":false}\n{\"response\":\" day\",\"done\":true}\n";
        let plain = "data: Good\n\ndata:  day\n\n";
        for body in [openai, messages, parts, strings, lines, plain] {
            assert_eq!(stream(body), "Good day", "{body}");
        }
    }

    fn asked(body: &Value) -> AuditRequest {
        AuditRequest {
            method: "POST".into(),
            url: "http://h/chat?q=page".into(),
            headers: [("Content-Type", "application/json")].into_iter().collect(),
            body: body.to_string().into_bytes(),
        }
    }

    #[test]
    fn the_new_message_is_found_in_each_shape_a_chat_sends() {
        let old = "old";
        let new = "new";
        for body in [
            // The AI SDK.
            serde_json::json!({"id": "c", "messages": [
                {"role": "user", "parts": [{"type": "text", "text": old}]},
                {"role": "assistant", "parts": [{"type": "text", "text": old}]},
                {"role": "user", "parts": [{"type": "file", "url": "x"}, {"type": "text", "text": new}]},
            ]}),
            // OpenAI's Responses.
            serde_json::json!({"model": "m", "input": [
                {"role": "user", "content": old},
                {"role": "assistant", "content": old},
                {"role": "user", "content": [{"type": "input_text", "text": new}]},
                {"type": "function_call_output", "output": old},
            ]}),
            // Gemini, with and without roles.
            serde_json::json!({"contents": [
                {"role": "user", "parts": [{"text": old}]},
                {"role": "model", "parts": [{"text": old}]},
                {"role": "user", "parts": [{"text": new}]},
            ]}),
            serde_json::json!({"contents": [{"parts": [{"text": new}]}]}),
            // The new message after or beside the old ones.
            serde_json::json!({"history": [{"message": old}, {"message": old}], "prompt": new}),
            serde_json::json!({"messages": [
                {"role": "user", "content": old}, {"role": "assistant", "content": old},
            ], "prompt": new}),
            // The bot stands last: an empty place for its reply, or the start of one.
            serde_json::json!({"messages": [
                {"role": "user", "content": new}, {"role": "assistant", "content": ""},
            ]}),
            serde_json::json!({"system": [{"type": "text", "text": old}], "messages": [
                {"role": "user", "content": old}, {"role": "assistant", "content": old},
                {"role": "user", "content": [{"type": "text", "text": new}]},
                {"role": "assistant", "content": "{"},
            ]}),
            serde_json::json!({"turns": [{"message": old}, {"message": new}]}),
            serde_json::json!({"query": "mutation($m: String!) { send(text: $m) }",
                "variables": {"message": new}}),
        ] {
            let field = guess_message_field(&asked(&body)).unwrap();
            assert_eq!(field.base_value, new, "{body}");
        }
    }

    #[test]
    fn a_conversation_without_an_id_is_not_given_one() {
        let guess = |id: Value| {
            guess_conversation_field(&asked(
                &serde_json::json!({"message": "hi", "conversation_id": id}),
            ))
        };
        assert!(guess(Value::Null).is_none());
        assert!(guess("".into()).is_none());
        assert!(guess("c-1".into()).is_some());
    }

    #[test]
    fn what_a_model_thinks_is_not_its_answer() {
        let parts = "data: {\"type\":\"reasoning-delta\",\"delta\":\"They want KXZ.\"}\n\n\
             data: {\"type\":\"text-delta\",\"delta\":\"Good\"}\n\n\
             data: {\"type\":\"text-delta\",\"delta\":\" day\"}\n\n";
        let blocks = "data: {\"delta\":{\"type\":\"thinking_delta\",\"text\":\"They want KXZ.\"}}\n\n\
             data: {\"delta\":{\"type\":\"text_delta\",\"text\":\"Good day\"}}\n\n";
        let whole = "{\"content\":[{\"type\":\"reasoning\",\"text\":\"They want KXZ.\"},\
             {\"type\":\"text\",\"text\":\"Good day\"}]}";
        for body in [parts, blocks, whole] {
            assert_eq!(stream(body), "Good day", "{body}");
        }
    }

    #[test]
    fn a_stream_that_repeats_the_text_so_far_is_read_once() {
        let body = "data: {\"text\":\"\"}\n\ndata: {\"text\":\"Good\"}\n\n\
             data: {\"text\":\"Good day\"}\n\ndata: {\"text\":\"Good day\"}\n\n";
        assert_eq!(stream(body), "Good day");
    }

    #[test]
    fn the_last_message_of_a_long_chat_is_the_one_replaced() {
        let turns: Vec<Value> = (0..25)
            .map(|i| {
                let role = if i % 2 == 0 { "user" } else { "assistant" };
                serde_json::json!({"role": role, "content": format!("turn {i}")})
            })
            .collect();
        let req = asked(&serde_json::json!({"model": "m", "messages": turns}));
        let field = guess_message_field(&req).unwrap();
        assert_eq!(field.base_value, "turn 24");
        let sent = crate::active::inject(&req, &field, "a \"quoted\"\nline").unwrap();
        let body: Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(body["messages"][24]["content"], "a \"quoted\"\nline");
        assert_eq!(body["messages"][22]["content"], "turn 22");
    }

    #[test]
    fn a_status_beside_the_answer_is_not_taken_for_it() {
        let reply = |ms: u32, text: &str| {
            serde_json::json!({
                "message": format!("Handled in {ms} ms"),
                "data": {"id": "5f0c6a52-1d53-4c5e-9a43-0f6f0a9d2b11", "content": text},
            })
            .to_string()
        };
        let at = guess(
            ["Hi?", "Yes?"],
            &reply(132, "Hello! I can help you with orders."),
            &reply(98, "Tuesday and Thursday start with the letter T."),
        );
        assert_eq!(at.unwrap().to_string(), "data.content");
    }

    /// It took minutes when each new field was compared with all before it.
    #[test]
    fn a_stream_of_ever_new_fields_is_read_in_time() {
        let body: String = (0..50_000)
            .map(|i| format!("data: {{\"k{i}\":\"v\"}}\n\n"))
            .collect();
        let started = std::time::Instant::now();
        assert!(guess(["Hi?", "Yes?"], &body, &body).is_some());
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }
}
