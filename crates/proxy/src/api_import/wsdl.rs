//! WSDL 1.1: one request per operation of each SOAP 1.1 or 1.2 port, with placeholder values.
//! No DTD is accepted, no entity past the predefined ones is read, and nothing the document
//! imports is fetched.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{ImportNote, Parsed, SpecKind, Written, rebased};
use crate::xml::{self, Token, Tokens};

const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 20_000;
/// Elements written into one operation's body, and how deep they go.
const MAX_BODY_ELEMENTS: usize = 500;
const MAX_BODY_DEPTH: usize = 8;
/// Bytes of every body together.
const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Bytes past which nothing more is written into one body.
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Declarations looked at while the requests of one file are written: a type can name itself
/// many times over, and each operation reads its types again.
const MAX_VISITS: usize = 500_000;
const MAX_ATTRIBUTES: usize = 64;
const MAX_ATTRIBUTE_BYTES: usize = 8 * 1024;
/// Namespace declarations open at once.
const MAX_NAMESPACES: usize = 512;
/// Imports and undefined names told one by one.
const MAX_NAMED_NOTES: usize = 10;

const SOAP11: &str = "http://schemas.xmlsoap.org/wsdl/soap/";
const SOAP12: &str = "http://schemas.xmlsoap.org/wsdl/soap12/";

struct Node {
    name: String,
    /// The namespace of the element's own name, when it is one of the two SOAP bindings.
    ns: Option<&'static str>,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
}

impl Node {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |c| c.name == name)
    }

    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
}

/// The part of a `prefix:name` after the colon.
fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn tree(text: &[u8]) -> Result<Node, String> {
    let utf8 = |range: std::ops::Range<usize>| String::from_utf8_lossy(&text[range]).into_owned();
    let root = || Node {
        name: String::new(),
        ns: None,
        attrs: Vec::new(),
        children: Vec::new(),
    };
    let mut open = vec![root()];
    // The prefixes declared by each open element.
    let mut prefixes: Vec<Vec<(String, String)>> = vec![Vec::new()];
    let mut nodes = 0;
    let mut declared = 0;
    for token in Tokens::new(text) {
        match token {
            Token::Doctype => {
                return Err("the document declares a DTD, which is not read".into());
            }
            Token::Start { name, attrs, empty } => {
                nodes += 1;
                if nodes > MAX_NODES || open.len() > MAX_DEPTH {
                    return Err(format!(
                        "the document has more than {MAX_NODES} elements or {MAX_DEPTH} levels"
                    ));
                }
                // Each attribute and declaration is looked through many times.
                if attrs.len() > MAX_ATTRIBUTES
                    || attrs.iter().any(|a| a.value.len() > MAX_ATTRIBUTE_BYTES)
                {
                    return Err(format!(
                        "an element has more than {MAX_ATTRIBUTES} attributes, or one longer than {MAX_ATTRIBUTE_BYTES} bytes"
                    ));
                }
                let attrs: Vec<(String, String)> = attrs
                    .into_iter()
                    .map(|a| (utf8(a.name), xml::decode_entities(&utf8(a.value))))
                    .collect();
                let own: Vec<(String, String)> = attrs
                    .iter()
                    .filter_map(|(k, v)| {
                        let prefix = if k == "xmlns" {
                            ""
                        } else {
                            k.strip_prefix("xmlns:")?
                        };
                        Some((prefix.to_string(), v.clone()))
                    })
                    .collect();
                declared += own.len();
                if declared > MAX_NAMESPACES {
                    return Err(format!(
                        "the document declares more than {MAX_NAMESPACES} namespaces"
                    ));
                }
                prefixes.push(own);
                let name = utf8(name);
                let prefix = name.rsplit_once(':').map_or("", |(prefix, _)| prefix);
                let ns = prefixes
                    .iter()
                    .rev()
                    .flatten()
                    .find(|(p, _)| p == prefix)
                    .and_then(|(_, uri)| [SOAP11, SOAP12].into_iter().find(|soap| uri == soap));
                let node = Node {
                    name: local(&name).to_string(),
                    ns,
                    attrs,
                    children: Vec::new(),
                };
                if empty {
                    declared -= prefixes.pop().map_or(0, |own| own.len());
                    if let Some(parent) = open.last_mut() {
                        parent.children.push(node);
                    }
                } else {
                    open.push(node);
                }
            }
            Token::End => {
                if open.len() > 1
                    && let Some(node) = open.pop()
                {
                    declared -= prefixes.pop().map_or(0, |own| own.len());
                    if let Some(parent) = open.last_mut() {
                        parent.children.push(node);
                    }
                }
            }
            Token::Text(_) | Token::Cdata(_) => {}
        }
    }
    if open.len() != 1 {
        return Err("the document ends inside an element".into());
    }
    open.pop()
        .and_then(|mut root| root.children.pop())
        .ok_or_else(|| "the document is not XML".into())
}

struct Schema<'a> {
    node: &'a Node,
    target: &'a str,
    qualified: bool,
}

#[derive(Default)]
struct Types<'a> {
    elements: HashMap<&'a str, (&'a Node, usize)>,
    types: HashMap<&'a str, (&'a Node, usize)>,
    schemas: Vec<Schema<'a>>,
}

/// What is left of [`MAX_VISITS`].
struct Visits {
    left: usize,
    spent: bool,
}

impl Visits {
    /// Takes `count`; `false` once there is not that much.
    fn take(&mut self, count: usize) -> bool {
        match self.left.checked_sub(count) {
            Some(left) if !self.spent => self.left = left,
            _ => self.spent = true,
        }
        !self.spent
    }
}

struct Body<'a, 't> {
    types: &'t Types<'a>,
    elements: usize,
    missing: &'t mut BTreeSet<String>,
    cut: &'t mut bool,
    visits: &'t mut Visits,
}

/// A name that can be written as an element's.
fn is_xml_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_')
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn placeholder(simple_type: &str) -> &'static str {
    match simple_type {
        "boolean" => "false",
        "int" | "integer" | "long" | "short" | "byte" | "decimal" | "float" | "double"
        | "unsignedInt" | "unsignedLong" | "unsignedShort" | "unsignedByte" | "positiveInteger"
        | "nonNegativeInteger" => "1",
        "date" => "2024-01-01",
        "dateTime" => "2024-01-01T00:00:00Z",
        "time" => "00:00:00",
        "base64Binary" => "cGVudGE=",
        "anyURI" => "http://example.com/",
        _ => "string",
    }
}

impl<'a> Body<'a, '_> {
    /// The element `declared`, as `prefix:name` when `prefix` is not empty.
    fn element(
        &mut self,
        out: &mut String,
        declared: &'a Node,
        schema: usize,
        prefix: &str,
        depth: usize,
    ) {
        let (mut declared, mut schema, mut prefix) = (declared, schema, prefix);
        if !self.visits.take(1 + declared.children.len()) {
            return;
        }
        if let Some(to) = declared.attr("ref") {
            let Some(&(found, at)) = self.types.elements.get(local(to)) else {
                self.missing.insert(super::clipped(to));
                return;
            };
            (declared, schema, prefix) = (found, at, "tns");
        }
        let Some(name) = declared.attr("name").filter(|n| is_xml_name(n)) else {
            return;
        };
        self.elements += 1;
        if self.elements > MAX_BODY_ELEMENTS || depth > MAX_BODY_DEPTH || out.len() > MAX_BODY_BYTES
        {
            *self.cut = true;
            return;
        }
        let tag = match prefix {
            "" => name.to_string(),
            _ => format!("{prefix}:{name}"),
        };
        out.push_str(&format!("<{tag}>"));
        let complex = declared.child("complexType").or_else(|| {
            let (node, at) = *self.types.types.get(local(declared.attr("type")?))?;
            schema = at;
            (node.name == "complexType").then_some(node)
        });
        match complex {
            Some(complex) => self.content(out, complex, schema, depth + 1),
            None => out.push_str(&xml::escape_text(&self.simple(declared))),
        }
        out.push_str(&format!("</{tag}>"));
    }

    /// The value of an element of simple type.
    fn simple(&mut self, declared: &'a Node) -> String {
        let mut node = Some(declared);
        let mut named = declared.attr("type").map(local);
        // A restriction names its base, and that may be another restriction.
        for _ in 0..MAX_BODY_DEPTH {
            if !self.visits.take(1 + node.map_or(0, |n| n.children.len())) {
                break;
            }
            let simple = node
                .and_then(|n| n.child("simpleType"))
                .or_else(|| node.filter(|n| n.name == "simpleType"));
            if let Some(restriction) = simple.and_then(|s| s.child("restriction"))
                && self.visits.take(restriction.children.len())
            {
                if let Some(value) = restriction
                    .child("enumeration")
                    .and_then(|e| e.attr("value"))
                {
                    return value.to_string();
                }
                named = restriction.attr("base").map(local);
            }
            match named.and_then(|n| self.types.types.get(n)) {
                Some(&(found, _)) => node = Some(found),
                None => break,
            }
        }
        placeholder(named.unwrap_or_default()).to_string()
    }

    /// What a complex type holds: its sequence, the first of a choice, and what it extends.
    fn content(&mut self, out: &mut String, node: &'a Node, schema: usize, depth: usize) {
        if depth > MAX_BODY_DEPTH {
            *self.cut = true;
            return;
        }
        if !self.visits.take(1 + node.children.len()) {
            return;
        }
        for child in &node.children {
            match child.name.as_str() {
                "sequence" | "all" | "complexContent" => {
                    self.content(out, child, schema, depth);
                }
                "choice" => {
                    if self.visits.take(child.children.len())
                        && let Some(first) = child.child("element")
                    {
                        self.particle(out, first, schema, depth);
                    }
                }
                "element" => self.particle(out, child, schema, depth),
                "extension" | "restriction" => {
                    if let Some(&(base, at)) = child
                        .attr("base")
                        .and_then(|b| self.types.types.get(local(b)))
                    {
                        self.content(out, base, at, depth + 1);
                    }
                    self.content(out, child, schema, depth);
                }
                _ => {}
            }
        }
    }

    fn particle(&mut self, out: &mut String, element: &'a Node, schema: usize, depth: usize) {
        let prefix = if self.types.schemas[schema].qualified {
            "tns"
        } else {
            ""
        };
        self.element(out, element, schema, prefix, depth);
    }
}

fn types_of(root: &Node) -> Types<'_> {
    let mut types = Types::default();
    for schema in root
        .children_named("types")
        .flat_map(|t| t.children_named("schema"))
    {
        let at = types.schemas.len();
        types.schemas.push(Schema {
            node: schema,
            target: schema.attr("targetNamespace").unwrap_or_default(),
            qualified: schema.attr("elementFormDefault") == Some("qualified"),
        });
        for child in &schema.children {
            let Some(name) = child.attr("name") else {
                continue;
            };
            match child.name.as_str() {
                "element" => {
                    types.elements.entry(name).or_insert((child, at));
                }
                "complexType" | "simpleType" => {
                    types.types.entry(name).or_insert((child, at));
                }
                _ => {}
            }
        }
    }
    types
}

/// What the document points at and is not read.
fn imports(root: &Node, types: &Types<'_>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let schemas = types.schemas.iter().flat_map(|s| &s.node.children);
    for node in root.children.iter().chain(schemas) {
        if matches!(node.name.as_str(), "import" | "include")
            && let Some(at) = node
                .attr("schemaLocation")
                .or_else(|| node.attr("location"))
        {
            found.insert(super::clipped(at));
        }
    }
    found
}

fn by_name<'a>(root: &'a Node, kind: &'a str) -> BTreeMap<&'a str, &'a Node> {
    root.children_named(kind)
        .filter_map(|n| Some((n.attr("name")?, n)))
        .collect()
}

pub(super) fn parse(text: &str, base: Option<&str>, force: bool) -> Result<Parsed, String> {
    let mut visits = Visits {
        left: MAX_VISITS,
        spent: false,
    };
    parse_within(text, base, force, &mut visits)
}

fn parse_within(
    text: &str,
    base: Option<&str>,
    force: bool,
    visits: &mut Visits,
) -> Result<Parsed, String> {
    let root = tree(text.as_bytes()).map_err(|why| format!("Cannot read the WSDL: {why}"))?;
    if root.name != "definitions" {
        return Err(format!(
            "Unrecognized XML document `{}`: expected a WSDL 1.1 `definitions`.",
            super::clipped(&root.name)
        ));
    }
    let types = types_of(&root);
    let (messages, port_types, bindings) = (
        by_name(&root, "message"),
        by_name(&root, "portType"),
        by_name(&root, "binding"),
    );
    // Each port type's operations by name, and each binding's count of them, read once: ports
    // and operations that name them again and again cost a lookup each.
    let mut operations: HashMap<&str, HashMap<&str, &Node>> = HashMap::new();
    for (&name, port_type) in &port_types {
        let named = operations.entry(name).or_default();
        for operation in port_type.children_named("operation") {
            if let Some(called) = operation.attr("name") {
                named.entry(called).or_insert(operation);
            }
        }
    }
    let counts: HashMap<&str, usize> = bindings
        .iter()
        .map(|(&name, binding)| (name, binding.children_named("operation").count()))
        .collect();
    let target = root.attr("targetNamespace").unwrap_or_default();
    let mut out = Parsed::new(SpecKind::Wsdl);
    let mut missing = BTreeSet::new();
    let (mut body_cut, mut other_ports, mut no_address, mut bytes) = (false, 0, 0, 0);

    for port in root
        .children_named("service")
        .flat_map(|s| s.children_named("port"))
    {
        let soap = port.child("address").filter(|a| a.ns.is_some());
        let binding_name = port.attr("binding").map(local).unwrap_or_default();
        let binding = bindings.get(binding_name).copied();
        let (Some(address), Some(binding)) = (soap, binding) else {
            other_ports += 1;
            continue;
        };
        // Every port reads its binding. One that there is no work left for is counted whole.
        if !visits.take(binding.children.len()) {
            out.cut += counts.get(binding_name).copied().unwrap_or_default();
            continue;
        }
        let soap12 = address.ns == Some(SOAP12);
        let rpc_style = binding
            .children_named("binding")
            .any(|b| b.attr("style") == Some("rpc"));
        let port_type = binding.attr("type").and_then(|t| operations.get(local(t)));
        let location = address.attr("location").unwrap_or_default().trim();
        for operation in binding.children_named("operation") {
            let Some(name) = operation.attr("name").filter(|n| is_xml_name(n)) else {
                continue;
            };
            let declared = port_type.and_then(|named| named.get(name).copied());
            if out.endpoints.len() >= super::MAX_IMPORTED_ENDPOINTS
                || !visits.take(
                    1 + operation.children.len()
                        + declared.map_or(0, |declared| declared.children.len()),
                )
            {
                out.cut += 1;
                continue;
            }
            let soap_operation = operation.child("operation");
            let action = soap_operation
                .and_then(|o| o.attr("soapAction"))
                .unwrap_or_default();
            let rpc = soap_operation
                .and_then(|o| o.attr("style"))
                .map_or(rpc_style, |style| style == "rpc");
            let message = declared
                .and_then(|o| o.child("input"))
                .and_then(|i| i.attr("message"))
                .and_then(|m| messages.get(local(m)).copied());
            let parts: Vec<&Node> = message
                .into_iter()
                .flat_map(|m| m.children_named("part"))
                .collect();
            if !visits.take(parts.len()) {
                out.cut += 1;
                continue;
            }

            let mut body = Body {
                types: &types,
                elements: 0,
                missing: &mut missing,
                cut: &mut body_cut,
                visits: &mut *visits,
            };
            let mut content = String::new();
            // The namespace `tns` stands for: the schema of the element, else the service's.
            let mut namespace = target;
            if rpc {
                content.push_str(&format!("<tns:{name}>"));
                namespace = operation
                    .child("input")
                    .and_then(|i| i.child("body"))
                    .and_then(|b| b.attr("namespace"))
                    .unwrap_or(target);
                for part in &parts {
                    let Some(part_name) = part.attr("name").filter(|n| is_xml_name(n)) else {
                        continue;
                    };
                    if content.len() > MAX_BODY_BYTES {
                        *body.cut = true;
                        break;
                    }
                    content.push_str(&format!("<{part_name}>"));
                    let kind = part.attr("type").map(local).unwrap_or_default();
                    match types.types.get(kind) {
                        Some(&(node, at)) if node.name == "complexType" => {
                            body.content(&mut content, node, at, 1);
                        }
                        Some(&(node, _)) => {
                            content.push_str(&xml::escape_text(&body.simple(node)));
                        }
                        None => content.push_str(placeholder(kind)),
                    }
                    content.push_str(&format!("</{part_name}>"));
                }
                content.push_str(&format!("</tns:{name}>"));
            } else {
                for part in &parts {
                    let Some(element) = part.attr("element") else {
                        continue;
                    };
                    match types.elements.get(local(element)) {
                        Some(&(node, at)) => {
                            namespace = types.schemas[at].target;
                            body.element(&mut content, node, at, "tns", 0);
                        }
                        None => {
                            body.missing.insert(super::clipped(element));
                        }
                    }
                }
            }

            let envelope = if soap12 {
                "http://www.w3.org/2003/05/soap-envelope"
            } else {
                "http://schemas.xmlsoap.org/soap/envelope/"
            };
            let xml_body = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><soapenv:Envelope xmlns:soapenv=\"{envelope}\" xmlns:tns=\"{}\"><soapenv:Body>{content}</soapenv:Body></soapenv:Envelope>",
                xml::escape_attr(namespace, b'"')
            );
            bytes += xml_body.len();
            if bytes > MAX_TOTAL_BYTES {
                return Err(format!(
                    "the requests of the WSDL are more than {MAX_TOTAL_BYTES} bytes together"
                ));
            }
            // The action goes into a header, which no line break may be in.
            let action: String = action
                .chars()
                .filter(|c| !c.is_control() && *c != '"')
                .collect();
            let headers = if soap12 {
                let named = match action.as_str() {
                    "" => String::new(),
                    _ => format!("; action=\"{action}\""),
                };
                vec![(
                    "Content-Type".to_string(),
                    format!("application/soap+xml; charset=utf-8{named}"),
                )]
            } else {
                vec![
                    (
                        "Content-Type".to_string(),
                        "text/xml; charset=utf-8".to_string(),
                    ),
                    ("SOAPAction".to_string(), format!("\"{action}\"")),
                ]
            };
            let url = rebased(location, base, force);
            let mut unresolved = Vec::new();
            let url = match super::usable_url(&url) {
                Some(url) => url,
                None => {
                    no_address += 1;
                    unresolved.push("service address".to_string());
                    url
                }
            };
            let written = Written {
                method: "POST".into(),
                path: format!("{}#{name}", super::path_of(&url)),
                url,
                named: None,
                summary: format!("SOAP {} {name}", if soap12 { "1.2" } else { "1.1" }),
                headers,
                sample_body: xml_body,
                unresolved,
                variables: false,
            };
            out.endpoints.push(written.seal());
        }
    }

    let imports = imports(&root, &types);
    let more = imports.len().saturating_sub(MAX_NAMED_NOTES)
        + missing.len().saturating_sub(MAX_NAMED_NOTES);
    out.notes.extend(
        imports
            .into_iter()
            .take(MAX_NAMED_NOTES)
            .map(|location| ImportNote::NotFetched { location }),
    );
    out.notes.extend(
        missing
            .into_iter()
            .take(MAX_NAMED_NOTES)
            .map(|name| ImportNote::Undefined { name }),
    );
    if more > 0 {
        out.notes.push(ImportNote::MoreNotes { count: more });
    }
    if body_cut {
        out.notes.push(ImportNote::BodiesCut);
    }
    if visits.spent {
        out.notes.push(ImportNote::TooMuchWork);
    }
    if other_ports > 0 {
        out.notes
            .push(ImportNote::OtherPorts { count: other_ports });
    }
    if no_address > 0 {
        out.notes.push(ImportNote::NoAddress { count: no_address });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A document whose one message is of type `T`, declared by `types`, with `operations`
    /// operations sending it.
    fn wsdl(types: &str, operations: usize) -> String {
        let port_type: String = (0..operations)
            .map(|n| format!("<operation name=\"o{n}\"><input message=\"tns:M\"/></operation>"))
            .collect();
        let binding: String = (0..operations)
            .map(|n| format!("<operation name=\"o{n}\"/>"))
            .collect();
        format!(
            "<definitions xmlns:soap=\"{SOAP11}\"><types><schema>{types}<element name=\"e\" type=\"T\"/></schema></types>\
             <message name=\"M\"><part name=\"p\" element=\"tns:e\"/></message>\
             <portType name=\"P\">{port_type}</portType>\
             <binding name=\"B\" type=\"tns:P\">{binding}</binding>\
             <service name=\"S\"><port name=\"p\" binding=\"tns:B\"><soap:address location=\"http://lab.test/s\"/></port></service></definitions>"
        )
    }

    fn read(document: &str) -> Result<(Parsed, usize), String> {
        let mut visits = Visits {
            left: MAX_VISITS,
            spent: false,
        };
        let parsed = parse_within(document, None, false, &mut visits)?;
        Ok((parsed, MAX_VISITS - visits.left))
    }

    /// Types that extend themselves, directly and through an element, stop at the one budget of
    /// the file.
    #[test]
    fn types_that_name_themselves_stop_at_the_budget_of_the_file() -> Result<(), String> {
        for fan_out in [6, 20] {
            let extensions = "<extension base=\"T\"/>".repeat(fan_out);
            let types = format!("<complexType name=\"T\">{extensions}</complexType>");
            let (parsed, spent) = read(&wsdl(&types, 1))?;
            assert!(parsed.notes.contains(&ImportNote::TooMuchWork), "{fan_out}");
            assert!(spent <= MAX_VISITS);
        }
        let cycle = "<complexType name=\"T\"><sequence><element name=\"a\" type=\"T\"/><element ref=\"e\"/></sequence></complexType>";
        let (parsed, _) = read(&wsdl(cycle, 1))?;
        assert!(parsed.notes.contains(&ImportNote::BodiesCut));
        Ok(())
    }

    #[test]
    fn many_operations_share_one_budget_and_what_is_left_out_is_counted() -> Result<(), String> {
        let fields = "<element name=\"f\" type=\"string\"/>".repeat(400);
        let types = format!("<complexType name=\"T\"><sequence>{fields}</sequence></complexType>");
        let (parsed, spent) = read(&wsdl(&types, 2_000))?;
        assert!(parsed.notes.contains(&ImportNote::TooMuchWork));
        assert!(spent <= MAX_VISITS);
        assert!(parsed.cut > 0);
        assert_eq!(parsed.endpoints.len() + parsed.cut, 2_000);
        Ok(())
    }

    /// `document` with its one port written `ports` times.
    fn with_ports(document: &str, ports: usize) -> String {
        let port = "<port name=\"q\" binding=\"tns:B\"><soap:address location=\"http://lab.test/q\"/></port>";
        document.replace(
            "</service>",
            &format!("{}</service>", port.repeat(ports - 1)),
        )
    }

    #[test]
    fn a_large_service_on_two_ports_is_read_whole() -> Result<(), String> {
        let types = "<complexType name=\"T\"><sequence><element name=\"f\" type=\"string\"/></sequence></complexType>";
        let (parsed, _) = read(&with_ports(&wsdl(types, 500), 2))?;
        assert_eq!((parsed.endpoints.len(), parsed.cut), (1_000, 0));
        Ok(())
    }

    #[test]
    fn every_port_that_is_left_out_is_counted() -> Result<(), String> {
        let fields = "<element name=\"f\" type=\"string\"/>".repeat(400);
        let types = format!("<complexType name=\"T\"><sequence>{fields}</sequence></complexType>");
        let (parsed, _) = read(&with_ports(&wsdl(&types, 400), 4))?;
        assert!(parsed.notes.contains(&ImportNote::TooMuchWork));
        assert_eq!(parsed.endpoints.len() + parsed.cut, 1_600);
        Ok(())
    }
}
