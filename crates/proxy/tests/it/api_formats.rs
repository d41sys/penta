//! Postman collections, WSDL documents and URL lists read as API descriptions.

use domain::HeaderList;
use domain::WorkspaceStore;
use policy::ScopePolicy;
use proxy::active::AuditRequest;
use proxy::api_import::{
    ImportNote, MAX_REPEATER_SEEDS, RepeaterSeedRequest, SpecSeeds, build_repeater_seeds_from_spec,
    import_api_schema, out_of_scope, read_api_file, shown_url,
};
use proxy::api_scan::{changes_state, requests_from_spec};
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn said(notes: &[ImportNote]) -> Vec<String> {
    notes.iter().map(ToString::to_string).collect()
}

fn header<'a>(seed: &'a RepeaterSeedRequest, name: &str) -> Option<&'a str> {
    seed.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn seed<'a>(found: &'a SpecSeeds, name_part: &str) -> &'a RepeaterSeedRequest {
    found
        .seeds
        .iter()
        .find(|s| s.name.contains(name_part))
        .unwrap_or_else(|| panic!("no {name_part} in {found:?}"))
}

fn collection() -> String {
    json!({
        "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{secret}}"}]},
        "variable": [
            {"key": "host", "value": "https://api.lab.test"},
            {"key": "secret", "value": "tok-123"}
        ],
        "event": [{"listen": "prerequest", "script": {"exec": ["throw 1"]}}],
        "item": [
            {"name": "users", "variable": [{"key": "v", "value": "v2"}], "item": [
                {"name": "find", "request": {"method": "GET", "url": {
                    "raw": "{{host}}/{{v}}/users/:id?full=1",
                    "variable": [{"key": "id", "value": "42"}]}}},
                {"name": "add", "request": {"method": "POST", "url": "{{host}}/{{v}}/users",
                    "header": [{"key": "X-Off", "value": "1", "disabled": true}, {"key": "X-On", "value": "2"}],
                    "body": {"mode": "urlencoded", "urlencoded": [
                        {"key": "name", "value": "a b"}, {"key": "gone", "value": "x", "disabled": true}]}}}
            ]},
            {"name": "raw", "request": {"method": "PUT", "url": "{{host}}/raw",
                "body": {"mode": "raw", "raw": "{\"a\":1}"}}},
            {"name": "upload", "request": {"method": "POST", "url": "{{host}}/up", "auth": {"type": "noauth"},
                "body": {"mode": "formdata", "formdata": [
                    {"key": "note", "value": "hi"}, {"key": "f", "type": "file", "src": "/etc/passwd"}]}}},
            {"name": "gql", "request": {"method": "POST", "url": "{{host}}/graphql",
                "auth": {"type": "apikey", "apikey": [{"key": "key", "value": "k"}, {"key": "value", "value": "v w"}, {"key": "in", "value": "query"}]},
                "body": {"mode": "graphql", "graphql": {"query": "{ me { id } }", "variables": "{\"n\":1}"}}}},
            {"name": "needs", "request": {"method": "GET", "url": "{{host}}/x/{{missing}}"}}
        ]
    })
    .to_string()
}

#[test]
fn a_postman_collection_gives_its_requests_with_variables_and_auth() -> TestResult {
    let found = build_repeater_seeds_from_spec(&collection(), None)?;
    assert_eq!(found.seeds.len(), 6);

    let find = seed(&found, "users/find");
    assert_eq!(find.url, "https://api.lab.test/v2/users/42?full=1");
    assert_eq!(header(find, "authorization"), Some("Bearer tok-123"));

    let add = seed(&found, "users/add");
    assert_eq!(add.body, "name=a+b");
    assert_eq!(header(add, "x-on"), Some("2"));
    assert_eq!(header(add, "x-off"), None);

    assert_eq!(
        header(seed(&found, "(raw)"), "content-type"),
        Some("application/json")
    );

    let upload = seed(&found, "(upload)");
    assert_eq!(header(upload, "authorization"), None);
    assert!(
        upload.body.contains("name=\"note\"\r\n\r\nhi\r\n"),
        "{}",
        upload.body
    );
    assert!(!upload.body.contains("passwd"));

    let gql = seed(&found, "(gql)");
    assert_eq!(gql.url, "https://api.lab.test/graphql?k=v+w");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&gql.body)?,
        json!({"query": "{ me { id } }", "variables": {"n": 1}})
    );

    let needs = seed(&found, "(needs)");
    assert_eq!(needs.unresolved, ["missing"]);
    assert!(
        found
            .seeds
            .iter()
            .filter(|s| !s.unresolved.is_empty())
            .count()
            == 1,
        "{found:?}"
    );
    assert_eq!(
        said(&found.notes),
        [
            "1 script in the collection was not run",
            "1 file named by a body was not read or sent"
        ]
    );

    let moved = build_repeater_seeds_from_spec(&collection(), Some("http://127.0.0.1:9/base"))?;
    assert_eq!(
        seed(&moved, "users/find").url,
        "http://127.0.0.1:9/base/v2/users/42?full=1"
    );
    Ok(())
}

/// Small files whose variables or authorization are read again and again. Each would keep an
/// import busy for seconds or more, or fill the memory.
#[test]
fn a_collection_that_repeats_itself_without_end_is_refused() -> TestResult {
    let info = json!({"name": "c",
        "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"});
    let get = |url: &str| json!({"name": "a", "request": {"method": "GET", "url": url}});
    let long = json!([{"key": "v", "value": "x".repeat(60_000)}]);
    let cases = [
        (
            "a variable that is mostly spaces",
            json!({"info": info, "item": [get("http://lab.test/{{a}}")], "variable": [
                {"key": "x", "value": "y"},
                {"key": "v", "value": format!("{{{{{}x}}}}", " ".repeat(100_000))},
                {"key": "a", "value": "{{v}}".repeat(1000)},
            ]}),
        ),
        (
            "a long value in every header of one request",
            json!({"info": info, "variable": long, "item": [{"name": "a", "request": {
                "url": "http://lab.test/",
                "header": vec![json!({"key": "h", "value": "{{v}}"}); 1000],
            }}]}),
        ),
        (
            "a long value in every segment of one address",
            json!({"info": info, "variable": long, "item": [{"name": "a", "request": {"url": {
                "raw": format!("http://lab.test{}", "/:s".repeat(1000)),
                "variable": [{"key": "s", "value": "{{v}}"}],
            }}}]}),
        ),
        (
            "an inherited authorization of many entries",
            json!({"info": info, "auth": {"type": "bearer", "bearer": vec![json!({}); 100_000]},
                "item": vec![get("http://lab.test/"); 400]}),
        ),
        (
            "empty parts of a form",
            json!({"info": info, "item": [{"name": "a", "request": {
                "url": "http://lab.test/",
                "body": {"mode": "formdata", "formdata": vec![json!({}); 400_000]},
            }}]}),
        ),
    ];
    for (what, collection) in cases {
        let said = build_repeater_seeds_from_spec(&collection.to_string(), None)
            .err()
            .ok_or(what)?;
        assert!(
            said.contains("variables of the collection"),
            "{what}: {said}"
        );
    }
    Ok(())
}

#[test]
fn a_version_2_0_collection_writes_auth_as_an_object() -> TestResult {
    let spec = json!({
        "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.0.0/collection.json"},
        "auth": {"type": "basic", "basic": {"username": "u", "password": "p"}},
        "item": [{"name": "a", "request": {"url": "http://lab.test/a", "header": "X-A: 1\n//X-B: 2"}}]
    });
    let found = build_repeater_seeds_from_spec(&spec.to_string(), None)?;
    let a = &found.seeds[0];
    assert_eq!(
        (a.method.as_str(), a.url.as_str()),
        ("GET", "http://lab.test/a")
    );
    assert_eq!(header(a, "authorization"), Some("Basic dTpw"));
    assert_eq!(header(a, "x-a"), Some("1"));
    assert_eq!(header(a, "x-b"), None);
    Ok(())
}

#[test]
fn an_import_stores_no_credential_and_names_what_is_out_of_scope() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let result = import_api_schema(&collection(), "", Some(&store))?;
    assert_eq!(result.schema_kind, "postman");
    let graph = store.load_asset_graph()?;
    let stored = format!("{graph:?}");
    assert!(
        stored.contains("endpoint:api.lab.test:GET:/{v}/users/{id}"),
        "{stored}"
    );
    for secret in ["tok-123", "v+w", "missing"] {
        assert!(!stored.contains(secret), "{secret} in {stored}");
    }
    let written = serde_json::to_string(&result.endpoints.first())?;
    assert!(!written.contains("tok-123"), "{written}");

    let policy = ScopePolicy::new(vec!["other.test".into()], vec![], true);
    let outside = out_of_scope(
        &policy,
        result
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.url.as_str(), e.shown.as_str())),
    );
    assert_eq!(outside.len(), 6, "every address with a server");
    assert!(outside.contains(&"POST https://api.lab.test/graphql".to_string()));
    assert_eq!(
        shown_url("https://u:pw@h.test/p?key=1#f"),
        "https://h.test/p"
    );
    Ok(())
}

/// The addresses of a collection of one GET for each of `urls`, with `variables`.
fn one_of_each(variables: &serde_json::Value, urls: &[serde_json::Value]) -> String {
    let items: Vec<_> = urls
        .iter()
        .map(|url| json!({"name": "r", "request": {"method": "GET", "url": url}}))
        .collect();
    json!({
        "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": variables,
        "item": items,
    })
    .to_string()
}

#[test]
fn what_a_variable_puts_in_a_path_is_sent_and_never_said() -> TestResult {
    let variables = json!([
        {"key": "base", "value": "https://u:s3cret@api.lab.test/v1"},
        {"key": "hook", "value": "https://api.lab.test/bot{{token}}/"},
        {"key": "slack", "value": "https://api.lab.test/services/T0/B0/s3cretX?k=s3cret/s3cret"},
        {"key": "tg", "value": "https://api.lab.test/api/v2.1/bot123:s3cret"},
        {"key": "outer", "value": "{{tg}}/me"},
        {"key": "bare", "value": "api.lab.test"},
        {"key": "path", "value": "/bot123:s3cret"},
        {"key": "query", "value": "?k=s3cret"},
        {"key": "a/b", "value": "s3cret"},
        {"key": "more", "value": "{{query1}}"},
        {"key": "query1", "value": "?x=1"},
        {"key": "token", "value": "123:s3cret"},
    ]);
    let cases = [
        (
            json!("{{base}}/bot{{token}}/send?k={{token}}"),
            "/v1/bot123:s3cret/send?k=123:s3cret",
            "/v1/bot{token}/send",
        ),
        (
            json!("{{hook}}send"),
            "/bot123:s3cret/send",
            "/bot{token}/send",
        ),
        (
            json!("{{slack}}"),
            "/services/T0/B0/s3cretX?k=s3cret/s3cret",
            "/services/{slack}/{slack}/{slack}",
        ),
        (
            json!("{{outer}}/send"),
            "/api/v2.1/bot123:s3cret/me/send",
            "/api/v2.1/{tg}/me/send",
        ),
        (json!("{{bare}}/{{token}}"), "/123:s3cret", "/{token}"),
        (
            json!("https://api.lab.test{{path}}/x"),
            "/bot123:s3cret/x",
            "/{path}/x",
        ),
        (json!("https://api.lab.test{{query}}"), "/?k=s3cret", "/"),
        (
            json!("{{bare}}/search{{more}}&key={{token}}s3cret/s3cret"),
            "/search?x=1&key=123:s3crets3cret/s3cret",
            "/search{more}",
        ),
        (json!("https://api.lab.test/{{a/b}}"), "/s3cret", "/{a_b}"),
        (
            json!({"raw": "https://api.lab.test/t/:token/me", "variable": [{"key": "token", "value": "{{token}}"}]}),
            "/t/123:s3cret/me",
            "/t/{token}/me",
        ),
        (
            json!("https://api.lab.test/plain?k={{token}}"),
            "/plain?k=123:s3cret",
            "/plain",
        ),
    ];
    let urls: Vec<_> = cases.iter().map(|(url, ..)| url.clone()).collect();
    let spec = one_of_each(&variables, &urls);
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
    let found = import_api_schema(&spec, "", Some(&store))?;
    assert_eq!(found.endpoints.len(), cases.len());
    for (endpoint, (written, sent, said)) in found.endpoints.iter().zip(&cases) {
        assert!(
            endpoint.url.ends_with(&format!("api.lab.test{sent}")),
            "{written}: {}",
            endpoint.url
        );
        let place = endpoint
            .shown
            .strip_prefix("https://")
            .or(endpoint.shown.strip_prefix("http://"));
        assert_eq!(
            place.map(|p| p.trim_end_matches('/')),
            Some(format!("api.lab.test{said}").trim_end_matches('/')),
            "{written}"
        );
        assert_eq!(&endpoint.path, said, "{written}");
    }

    let policy = ScopePolicy::new(vec!["other.test".into()], vec![], true);
    let outside = out_of_scope(
        &policy,
        found
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.url.as_str(), e.shown.as_str())),
    );
    assert_eq!(outside.len(), cases.len());
    assert!(!format!("{outside:?}").contains("s3cret"), "{outside:?}");
    // Nor stored: neither in the graph nor among the declared routes.
    let mut stored = Vec::new();
    for file in std::fs::read_dir(dir.path())? {
        stored.extend(std::fs::read(file?.path())?);
    }
    let stored = String::from_utf8_lossy(&stored);
    assert!(stored.contains("/bot{token}/send"));
    assert!(!stored.contains("s3cret"));
    Ok(())
}

#[test]
fn a_base_address_serves_a_server_variable_without_a_value() -> TestResult {
    let written = [
        "{{baseUrl}}/users?a=1",
        "https://{{host}}:{{port}}/users",
        "{{scheme}}://{{host}}:8080/users",
        "{{baseUrl}}/x/{{id}}",
        "https://{{tenant}}.shop.test/users",
        "https://named.test/users",
        "{{given}}/users",
    ];
    let urls: Vec<_> = written.iter().map(|url| json!(url)).collect();
    let spec = one_of_each(
        &json!([{"key": "given", "value": "http://given.test"}]),
        &urls,
    );
    let found = import_api_schema(&spec, "http://lab.test:81/", None)?;
    let got: Vec<_> = found
        .endpoints
        .iter()
        .map(|e| (e.url.as_str(), e.unresolved.join(",")))
        .collect();
    let none = String::new;
    assert_eq!(
        got,
        [
            ("http://lab.test:81/users?a=1", none()),
            ("http://lab.test:81/users", none()),
            ("http://lab.test:81/users", none()),
            ("http://lab.test:81/x/{{id}}", "id".to_string()),
            (written[4], "tenant".to_string()),
            (written[5], none()),
            ("http://given.test/users", none()),
        ]
    );

    // Without a base nothing is made up, also not by an API scan, which would send there.
    let found = import_api_schema(&spec, "", None)?;
    assert_eq!(found.endpoints[0].unresolved, ["baseUrl"]);
    let no_server = r#"{"openapi":"3.0.0","paths":{"/a":{"get":{}}}}"#;
    let why = import_api_schema(no_server, " ", None)
        .err()
        .unwrap_or_default();
    assert_eq!(why, "the file names no server: give a base URL");
    let scan = requests_from_spec(&spec, "", &HeaderList::new())?;
    assert_eq!(scan.requests.len(), 2, "{:?}", scan.requests);
    assert!(
        scan.unresolved[0].contains("baseUrl"),
        "{:?}",
        scan.unresolved
    );
    Ok(())
}

fn wsdl(soap: &str) -> String {
    format!(
        r#"<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:s="{soap}" xmlns:t="urn:shop"
    xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:shop">
  <types><xs:schema targetNamespace="urn:shop" elementFormDefault="qualified">
    <xs:import namespace="urn:other" schemaLocation="http://elsewhere.test/other.xsd"/>
    <xs:element name="Find"><xs:complexType><xs:sequence>
      <xs:element name="id" type="xs:int"/>
      <xs:element name="kind" type="t:Kind"/>
    </xs:sequence></xs:complexType></xs:element>
    <xs:simpleType name="Kind"><xs:restriction base="xs:string"><xs:enumeration value="pen"/></xs:restriction></xs:simpleType>
  </xs:schema></types>
  <message name="FindIn"><part name="p" element="t:Find"/></message>
  <portType name="P"><operation name="Find"><input message="t:FindIn"/></operation></portType>
  <binding name="B" type="t:P"><s:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="Find"><s:operation soapAction="urn:find"/><input><s:body use="literal"/></input></operation>
  </binding>
  <service name="S"><port name="One" binding="t:B"><s:address location="http://lab.test/svc"/></port></service>
</definitions>"#
    )
}

#[test]
fn a_wsdl_gives_a_soap_request_of_each_version_with_placeholders() -> TestResult {
    let found =
        build_repeater_seeds_from_spec(&wsdl("http://schemas.xmlsoap.org/wsdl/soap/"), None)?;
    let one = &found.seeds[0];
    assert_eq!(
        (one.method.as_str(), one.url.as_str()),
        ("POST", "http://lab.test/svc")
    );
    assert_eq!(header(one, "soapaction"), Some("\"urn:find\""));
    assert_eq!(header(one, "content-type"), Some("text/xml; charset=utf-8"));
    assert_eq!(
        one.body,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:tns=\"urn:shop\"><soapenv:Body><tns:Find><tns:id>1</tns:id><tns:kind>pen</tns:kind></tns:Find></soapenv:Body></soapenv:Envelope>"
    );
    assert_eq!(
        said(&found.notes),
        ["`http://elsewhere.test/other.xsd` is imported by the WSDL and was not fetched"]
    );

    let found =
        build_repeater_seeds_from_spec(&wsdl("http://schemas.xmlsoap.org/wsdl/soap12/"), None)?;
    let two = &found.seeds[0];
    assert_eq!(
        header(two, "content-type"),
        Some("application/soap+xml; charset=utf-8; action=\"urn:find\"")
    );
    assert_eq!(header(two, "soapaction"), None);
    assert!(two.body.contains("http://www.w3.org/2003/05/soap-envelope"));
    Ok(())
}

#[test]
fn a_url_list_takes_a_method_before_each_address() -> TestResult {
    let list = "# a list\nhttp://lab.test/a?x=1\nPOST https://lab.test/b\n/c\nnot a url\n";
    let store = WorkspaceStore::open_in_memory()?;
    let result = import_api_schema(list, "http://base.test", Some(&store))?;
    let got: Vec<_> = result
        .endpoints
        .iter()
        .map(|e| (e.method.as_str(), e.url.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("GET", "http://lab.test/a?x=1"),
            ("POST", "https://lab.test/b"),
            ("GET", "http://base.test/c")
        ]
    );
    assert_eq!(
        said(&result.notes),
        ["1 line is not a URL, or a method and a URL: line 5"]
    );
    Ok(())
}

#[test]
fn what_is_past_the_limits_is_counted() -> TestResult {
    let list: String = (0..2_010)
        .map(|i| format!("http://lab.test/{i}\n"))
        .collect();
    let found = build_repeater_seeds_from_spec(&list, None)?;
    assert_eq!(found.seeds.len(), MAX_REPEATER_SEEDS);
    assert_eq!(found.cut, 2_010 - MAX_REPEATER_SEEDS);
    Ok(())
}

#[test]
fn hostile_descriptions_are_refused_or_bounded() -> TestResult {
    let refused = |spec: &str| {
        build_repeater_seeds_from_spec(spec, None)
            .err()
            .unwrap_or_else(|| panic!("taken: {}", &spec[..spec.len().min(200)]))
    };
    let bomb = r#"<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><definitions>&b;</definitions>"#;
    assert!(refused(bomb).contains("DTD"));
    let external = r#"<!DOCTYPE d SYSTEM "file:///etc/passwd"><definitions/>"#;
    assert!(refused(external).contains("DTD"));
    let deep = format!("<definitions>{}", "<a>".repeat(100_000));
    assert!(refused(&deep).contains("levels"));

    // A variable that names itself, and one that grows each time it is filled.
    let grows = json!({
        "info": {"name": "c"},
        "variable": [{"key": "a", "value": "{{b}}{{b}}{{b}}{{b}}{{b}}{{b}}{{b}}{{b}}"},
                     {"key": "b", "value": "x".repeat(60_000)},
                     {"key": "loop", "value": "{{loop}}"}],
        "item": [{"name": "r", "request": {"url": "http://lab.test/{{a}}"}}]
    });
    assert!(refused(&grows.to_string()).contains("longer than"));
    let around = json!({
        "info": {"name": "c"},
        "variable": [{"key": "loop", "value": "{{loop}}"}],
        "item": [{"name": "r", "request": {"url": "http://lab.test/{{loop}}"}}]
    });
    let found = build_repeater_seeds_from_spec(&around.to_string(), None)?;
    assert_eq!(found.seeds[0].unresolved, ["loop"]);

    let mut folders = json!({"name": "r", "request": {"url": "http://lab.test/"}});
    for _ in 0..40 {
        folders = json!({"name": "f", "item": [folders]});
    }
    let found = build_repeater_seeds_from_spec(
        &json!({"info": {"name": "c"}, "item": [folders]}).to_string(),
        None,
    )?;
    assert!(found.seeds.is_empty());
    assert_eq!(
        said(&found.notes),
        ["1 folder nested too deeply was left out"]
    );

    assert!(refused(&"a".repeat(4 * 1024 * 1024 + 1)).contains("exceeds maximum"));
    let dir = tempfile::tempdir()?;
    let big = dir.path().join("big.json");
    std::fs::write(&big, vec![b' '; 4 * 1024 * 1024 + 1])?;
    assert!(read_api_file(&big).is_err());
    assert!(read_api_file(dir.path()).is_err());
    Ok(())
}

/// One file of each format, each writing a vault handle wherever it can put a value.
fn files_naming_a_secret(handle: &str) -> Vec<(&'static str, String)> {
    let collection = json!({
        "info": {"name": "c"},
        "variable": [{"key": "v", "value": handle}],
        "item": [
            {"name": handle, "request": {"url": "http://lab.test/a?k={{v}}"}},
            {"name": "b", "request": {"url": "http://lab.test/b", "header": [{"key": "X-K", "value": handle}]}},
            {"name": "c", "request": {"method": "POST", "url": "http://lab.test/c",
                "body": {"mode": "raw", "raw": handle}}},
        ]
    });
    let openapi = json!({
        "openapi": "3.0.0",
        "servers": [{"url": "http://lab.test"}],
        "paths": {
            "/a": {"post": {"summary": handle, "requestBody": {"content": {"application/json": {
                "example": {"token": handle}}}}}},
            format!("/b/{handle}"): {"get": {}},
            format!("/s?k={handle}"): {"get": {}},
        }
    });
    let graphql = json!({"__schema": {"queryType": {"name": "Query"}, "types": [
        {"name": "Query", "fields": [{"name": "me", "description": handle, "args": []}]}
    ]}});
    let wsdl = wsdl("http://schemas.xmlsoap.org/wsdl/soap/").replace(
        "value=\"pen\"",
        &format!("value=\"{}\"", handle.replace('"', "&quot;")),
    );
    vec![
        ("collection", collection.to_string()),
        ("openapi", openapi.to_string()),
        ("graphql", graphql.to_string()),
        ("wsdl", wsdl),
        ("url list", format!("http://lab.test/a?k={handle}\n")),
    ]
}

/// What the substitution would fill in, also once something between here and the wire has
/// dropped the characters it does not keep.
fn fillable(text: &str) -> bool {
    let kept: String = text
        .chars()
        .filter(|c| {
            !c.is_control()
                && *c != '§'
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        })
        .collect();
    [text, &kept]
        .iter()
        .any(|text| !protect::extract_vault_handles(text).is_empty())
}

fn assert_nothing_fillable(format: &str, handle: &str, seeds: &SpecSeeds) {
    for seed in &seeds.seeds {
        let parsed = url::Url::parse(&seed.url)
            .map(String::from)
            .unwrap_or_default();
        let headers = seed.headers.iter().flat_map(|(k, v)| [k, v]);
        for text in [&seed.name, &seed.method, &seed.url, &parsed, &seed.body]
            .into_iter()
            .chain(headers)
        {
            assert!(!fillable(text), "{format} {handle:?}: {text:?}");
        }
    }
}

#[test]
fn no_format_leaves_a_vault_handle_to_be_filled_in() -> TestResult {
    const HANDLE: &str = "{{vault:prod/key}}";
    for (format, file) in files_naming_a_secret(HANDLE) {
        let store = WorkspaceStore::open_in_memory()?;
        let found = import_api_schema(&file, "http://lab.test", Some(&store))?;
        assert!(
            said(&found.notes)
                .iter()
                .any(|n| n.contains("vault secret")),
            "{format}: {:?}",
            found.notes
        );
        let seeds = build_repeater_seeds_from_spec(&file, None)?;
        assert_nothing_fillable(format, HANDLE, &seeds);
        let written = format!("{found:?}{:?}", store.load_asset_graph()?);
        assert!(!written.contains("{{vault:"), "{format}: {written}");
        // What a handle stood in is not sent from a collection, where it may be a variable.
        let sent = requests_from_spec(&file, "", &HeaderList::new())?;
        assert_eq!(
            !sent.unresolved.is_empty(),
            format == "collection",
            "{format}: {sent:?}"
        );
    }
    Ok(())
}

#[test]
fn a_handle_broken_by_any_one_hidden_character_is_not_put_back_together() -> TestResult {
    const HANDLE: &str = "{{vault:prod}}";
    let hidden = (0_u32..0x20)
        .chain([0x7f, 0x85, 0xa7, 0x200b, 0x200e, 0x200f, 0xfeff])
        .chain(0x202a..=0x202e)
        .chain(0x2066..=0x2069)
        .filter_map(char::from_u32);
    let mut read = std::collections::BTreeMap::new();
    for c in hidden {
        for at in 0..=HANDLE.len() {
            let handle = format!("{}{c}{}", &HANDLE[..at], &HANDLE[at..]);
            for (format, file) in files_naming_a_secret(&handle) {
                // A file the character makes unreadable gives no request at all.
                let Ok(seeds) = build_repeater_seeds_from_spec(&file, Some("http://lab.test"))
                else {
                    continue;
                };
                assert_nothing_fillable(format, &handle, &seeds);
                *read.entry(format).or_insert(0) += 1;
            }
        }
    }
    assert_eq!(read.len(), 5, "{read:?}");
    Ok(())
}

#[test]
fn a_name_in_braces_outside_a_collection_is_text_and_is_sent() -> TestResult {
    let openapi = json!({
        "openapi": "3.0.0",
        "servers": [{"url": "http://lab.test"}],
        "paths": {"/t/{{x}}": {"post": {"requestBody": {"content": {"application/json": {
            "example": {"greeting": "Hello {{name}}"}}}}}}}
    });
    for file in [
        openapi.to_string(),
        "http://lab.test/a?q={{x}}\n".to_string(),
    ] {
        let sent = requests_from_spec(&file, "", &HeaderList::new())?;
        assert_eq!(sent.requests.len(), 1, "{sent:?}");
        assert!(sent.unresolved.is_empty(), "{sent:?}");
        let store = WorkspaceStore::open_in_memory()?;
        import_api_schema(&file, "http://lab.test", Some(&store))?;
        assert!(format!("{:?}", store.load_asset_graph()?).contains("lab.test"));
    }
    let sent = requests_from_spec(&openapi.to_string(), "", &HeaderList::new())?;
    assert!(String::from_utf8_lossy(&sent.requests[0].body).contains("Hello {{name}}"));
    Ok(())
}

#[test]
fn what_a_file_names_is_shown_without_control_characters() -> TestResult {
    let file = json!({
        "info": {"name": "c"},
        "item": [{"name": "safe\u{202e}txt.exe\u{1b}[2J", "request": {
            "url": "http://lab.test/a",
            "auth": {"type": "od\u{202e}d"}
        }}]
    });
    let found = import_api_schema(&file.to_string(), "", None)?;
    assert_eq!(found.endpoints[0].summary, "safetxt.exe[2J");
    assert_eq!(
        said(&found.notes),
        ["1 request uses `odd` authorization, which is not applied"]
    );
    Ok(())
}

#[test]
fn a_method_named_by_a_header_or_a_field_counts_as_that_method() -> TestResult {
    let request = |url: &str, header: Option<(&str, &str)>, body: &str| AuditRequest {
        method: "GET".into(),
        url: url.into(),
        headers: header.into_iter().collect::<HeaderList>(),
        body: body.as_bytes().to_vec(),
    };
    assert!(!changes_state(&request("http://lab.test/a", None, "")));
    assert!(!changes_state(&request(
        "http://lab.test/a?_method=get",
        None,
        ""
    )));
    for nothing in [
        request("http://lab.test/a?_method=", None, ""),
        request(
            "http://lab.test/a",
            Some(("X-HTTP-Method-Override", "")),
            "",
        ),
    ] {
        assert!(!changes_state(&nothing), "{nothing:?}");
    }
    for changing in [
        request(
            "http://lab.test/a",
            Some(("X-HTTP-Method-Override", "DELETE")),
            "",
        ),
        request("http://lab.test/a", Some(("x-method-override", "put")), ""),
        request("http://lab.test/a?_method=delete", None, ""),
        request("http://lab.test/a", None, "{\"_method\":\"PATCH\"}"),
    ] {
        assert!(changes_state(&changing), "{changing:?}");
    }
    Ok(())
}

#[test]
fn a_form_data_body_is_read_by_a_boundary_no_value_can_name() -> TestResult {
    let file = json!({
        "info": {"name": "c"},
        "item": [{"name": "a", "request": {
            "method": "POST",
            "url": "http://lab.test/a",
            "header": [{"key": "Content-Type", "value": "multipart/form-data"}],
            "body": {"mode": "formdata", "formdata": [
                {"key": "k", "value": format!("----PentaFormBoundary{}", "x".repeat(60_000))}
            ]}
        }}]
    })
    .to_string();
    let boundary = || -> Result<String, String> {
        let found = build_repeater_seeds_from_spec(&file, None)?;
        let types: Vec<&str> = found.seeds[0]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(types.len(), 1, "{types:?}");
        let named = types[0]
            .split_once("boundary=")
            .ok_or("no boundary")?
            .1
            .to_string();
        assert!(found.seeds[0].body.starts_with(&format!("--{named}\r\n")));
        Ok(named)
    };
    assert_ne!(boundary()?, boundary()?);
    Ok(())
}

#[test]
fn an_address_in_a_query_is_not_taken_for_the_scheme_and_folders_layer_variables() -> TestResult {
    let one = json!({"info": {"name": "c"}, "item": [
        {"name": "a", "request": "lab.test/a?next=http://other.test/y"}
    ]});
    let found = build_repeater_seeds_from_spec(&one.to_string(), Some("http://base.test"))?;
    assert_eq!(
        found.seeds[0].url,
        "http://base.test/a?next=http://other.test/y"
    );

    let request = |name: &str| json!({"name": name, "request": "http://lab.test/{{a}}/{{b}}"});
    let file = json!({
        "info": {"name": "c"},
        "variable": [{"key": "a", "value": "top"}, {"key": "b", "value": "kept"}],
        "item": [
            {"name": "in", "variable": [{"key": "a", "value": "inner"}], "item": [request("x")]},
            {"name": "beside", "variable": [], "item": [request("y")]},
        ]
    });
    let found = build_repeater_seeds_from_spec(&file.to_string(), None)?;
    let urls: Vec<&str> = found.seeds.iter().map(|s| s.url.as_str()).collect();
    assert_eq!(
        urls,
        ["http://lab.test/inner/kept", "http://lab.test/top/kept"]
    );
    Ok(())
}

#[test]
fn a_wsdl_with_outsized_attributes_is_refused() -> TestResult {
    let soap = "http://schemas.xmlsoap.org/wsdl/soap/";
    for hostile in [
        wsdl(soap).replace("value=\"pen\"", &format!("value=\"{}\"", "v".repeat(9_000))),
        wsdl(soap).replace(
            "<types>",
            &format!(
                "<types {}>",
                (0..65).map(|i| format!("a{i}=\"1\" ")).collect::<String>()
            ),
        ),
    ] {
        let Err(refused) = import_api_schema(&hostile, "", None) else {
            return Err("an outsized attribute was read".into());
        };
        assert!(refused.contains("attributes"), "{refused}");
    }
    Ok(())
}
