//! Active Directory: the rights, members, certificate templates and authorities of `SharpHound`
//! files, and plain edge lists.

use std::collections::{BTreeMap, BTreeSet};

use domain::AssetKind;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Doubt, End, IdentityFileError, Links, broken, strings, text_at};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Facts {
    /// The objects the file tells of.
    objects: Vec<Object>,
    steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Object {
    id: String,
    name: String,
    certificate: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Step {
    from: String,
    to: String,
    relation: String,
    doubts: Vec<Doubt>,
}

/// The rights and relations, in small letters, that let their holder act as the target or take
/// it over. Anything else (to read, to enroll, to contain) is no step by itself.
fn is_step(relation: &str) -> bool {
    matches!(
        relation,
        "genericall"
            | "writedacl"
            | "writeowner"
            | "writeownerraw"
            | "owns"
            | "ownsraw"
            | "genericwrite"
            | "addmember"
            | "addself"
            | "allextendedrights"
            | "forcechangepassword"
            | "writeaccountrestrictions"
            | "writespn"
            | "addkeycredentiallink"
            | "readlapspassword"
            | "synclapspassword"
            | "readgmsapassword"
            | "dumpsmsapassword"
            | "dcsync"
            | "memberof"
            | "adminto"
            | "sqladmin"
            | "executedcom"
            | "allowedtodelegate"
            | "allowedtoact"
            | "hassidhistory"
            | "goldencert"
            | "manageca"
            | "managecertificates"
    ) || relation.starts_with("adcsesc")
}

/// The value of the first property whose name is one of `names`, whatever its capitals and
/// underscores.
fn prop<'a>(props: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    props.iter().find_map(|(key, value)| {
        let plain: String = key
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        names.contains(&plain.as_str()).then_some(value)
    })
}

fn flag(props: &Map<String, Value>, names: &[&str]) -> Option<bool> {
    prop(props, names).and_then(Value::as_bool)
}

/// The rights each principal holds on one object, in small letters.
type Rights<'a> = BTreeMap<&'a str, BTreeSet<String>>;

impl Facts {
    fn step(&mut self, from: &str, to: &str, relation: &str) {
        let doubts = if relation.eq_ignore_ascii_case("WriteSPN") {
            vec![Doubt::Crack]
        } else {
            Vec::new()
        };
        self.steps.push(Step {
            from: from.to_string(),
            to: to.to_string(),
            relation: relation.to_string(),
            doubts,
        });
    }

    /// Keeps the rights on `to` that are steps. To copy every password of a domain takes two
    /// rights, and neither alone is one.
    fn rights(&mut self, to: &str, rights: &[(&str, &str)]) {
        let held = by_holder(rights);
        for (from, right) in rights {
            if is_step(&right.to_ascii_lowercase()) {
                self.step(from, to, right);
            }
        }
        for (from, of) in held {
            if of.contains("getchanges") && of.contains("getchangesall") {
                self.step(from, to, "DCSync");
            }
        }
    }
}

fn by_holder<'a>(rights: &[(&'a str, &str)]) -> Rights<'a> {
    let mut held: Rights<'a> = BTreeMap::new();
    for (who, right) in rights {
        held.entry(who)
            .or_default()
            .insert(right.to_ascii_lowercase());
    }
    held
}

/// Reads `SharpHound` v5 and v6 JSON (`{ "data": [..] }`) and plain edge lists
/// (`{ "edges": [..] }`).
pub(super) fn read(text: &str) -> Result<Facts, IdentityFileError> {
    let value: Value = serde_json::from_str(text).map_err(broken)?;
    let list = value.get("edges").unwrap_or(&value).as_array();
    let data = value.get("data").and_then(Value::as_array);
    if list.is_none() && data.is_none() {
        return Err(broken(
            "it has no data and no edges, so it is not a BloodHound file",
        ));
    }
    let mut facts = Facts::default();
    let mut edges: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for item in list.into_iter().flatten() {
        let relation = text_at(item, "/edge").or_else(|| text_at(item, "/relation"));
        if let (Some(from), Some(to), Some(relation)) =
            (text_at(item, "/source"), text_at(item, "/target"), relation)
        {
            edges.entry(to).or_default().push((from, relation));
        }
    }
    for (to, rights) in edges {
        facts.rights(to, &rights);
    }

    let meta = text_at(&value, "/meta/type")
        .unwrap_or("")
        .to_ascii_lowercase();
    for item in data.into_iter().flatten() {
        if item.get("IsDeleted").and_then(Value::as_bool) != Some(true) {
            read_object(&meta, item, &mut facts);
        }
    }
    if facts == Facts::default() {
        return Err(IdentityFileError::NoIdentities);
    }
    Ok(facts)
}

fn read_object(meta: &str, item: &Value, facts: &mut Facts) {
    let Some(id) = text_at(item, "/ObjectIdentifier") else {
        return;
    };
    let none = Map::new();
    let props = item
        .get("Properties")
        .and_then(Value::as_object)
        .unwrap_or(&none);
    let name = text_at(item, "/Properties/name").unwrap_or(id);
    let rights: Vec<(&str, &str)> = item
        .get("Aces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|a| Some((text_at(a, "/PrincipalSID")?, text_at(a, "/RightName")?)))
        .collect();
    let held = by_holder(&rights);
    let template = meta == "certtemplates"
        || prop(
            props,
            &[
                "enrolleesuppliessubject",
                "authenticationenabled",
                "requiresmanagerapproval",
                "authorizedsignatures",
                "certificatenameflag",
                "enrollmentflag",
                "ekus",
            ],
        )
        .is_some();
    let authority = matches!(meta, "enterprisecas" | "rootcas" | "ntauthstores")
        || prop(
            props,
            &[
                "editfattributesubjectaltname2",
                "isuserspecifiessanenabled",
                "iswebenrollmentenabled",
                "haswebenrollment",
                "httpwebenrollment",
            ],
        )
        .is_some()
        || held
            .values()
            .any(|of| of.contains("manageca") || of.contains("managecertificates"));
    facts.objects.push(Object {
        id: id.to_string(),
        name: name.to_string(),
        certificate: template || authority,
    });
    facts.rights(id, &rights);
    for member in item
        .get("Members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(who) = text_at(member, "/ObjectIdentifier") {
            facts.step(who, id, "MemberOf");
        }
    }
    // The group an account is in without being listed among its members: Domain Users for most.
    if let Some(group) = text_at(item, "/PrimaryGroupSID") {
        facts.step(id, group, "MemberOf");
    }
    let found = certificate_escalations(props, &held, template, authority);
    if found.is_empty() {
        return;
    }
    let domain = text_at(item, "/Properties/domain")
        .or_else(|| name.split_once('@').map(|(_, domain)| domain))
        .unwrap_or("")
        .to_ascii_uppercase();
    let goal = format!("adcs:{domain}");
    facts.objects.push(Object {
        id: goal.clone(),
        name: if domain.is_empty() {
            "The domain, by a certificate".to_string()
        } else {
            format!("The domain {domain}, by a certificate")
        },
        certificate: false,
    });
    for (way, what, who) in found {
        let through = format!("adcs:{way}:{id}");
        facts.objects.push(Object {
            id: through.clone(),
            name: format!("{name} ({}, {what})", way.to_ascii_uppercase()),
            certificate: true,
        });
        for (who, right) in who {
            facts.steps.push(Step {
                from: who.to_string(),
                to: through.clone(),
                relation: right.to_string(),
                doubts: vec![Doubt::Certificates],
            });
        }
        facts.step(&through, &goal, &format!("adcs_{way}"));
    }
}

/// One way through a template or authority: its name, what opens it, and who can take it by
/// which right.
type Way<'a> = (&'static str, &'static str, Vec<(&'a str, &'static str)>);

/// The known ways (ESC1 to ESC8) a certificate template or authority leads to the domain, and
/// for each only the principals that hold the right it takes.
fn certificate_escalations<'a>(
    props: &Map<String, Value>,
    held: &Rights<'a>,
    template: bool,
    authority: bool,
) -> Vec<Way<'a>> {
    // Who holds one of `rights`, and the first of them they hold.
    let holders = |rights: &[&'static str]| -> Vec<(&'a str, &'static str)> {
        held.iter()
            .filter_map(|(who, of)| {
                let right = rights
                    .iter()
                    .find(|r| of.contains(&r.to_ascii_lowercase()))?;
                Some((*who, *right))
            })
            .collect()
    };
    // Who may change an object's rights can give themselves the right to enroll.
    let enroll = || {
        holders(&[
            "Enroll",
            "AllExtendedRights",
            "GenericAll",
            "WriteDacl",
            "WriteOwner",
            "Owns",
        ])
    };
    let mut ways: Vec<Way<'a>> = Vec::new();
    let set = |names: &[&str]| flag(props, names) == Some(true);
    // What the file does not say is not taken to be open.
    let unapproved = template
        && prop(props, &["authorizedsignatures"]).and_then(Value::as_u64) == Some(0)
        && flag(props, &["requiresmanagerapproval", "managerapproval"]) == Some(false);
    if unapproved {
        if set(&[
            "enrolleesuppliessubject",
            "userspecifiedsan",
            "enrolleesuppliessubjectaltname",
        ]) && set(&["authenticationenabled", "clientauthentication"])
        {
            ways.push(("esc1", "requester names the subject", enroll()));
        }
        if let Some(ekus) = prop(props, &["ekus", "extendedkeyusages"]).filter(|v| v.is_array()) {
            let ekus = strings(Some(ekus));
            if ekus.is_empty() || ekus.iter().any(|e| e == "2.5.29.37.0") {
                ways.push(("esc2", "any purpose", enroll()));
            }
            if ekus.iter().any(|e| e == "1.3.6.1.4.1.311.20.2.1") {
                ways.push(("esc3", "enrollment agent", enroll()));
            }
        }
    }
    if template {
        let writes = [
            "GenericAll",
            "WriteDacl",
            "WriteOwner",
            "Owns",
            "GenericWrite",
        ];
        ways.push(("esc4", "writable template", holders(&writes)));
    }
    if authority {
        let writes = ["GenericAll", "WriteDacl", "WriteOwner", "Owns"];
        ways.push(("esc5", "writable authority", holders(&writes)));
        if set(&["editfattributesubjectaltname2", "isuserspecifiessanenabled"]) {
            ways.push(("esc6", "authority accepts any subject", enroll()));
        }
        let manages = ["ManageCA", "ManageCertificates"];
        ways.push(("esc7", "authority can be managed", holders(&manages)));
        if set(&[
            "iswebenrollmentenabled",
            "haswebenrollment",
            "httpwebenrollment",
        ]) {
            ways.push(("esc8", "web enrollment relay", enroll()));
        }
    }
    ways.retain(|(_, _, who)| !who.is_empty());
    ways
}

pub(super) fn join(files: &[&Facts], links: &mut Links) {
    let named: BTreeMap<&str, &Object> = files
        .iter()
        .flat_map(|f| &f.objects)
        .filter(|o| o.name != o.id)
        .map(|o| (o.id.as_str(), o))
        .collect();
    let end = |id: &str| {
        let object = named.get(id);
        let kind = if object.is_some_and(|o| o.certificate) {
            AssetKind::Certificate
        } else {
            AssetKind::IdentityPrincipal
        };
        End::new(
            format!("ad:{id}"),
            kind,
            object.map_or(id, |o| o.name.as_str()),
        )
    };
    for step in files.iter().flat_map(|f| &f.steps) {
        links.add(
            &end(&step.from),
            &end(&step.to),
            &step.relation,
            &step.doubts,
        );
    }
}
