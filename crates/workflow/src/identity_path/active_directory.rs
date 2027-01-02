//! Active Directory: the rights, members, certificate templates and authorities of `SharpHound`
//! files, and plain edge lists.

use std::collections::{BTreeMap, BTreeSet};

use domain::AssetKind;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Doubt, End, IdentityFileError, Links, Work, broken, clean, strings, text_at};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Facts {
    /// The objects the file tells of.
    objects: Vec<Object>,
    steps: Vec<Step>,
    /// The SID of a domain, and its name in capitals.
    domains: BTreeSet<(String, String)>,
    /// The users and computers the file tells of, and whether they may sign in.
    enabled: BTreeMap<String, bool>,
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

/// The groups every account of a domain is in from the moment it signs in. SharpHound writes
/// them without members, and with the domain's name before the SID.
const SIGNED_IN: &str = "S-1-5-11";
const EVERYONE: &str = "S-1-1-0";
/// Everyone, over the network, and of this organization.
const WIDER: [&str; 3] = [EVERYONE, "S-1-5-2", "S-1-5-15"];
/// The guest account and the guests' group, which are not signed-in users.
const GUESTS: [&str; 2] = ["501", "514"];

/// The SID of the domain `id` is, or of the one it is an account or group of; and whether it
/// is the domain itself.
fn domain_sid(id: &str) -> Option<(&str, bool)> {
    let numbers = id.strip_prefix("S-1-5-21-")?;
    match numbers.split('-').count() {
        3 => Some((id, true)),
        4 => id.rsplit_once('-').map(|(domain, _)| (domain, false)),
        _ => None,
    }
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

/// What the right `relation`, in small letters, on an object of the kind `meta` needs that no
/// file tells: a password that can be guessed, or for the others sign-in by certificate or a
/// second account.
fn depends_on(meta: &str, relation: &str) -> Vec<Doubt> {
    // To write to one of these is to hold it: its members, its policy or its settings.
    let writable = matches!(meta, "groups" | "gpos" | "certtemplates");
    match relation {
        "writespn" => vec![Doubt::Crack],
        "addkeycredentiallink" | "writeaccountrestrictions" => vec![Doubt::Setup],
        "genericwrite" if !writable => vec![Doubt::Setup],
        _ => Vec::new(),
    }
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
        self.doubtful_step(from, to, relation, Vec::new());
    }

    fn doubtful_step(&mut self, from: &str, to: &str, relation: &str, doubts: Vec<Doubt>) {
        self.steps.push(Step {
            from: from.to_string(),
            to: to.to_string(),
            relation: relation.to_string(),
            doubts,
        });
    }

    /// Keeps the rights on `to` that are steps; `meta` is the kind of object it is, if known. To
    /// copy every password of a domain takes two rights, and neither alone is one.
    fn rights(&mut self, meta: &str, to: &str, rights: &[(&str, &str)]) {
        let held = by_holder(rights);
        for (from, right) in rights {
            let relation = right.to_ascii_lowercase();
            if is_step(&relation) {
                self.doubtful_step(from, to, right, depends_on(meta, &relation));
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
        facts.rights("", to, &rights);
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
    // The account that signs a domain's tickets is always disabled, and its key works.
    if let Some(enabled) = flag(props, &["enabled"])
        .filter(|_| matches!(meta, "users" | "computers") && !id.ends_with("-502"))
    {
        facts.enabled.insert(id.to_string(), enabled);
    }
    let held = by_holder(&rights);
    let own_sid = domain_sid(id);
    let domain = text_at(item, "/Properties/domain")
        .or_else(|| name.split_once('@').map(|(_, domain)| domain))
        .or_else(|| own_sid.filter(|(_, itself)| *itself).map(|_| name))
        .unwrap_or("")
        .to_ascii_uppercase();
    let sid = text_at(item, "/Properties/domainsid").or(own_sid.map(|(sid, _)| sid));
    if let Some(sid) = sid.filter(|_| !domain.is_empty()) {
        facts.domains.insert((sid.to_string(), domain.clone()));
    }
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
    facts.rights(meta, id, &rights);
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

/// Joins what the files of every domain say.
///
/// # Errors
/// When it would take more comparing than [`Work`] allows.
pub(super) fn join(
    files: &[&Facts],
    links: &mut Links,
    work: &mut Work,
) -> Result<(), IdentityFileError> {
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

    let mut domains: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for (sid, name) in files.iter().flat_map(|f| &f.domains) {
        domains.entry(sid.clone()).or_default().insert(name);
    }
    for node in links.of_prefix("ad:S-1-5-21-") {
        if let Some((sid, _)) = domain_sid(&node.id["ad:".len()..]) {
            domains.entry(sid.to_string()).or_default();
        }
    }
    for (sid, names) in &domains {
        for name in names {
            if let Some(by_certificate) = links.of_id(&format!("ad:adcs:{name}")) {
                links.add(&by_certificate, &end(sid), "adcs_sign_in_as_anyone", &[]);
            }
        }
        // Who holds a domain holds all that is in it.
        let Some(domain) = links.of_id(&format!("ad:{sid}")) else {
            continue;
        };
        let mut inside: Vec<End> = links.of_prefix(&format!("ad:{sid}-")).collect();
        for name in names {
            inside.extend(links.of_prefix(&format!("ad:{name}-S-1-5-32-")));
        }
        work.spend(inside.len())?;
        for one in &inside {
            links.add(&domain, one, "domain_includes", &[]);
        }
    }
    join_signed_in(&domains, &end, links, work)?;

    // The newest file that tells of an account is right.
    let enabled: BTreeMap<&String, bool> = files
        .iter()
        .flat_map(|f| &f.enabled)
        .map(|(id, enabled)| (id, *enabled))
        .collect();
    links.disabled = enabled
        .into_iter()
        .filter(|(_, enabled)| !enabled)
        .map(|(id, _)| clean(&format!("ad:{id}")))
        .collect();
    Ok(())
}

/// Puts every account of a domain in the groups that hold all of them, where a file gives
/// those groups a right.
fn join_signed_in(
    domains: &BTreeMap<String, BTreeSet<&str>>,
    end: &impl Fn(&str) -> End,
    links: &mut Links,
    work: &mut Work,
) -> Result<(), IdentityFileError> {
    // The domain's name and a dash, or nothing where a file leaves it out.
    let places: BTreeSet<String> = links
        .of_prefix("ad:")
        .filter_map(|node| {
            let id = &node.id["ad:".len()..];
            std::iter::once(SIGNED_IN)
                .chain(WIDER)
                .find_map(|group| id.strip_suffix(group))
                .filter(|place| place.is_empty() || place.ends_with('-'))
                .map(ToString::to_string)
        })
        .collect();
    for place in &places {
        if links.full() {
            return Err(IdentityFileError::TooMany);
        }
        work.spend(domains.len())?;
        let signed_in = end(&format!("{place}{SIGNED_IN}"));
        let everyone = end(&format!("{place}{EVERYONE}"));
        for wider in WIDER {
            let wider = end(&format!("{place}{wider}"));
            if links.has(&wider) {
                links.add(&signed_in, &wider, "MemberOf", &[]);
            }
        }
        for (sid, names) in domains {
            let here =
                place.is_empty() || names.is_empty() || names.contains(place.trim_end_matches('-'));
            if !here {
                continue;
            }
            let accounts: Vec<End> = links.of_prefix(&format!("ad:{sid}-")).collect();
            work.spend(accounts.len())?;
            for account in &accounts {
                let guest = account
                    .id
                    .rsplit_once('-')
                    .is_some_and(|(_, rid)| GUESTS.contains(&rid));
                if !guest {
                    links.add(account, &signed_in, "MemberOf", &[]);
                } else if links.has(&everyone) {
                    links.add(account, &everyone, "MemberOf", &[]);
                }
            }
        }
    }
    Ok(())
}
