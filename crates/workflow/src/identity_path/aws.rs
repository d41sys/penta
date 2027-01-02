//! AWS IAM: what policies let a user, group or role become or read. The policies of every file
//! count together, so a Deny in one closes what another opens, and a role is assumed only when
//! its trust policy, where a file holds it, lets the identity in.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use domain::AssetKind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    Doubt, End, IdentityFileError, Links, MAX_IDENTITY_NODES, MAX_POLICY_BYTES, Work, broken,
    strings, text_at,
};

/// The actions that let an identity become another one or read what it guards. Every other
/// action of a policy is left out.
const ACTIONS: &[&str] = &[
    ASSUME,
    "iam:passrole",
    "iam:updateassumerolepolicy",
    "iam:attachrolepolicy",
    "iam:putrolepolicy",
    "iam:attachuserpolicy",
    "iam:putuserpolicy",
    "iam:attachgrouppolicy",
    "iam:putgrouppolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
    NEW_VERSION,
    READ_SECRET,
    DECRYPT,
];
const ASSUME: &str = "sts:assumerole";
const WEB_IDENTITY: &str = "sts:assumerolewithwebidentity";
const NEW_VERSION: &str = "iam:createpolicyversion";
const READ_SECRET: &str = "secretsmanager:getsecretvalue";
const DECRYPT: &str = "kms:decrypt";
/// The actions that let an identity act as another one.
const ACTING: &[&str] = &[
    ASSUME,
    "iam:passrole",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
];
/// Where a user or role names its permissions boundary.
const BOUNDARY: &str = "/PermissionsBoundary/PermissionsBoundaryArn";
/// The longest ARN AWS makes, in bytes.
const MAX_ARN_BYTES: usize = 2_048;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Facts {
    /// Users, groups and roles the file holds.
    identities: Vec<String>,
    /// What the policy pasted for an identity, or those written into it, say.
    statements: Vec<(String, Vec<Statement>)>,
    trusts: Vec<Trust>,
    /// A user and the name of a group it is in; the group may be in another file.
    members: Vec<(String, String)>,
    /// An identity and a managed policy it has; the policy may be in another file.
    attached: Vec<(String, String)>,
    /// A user or role and its permissions boundary, a managed policy too: nothing is allowed
    /// that the boundary does not allow as well.
    boundaries: Vec<(String, String)>,
    /// The managed policies the file holds.
    policies: BTreeMap<String, Vec<Statement>>,
}

/// One statement of a policy, cut down to [`ACTIONS`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
struct Statement {
    allow: bool,
    conditional: bool,
    actions: Vec<String>,
    resources: Vec<String>,
    not_resources: Vec<String>,
}

/// A role's trust policy: who may assume it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Trust {
    role: String,
    statements: Vec<TrustStatement>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct TrustStatement {
    allow: bool,
    conditional: bool,
    /// For `sts:AssumeRole`, and for `sts:AssumeRoleWithWebIdentity`.
    assume: bool,
    web: bool,
    /// The AWS principals, as written.
    principals: Vec<String>,
    /// It names who it does not hold for (`NotPrincipal`).
    all_but: bool,
    /// It names an identity provider.
    provider: bool,
    /// The subjects its condition asks of a web identity; none when it asks for none.
    subjects: Option<Vec<String>>,
}

/// Whether the policies of an identity allow an action.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Denied,
    /// No statement speaks of it.
    Silent,
    Allowed {
        conditional: bool,
    },
}

/// Whether a trust policy lets an identity assume the role.
enum Lets {
    No,
    /// It names the identity itself, which is enough within one account.
    Named {
        conditional: bool,
    },
    /// It names the account, and the identity's own policies decide.
    Account {
        conditional: bool,
    },
}

fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut from) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            from = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if let Some(at) = star {
            pi = at + 1;
            from += 1;
            ti = from;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == b'*')
}

fn matches_any(patterns: &[String], text: &str) -> bool {
    patterns.iter().any(|p| wildcard_match_ci(p, text))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    User,
    Group,
    Role,
}

/// The account and kind of the one user, group or role `arn` names.
fn identity(arn: &str) -> Option<(&str, Kind)> {
    if arn.len() > MAX_ARN_BYTES || arn.contains(['*', '?', '$']) {
        return None;
    }
    let mut parts = arn.splitn(6, ':');
    let (Some("arn"), Some(_), Some("iam"), Some(_), Some(account), Some(what)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    let (kind, name) = what.split_once('/')?;
    let kind = match kind {
        "user" => Kind::User,
        "group" => Kind::Group,
        "role" => Kind::Role,
        _ => return None,
    };
    (!account.is_empty() && !name.is_empty()).then_some((account, kind))
}

/// A group by its account and its name, which an account has once, in any case and on any path.
fn group_key<'a>(account: &'a str, name: &str) -> (&'a str, String) {
    (account, name.to_ascii_lowercase())
}

fn account_of(arn: &str) -> &str {
    arn.split(':').nth(4).unwrap_or("")
}

// ---- Reading ------------------------------------------------------------------------------

/// Reads one policy document, bare or as `aws iam get-policy-version` and `get-role-policy`
/// print it, which is attached to `principal`; or a file that says itself who has what, from
/// `aws iam get-account-authorization-details` or `get-role`.
pub(super) fn read(principal: &str, text: &str) -> Result<Facts, IdentityFileError> {
    let value: Value = serde_json::from_str(text).map_err(broken)?;
    let mut facts = Facts::default();
    let lists = ["UserDetailList", "GroupDetailList", "RoleDetailList"];
    if lists.iter().any(|l| value.get(l).is_some()) {
        read_account(&value, &mut facts)?;
    } else if let Some(role) = value.get("Role") {
        read_role(role, &mut facts)?;
    } else {
        // Each statement is held against each other one, and AWS stops at ten kilobytes.
        if text.len() > MAX_POLICY_BYTES {
            return Err(IdentityFileError::TooLarge(MAX_POLICY_BYTES as u64));
        }
        let policy = ["/PolicyVersion/Document", "/PolicyDocument"]
            .iter()
            .find_map(|p| value.pointer(p))
            .unwrap_or(&value);
        let statements = statements_of(policy)?;
        if identity(principal).is_none() {
            return Err(IdentityFileError::NoPrincipal);
        }
        facts.identities.push(principal.to_string());
        facts
            .statements
            .push((principal.to_string(), policy_of(&statements)));
    }
    // AWS never changes this one, and an export of an account's own policies leaves it out.
    let administrator = facts
        .attached
        .iter()
        .chain(&facts.boundaries)
        .map(|(_, arn)| arn)
        .find(|arn| arn.ends_with(":iam::aws:policy/AdministratorAccess"))
        .cloned();
    if let Some(arn) = administrator {
        let all = json!({ "Effect": "Allow", "Action": "*", "Resource": "*" });
        facts
            .policies
            .entry(arn)
            .or_insert_with(|| policy_of(&[all]));
    }
    if facts == Facts::default() {
        return Err(IdentityFileError::NoIdentities);
    }
    Ok(facts)
}

fn statements_of(policy: &Value) -> Result<Vec<Value>, IdentityFileError> {
    // The API hands a document out as text; the AWS CLI has already read it.
    let parsed;
    let policy = match policy {
        Value::String(text) => {
            parsed = serde_json::from_str(text).map_err(|_| {
                broken(
                    "a policy in it is URL-encoded; export it with the AWS CLI, which decodes it",
                )
            })?;
            &parsed
        }
        other => other,
    };
    match policy.get("Statement") {
        Some(Value::Array(list)) => Ok(list.clone()),
        Some(one @ Value::Object(_)) => Ok(vec![one.clone()]),
        _ => Err(broken("it has no Statement, so it is not an IAM policy")),
    }
}

/// Whether the statement allows; none when it says neither.
fn effect(statement: &Value) -> Option<bool> {
    let effect = text_at(statement, "/Effect")?;
    if effect.eq_ignore_ascii_case("Allow") {
        Some(true)
    } else {
        effect.eq_ignore_ascii_case("Deny").then_some(false)
    }
}

/// Whether the statement is about `action`.
fn names_action(statement: &Value, action: &str) -> bool {
    let but = strings(statement.get("NotAction"));
    if but.is_empty() {
        matches_any(&strings(statement.get("Action")), action)
    } else {
        !matches_any(&but, action)
    }
}

/// The statements of a policy that are about [`ACTIONS`].
fn policy_of(statements: &[Value]) -> Vec<Statement> {
    let mut found = Vec::new();
    for statement in statements {
        let Some(allow) = effect(statement) else {
            continue;
        };
        let actions: Vec<String> = ACTIONS
            .iter()
            .filter(|a| names_action(statement, a))
            .map(ToString::to_string)
            .collect();
        if actions.is_empty() {
            continue;
        }
        found.push(Statement {
            allow,
            conditional: statement.get("Condition").is_some(),
            actions,
            resources: strings(statement.get("Resource")),
            not_resources: strings(statement.get("NotResource")),
        });
    }
    found
}

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn read_account(value: &Value, facts: &mut Facts) -> Result<(), IdentityFileError> {
    for policy in list(value, "Policies") {
        let current = list(policy, "PolicyVersionList")
            .find(|v| v.get("IsDefaultVersion").and_then(Value::as_bool) == Some(true));
        if let (Some(arn), Some(document)) = (
            text_at(policy, "/Arn"),
            current.and_then(|v| v.get("Document")),
        ) {
            let statements = policy_of(&statements_of(document)?);
            facts.policies.insert(arn.to_string(), statements);
        }
    }
    for (details, inline) in [
        ("UserDetailList", "UserPolicyList"),
        ("GroupDetailList", "GroupPolicyList"),
        ("RoleDetailList", "RolePolicyList"),
    ] {
        for item in list(value, details) {
            let Some(who) = text_at(item, "/Arn").filter(|arn| identity(arn).is_some()) else {
                continue;
            };
            facts.identities.push(who.to_string());
            let mut own = Vec::new();
            for inline in list(item, inline) {
                if let Some(document) = inline.get("PolicyDocument") {
                    own.extend(policy_of(&statements_of(document)?));
                }
            }
            facts.statements.push((who.to_string(), own));
            for attached in list(item, "AttachedManagedPolicies") {
                if let Some(arn) = text_at(attached, "/PolicyArn") {
                    facts.attached.push((who.to_string(), arn.to_string()));
                }
            }
            facts.bounded(who, item);
            for group in strings(item.get("GroupList")) {
                facts.members.push((who.to_string(), group));
            }
            if details == "RoleDetailList" {
                facts.trusts.extend(trust_of(who, item)?);
            }
        }
    }
    Ok(())
}

fn read_role(role: &Value, facts: &mut Facts) -> Result<(), IdentityFileError> {
    let arn = text_at(role, "/Arn")
        .filter(|arn| identity(arn).is_some())
        .ok_or_else(|| broken("its role has no ARN"))?;
    facts.identities.push(arn.to_string());
    facts.trusts.extend(trust_of(arn, role)?);
    facts.bounded(arn, role);
    Ok(())
}

fn trust_of(arn: &str, role: &Value) -> Result<Option<Trust>, IdentityFileError> {
    let Some(document) = role.get("AssumeRolePolicyDocument") else {
        return Ok(None);
    };
    let statements = statements_of(document)?
        .iter()
        .filter_map(|s| {
            let principals = match s.get("Principal") {
                Some(Value::String(all)) => vec![all.clone()],
                Some(principal) => strings(principal.get("AWS")),
                None => Vec::new(),
            };
            Some(TrustStatement {
                allow: effect(s)?,
                conditional: s.get("Condition").is_some(),
                assume: names_action(s, ASSUME),
                web: names_action(s, WEB_IDENTITY),
                principals,
                all_but: s.get("NotPrincipal").is_some(),
                provider: s.pointer("/Principal/Federated").is_some(),
                subjects: web_subjects(s),
            })
        })
        .collect();
    Ok(Some(Trust {
        role: arn.to_string(),
        statements,
    }))
}

/// The subjects a trust statement's condition asks for (`<provider>:sub`).
fn web_subjects(statement: &Value) -> Option<Vec<String>> {
    let tests = statement.get("Condition")?.as_object()?;
    tests
        .iter()
        .filter(|(test, _)| {
            test.eq_ignore_ascii_case("StringEquals") || test.eq_ignore_ascii_case("StringLike")
        })
        .filter_map(|(_, keys)| keys.as_object())
        .flatten()
        .find(|(key, _)| key.to_ascii_lowercase().ends_with(":sub"))
        .map(|(_, subjects)| strings(Some(subjects)))
}

impl Facts {
    fn bounded(&mut self, who: &str, item: &Value) {
        if let Some(arn) = text_at(item, BOUNDARY) {
            self.boundaries.push((who.to_string(), arn.to_string()));
        }
    }

    /// Whether this is what one policy attached to `principal` says.
    pub(super) fn is_of(&self, principal: &str) -> bool {
        self.identities.len() == 1
            && self.identities[0] == principal
            && self.trusts.is_empty()
            && self.members.is_empty()
    }
}

// ---- Joining ------------------------------------------------------------------------------

/// A policy, and what it costs to hold it against one name.
#[derive(Clone, Copy)]
struct Policy<'a> {
    statements: &'a [Statement],
    weight: usize,
}

impl<'a> Policy<'a> {
    fn new(statements: &'a [Statement]) -> Self {
        let patterns = statements
            .iter()
            .flat_map(|s| s.resources.iter().chain(&s.not_resources));
        Self {
            statements,
            weight: weight(patterns).saturating_add(statements.len()),
        }
    }
}

/// What it costs to hold `patterns` against one name.
fn weight<'a>(patterns: impl Iterator<Item = &'a String>) -> usize {
    patterns.fold(0, |sum, p| sum.saturating_add(cost(p)))
}

/// What it costs to hold `pattern` against one name: after a `*` the rest may be tried at every
/// place in the name. A pattern longer than any ARN costs more than there is.
fn cost(pattern: &str) -> usize {
    if pattern.len() > MAX_ARN_BYTES {
        return usize::MAX;
    }
    let tail = pattern.find('*').map_or(0, |at| pattern.len() - at - 1);
    length(pattern) + tail
}

/// How many times the cost of a short name a name costs.
fn length(name: &str) -> usize {
    1 + name.len() / 64
}

/// Whether the role is one AWS links to its own services, which AWS alone may change.
fn of_a_service(arn: &str) -> bool {
    arn.contains(":role/aws-service-role/")
}

/// The names the files hold, with what each pattern matches of them kept: the same policies
/// hold for many identities.
struct Names<'a> {
    /// Those of them that are secrets.
    secrets: BTreeSet<&'a str>,
    /// In small letters, in order, and as written.
    sorted: Vec<(String, &'a str)>,
    /// A bit for each name; empty where nothing matches.
    matched: HashMap<&'a str, Vec<u64>>,
}

impl<'a> Names<'a> {
    fn new(known: &BTreeSet<&'a str>, secrets: BTreeSet<&'a str>) -> Self {
        let mut sorted: Vec<(String, &str)> = known
            .iter()
            .chain(&secrets)
            .map(|n| (n.to_ascii_lowercase(), *n))
            .collect();
        sorted.sort_unstable();
        Self {
            secrets,
            sorted,
            matched: HashMap::new(),
        }
    }

    /// A bit for each name, none of them set.
    fn none(&self) -> Vec<u64> {
        vec![0; self.sorted.len().div_ceil(64)]
    }

    /// The names an Allow of `held` covers for one of `actions`. A Deny is not looked at.
    fn allowed(
        &mut self,
        held: &[&'a Statement],
        actions: &[&str],
        work: &mut Work,
    ) -> Result<Vec<&'a str>, IdentityFileError> {
        let mut found = self.none();
        let about =
            |s: &&&Statement| s.allow && s.actions.iter().any(|a| actions.contains(&a.as_str()));
        for statement in held.iter().filter(about) {
            if statement.resources.is_empty() {
                let mut but = self.none();
                self.cover(&statement.not_resources, &mut but, work)?;
                for (all, but) in found.iter_mut().zip(but) {
                    *all |= !but;
                }
            } else {
                self.cover(&statement.resources, &mut found, work)?;
            }
        }
        Ok(self.of(&found).collect())
    }

    /// The names of `found`; past the last name it may hold bits of a NotResource.
    fn of(&self, found: &[u64]) -> impl Iterator<Item = &'a str> {
        self.sorted
            .iter()
            .enumerate()
            .filter(|(i, _)| (found[i / 64] >> (i % 64)) & 1 == 1)
            .map(|(_, (_, name))| *name)
    }

    /// Adds to `found` the names that `patterns` match.
    fn cover(
        &mut self,
        patterns: &'a [String],
        found: &mut [u64],
        work: &mut Work,
    ) -> Result<(), IdentityFileError> {
        for pattern in patterns {
            let matched: &Vec<u64> = match self.matched.get(pattern.as_str()) {
                Some(matched) => matched,
                None => {
                    let matched = self.search(pattern, work)?;
                    self.matched.entry(pattern).or_insert(matched)
                }
            };
            work.spend(1 + matched.len() / 16)?;
            for (all, some) in found.iter_mut().zip(matched) {
                *all |= some;
            }
        }
        Ok(())
    }

    fn search(&self, pattern: &str, work: &mut Work) -> Result<Vec<u64>, IdentityFileError> {
        let mut matched = Vec::new();
        // No name holds a policy variable, such as the user's own name.
        if pattern.contains('$') {
            return Ok(matched);
        }
        let fixed = pattern
            .split(['*', '?'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let cost = cost(pattern);
        let first = self.sorted.partition_point(|(name, _)| *name < fixed);
        for (i, (lower, name)) in self.sorted.iter().enumerate().skip(first) {
            if !lower.starts_with(&fixed) {
                break;
            }
            work.spend(cost.saturating_mul(length(name)))?;
            if wildcard_match_ci(pattern, name) {
                if matched.is_empty() {
                    matched = self.none();
                }
                matched[i / 64] |= 1 << (i % 64);
            }
        }
        Ok(matched)
    }
}

/// What every AWS file says, by identity.
pub(super) struct World<'a> {
    known: BTreeSet<&'a str>,
    /// What the identities with a policy have; one without is not in it.
    policies: BTreeMap<&'a str, Vec<Policy<'a>>>,
    /// The trust policies by role, and what each costs to ask.
    trusts: BTreeMap<&'a str, (&'a Trust, usize)>,
    groups: BTreeMap<&'a str, BTreeSet<&'a str>>,
    boundaries: BTreeMap<&'a str, Policy<'a>>,
    /// The policies a file names and none holds.
    missing: BTreeSet<&'a str>,
    /// The groups, by account and name, a file puts a user in and none holds.
    missing_groups: BTreeSet<(&'a str, String)>,
}

/// What holds for one identity.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Held<'a> {
    /// Its own statements and its groups'.
    statements: Vec<&'a Statement>,
    boundary: Option<Vec<&'a Statement>>,
    user: bool,
}

/// Who rights are looked at for: an identity, or what several of them share.
struct Holder<'a> {
    from: End,
    who: &'a str,
    account: &'a str,
    kind: Kind,
    /// What it costs to ask what it may do with one name.
    weight: usize,
    /// It is an admin with no doubt of its own, so it reaches all of its account as surely
    /// through that.
    admin: bool,
}

impl Holder<'_> {
    fn reaches_as_admin(&self, target: &str) -> bool {
        self.admin && account_of(target) == self.account && !of_a_service(target)
    }
}

/// An identity, what holds for it, and what stands between it and every right in its account;
/// none when it cannot get there.
type Asked<'a> = (Holder<'a>, Held<'a>, Option<Vec<Doubt>>);

/// Rights under the same limits, a boundary or a Deny, that several identities have: they are
/// worked out once, and each of those identities leads to them.
struct Shared<'a> {
    first: &'a str,
    holders: usize,
    weight: usize,
}

/// The account, the kind of identity, whether the rights come from groups, and the rights.
type Limited<'a> = (&'a str, Kind, bool, Held<'a>);

impl Shared<'_> {
    fn end(&self, of_groups: bool) -> End {
        let name = self.first.rsplit('/').next().unwrap_or(self.first);
        let (id, from) = if of_groups {
            ("aws:limited-groups", " through groups")
        } else {
            ("aws:limited", "")
        };
        End::new(
            format!("{id}:{}", self.first),
            AssetKind::IdentityPrincipal,
            format!(
                "AWS rights that {name} and {} more have{from}",
                self.holders - 1
            ),
        )
    }
}

impl Held<'_> {
    /// Whether a boundary or a Deny without a condition takes rights away.
    fn is_limited(&self) -> bool {
        self.boundary.is_some() || self.statements.iter().any(|s| !s.allow && !s.conditional)
    }

    fn says(&self, action: &str, resource: &str) -> Verdict {
        let own = verdict(&self.statements, action, resource);
        let Some(boundary) = &self.boundary else {
            return own;
        };
        match (own, verdict(boundary, action, resource)) {
            (Verdict::Denied, _) | (_, Verdict::Denied) => Verdict::Denied,
            (Verdict::Allowed { conditional }, Verdict::Allowed { conditional: more }) => {
                Verdict::Allowed {
                    conditional: conditional || more,
                }
            }
            (Verdict::Silent, Verdict::Allowed { .. }) => Verdict::Silent,
            // What a role itself names a user for, the user's boundary does not stop.
            (Verdict::Silent, Verdict::Silent) if self.user => Verdict::Silent,
            (_, Verdict::Silent) => Verdict::Denied,
        }
    }

    /// The resources its statements or its boundary name for `action`.
    fn targets(&self, action: &str) -> BTreeSet<&str> {
        self.statements
            .iter()
            .chain(self.boundary.iter().flatten())
            .filter(|s| s.allow && s.actions.iter().any(|a| a == action))
            .flat_map(|s| s.targets())
            .collect()
    }

    /// What stands between it and every right in its account once it may do `action`, which
    /// gives it any policy. A boundary holds whatever policy it has: it gets past that only
    /// through another identity, which the boundary has to let it change.
    fn admin_by(&self, action: &str, doubts: &[Doubt], conditional: bool) -> Option<Vec<Doubt>> {
        let Some(boundary) = &self.boundary else {
            return Some(with(doubts, conditional));
        };
        let changes_others = matches!(verdict(boundary, action, "*"), Verdict::Allowed { .. });
        changes_others.then(|| with(&[doubts, &[Doubt::Boundary]].concat(), conditional))
    }
}

impl<'a> World<'a> {
    /// `files` with the newest last; `named` are roles other files name.
    pub(super) fn new(files: &[&'a Facts], named: impl Iterator<Item = &'a str>) -> Self {
        let mut world = Self {
            known: named.filter(|arn| identity(arn).is_some()).collect(),
            policies: BTreeMap::new(),
            trusts: BTreeMap::new(),
            groups: BTreeMap::new(),
            boundaries: BTreeMap::new(),
            missing: BTreeSet::new(),
            missing_groups: BTreeSet::new(),
        };
        let groups: BTreeMap<(&str, String), &str> = files
            .iter()
            .flat_map(|f| &f.identities)
            .filter_map(|arn| match identity(arn)? {
                (account, Kind::Group) => {
                    Some((group_key(account, arn.rsplit('/').next()?), arn.as_str()))
                }
                _ => None,
            })
            .collect();
        let policies: BTreeMap<&str, Policy<'_>> = files
            .iter()
            .flat_map(|f| &f.policies)
            .map(|(arn, statements)| (arn.as_str(), Policy::new(statements)))
            .collect();
        let mut told: BTreeSet<&str> = BTreeSet::new();
        for facts in files {
            world
                .known
                .extend(facts.identities.iter().map(String::as_str));
            for (who, statements) in &facts.statements {
                world.allow(who, Policy::new(statements));
                world.name(statements);
            }
            for (who, arn) in &facts.attached {
                match policies.get(arn.as_str()) {
                    Some(policy) => {
                        world.allow(who, *policy);
                        // Many may have the same one.
                        if told.insert(arn) {
                            world.name(policy.statements);
                        }
                    }
                    None => {
                        world.missing.insert(arn);
                    }
                }
            }
            for trust in &facts.trusts {
                world.trusts.insert(&trust.role, (trust, trust.weight()));
                world.known.extend(
                    trust
                        .statements
                        .iter()
                        .flat_map(|s| &s.principals)
                        .map(String::as_str)
                        .filter(|p| identity(p).is_some()),
                );
            }
            for (who, arn) in &facts.boundaries {
                if let Some(boundary) = policies.get(arn.as_str()) {
                    world.boundaries.insert(who, *boundary);
                } else {
                    world.boundaries.remove(who.as_str());
                    world.missing.insert(arn);
                }
            }
            for (user, group) in &facts.members {
                let key = group_key(account_of(user), group);
                if let Some(arn) = groups.get(&key) {
                    world.groups.entry(user).or_default().insert(arn);
                } else {
                    world.missing_groups.insert(key);
                }
            }
        }
        world
    }

    fn allow(&mut self, who: &'a str, policy: Policy<'a>) {
        if !policy.statements.is_empty() {
            self.policies.entry(who).or_default().push(policy);
        }
    }

    /// Takes in the identities `statements` name.
    fn name(&mut self, statements: &'a [Statement]) {
        self.known.extend(
            statements
                .iter()
                .filter(|s| s.allow)
                .flat_map(|s| &s.resources)
                .map(String::as_str)
                .filter(|r| identity(r).is_some()),
        );
    }

    pub(super) fn end(arn: &str) -> End {
        End::new(format!("aws:iam:{arn}"), AssetKind::IdentityPrincipal, arn)
    }

    /// What stands between the Kubernetes account `user` and `role`; none when the role's trust
    /// policy does not let it in at all.
    pub(super) fn web_identity(&self, role: &str, user: &str) -> Option<Doubt> {
        let Some((trust, _)) = self.trusts.get(role) else {
            return Some(Doubt::Trust);
        };
        trust
            .statements
            .iter()
            .any(|s| {
                s.allow
                    && s.web
                    && s.provider
                    && s.subjects.as_ref().is_none_or(|of| matches_any(of, user))
            })
            .then_some(Doubt::Condition)
    }

    /// What it costs to ask whether `user` may be `role`.
    pub(super) fn web_identity_cost(&self, role: &str, user: &str) -> usize {
        self.trusts
            .get(role)
            .map_or(1, |(_, weight)| weight.saturating_mul(1 + user.len() / 64))
    }

    /// The policies that hold for `who`: its own and its groups'.
    fn policies_of<'b>(&'b self, who: &'b str) -> impl Iterator<Item = &'b Policy<'a>> {
        let groups = self.groups.get(who).into_iter().flatten().copied();
        std::iter::once(who)
            .chain(groups)
            .filter_map(move |of| self.policies.get(of))
            .flatten()
    }

    fn held_by(&self, who: &str) -> Held<'a> {
        Held {
            statements: self.policies_of(who).flat_map(|p| p.statements).collect(),
            boundary: self
                .boundaries
                .get(who)
                .map(|p| p.statements.iter().collect()),
            user: identity(who).is_some_and(|(_, kind)| kind == Kind::User),
        }
    }

    pub(super) fn missing_policies(&self) -> usize {
        self.missing.len()
    }

    pub(super) fn missing_groups(&self) -> usize {
        self.missing_groups.len()
    }

    pub(super) fn join(&self, links: &mut Links, work: &mut Work) -> Result<(), IdentityFileError> {
        let mut admins: BTreeSet<&str> = BTreeSet::new();
        let secrets = self.exact_secrets();
        let things = self.known.len() + secrets.len();
        if things > MAX_IDENTITY_NODES {
            return Err(IdentityFileError::TooMany);
        }
        let mut names = Names::new(&self.known, secrets);
        let named_by = self.named_by();
        let denied = self.denied_by_name(&mut names, work)?;
        let shared = self.join_shared(&denied, &mut names, links, work)?;
        for &who in &self.known {
            links.node(&Self::end(who));
            let Some((holder, held, admin_doubts)) = self.holder(who, work)? else {
                continue;
            };
            if let Some(doubts) = admin_doubts {
                admins.insert(holder.account);
                links.add(
                    &holder.from,
                    &admin(holder.account),
                    "aws_iam_admin",
                    &doubts,
                );
            }
            for &target in named_by.get(who).into_iter().flatten() {
                self.reach(&holder, &held, target, links, work)?;
            }
            // A role may let a group's other users in and not this one: its rights are its own.
            if denied.contains(who) {
                self.give(&holder, &held, &mut names, links, work)?;
            } else if !held.is_limited() {
                let own = self.join_to_groups(who, &held, links);
                self.give(
                    &holder,
                    own.as_ref().unwrap_or(&held),
                    &mut names,
                    links,
                    work,
                )?;
            } else if holder.admin || holder.kind == Kind::Group {
                self.give(&holder, &held, &mut names, links, work)?;
            } else {
                work.spend(holder.weight.saturating_mul(4))?;
                for (of_groups, part) in self.parts(who, &held) {
                    let limited = (holder.account, holder.kind, of_groups, part);
                    if let Some(shared) = shared.get(&limited) {
                        let to = shared.end(of_groups);
                        // Rights that lead nowhere are not in the graph.
                        if links.has(&to) {
                            links.add(&holder.from, &to, "aws_has_rights", &[]);
                        }
                    } else {
                        self.give(&holder, &limited.3, &mut names, links, work)?;
                    }
                }
            }
        }
        for account in admins {
            work.spend(things)?;
            let from = admin(account);
            for &who in &self.known {
                if account_of(who) == account && !of_a_service(who) {
                    links.add(&from, &Self::end(who), "aws_admin_includes", &[]);
                }
            }
            for secret in names.secrets.iter().filter(|s| account_of(s) == account) {
                links.add(
                    &from,
                    &guarded(secret, READ_SECRET),
                    "aws_admin_includes",
                    &[],
                );
            }
            let all = all_guarded(account, "*", READ_SECRET);
            if links.has(&all) {
                links.add(&from, &all, "aws_admin_includes", &[]);
            }
        }
        Ok(())
    }

    /// The roles whose trust policy names an identity, by that identity.
    fn named_by(&self) -> BTreeMap<&'a str, BTreeSet<&'a str>> {
        let mut named: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (role, (trust, _)) in &self.trusts {
            for statement in trust.statements.iter().filter(|s| s.allow && s.assume) {
                for who in &statement.principals {
                    named.entry(who).or_default().insert(role);
                }
            }
        }
        named
    }

    /// The identities a role's trust policy denies by name. A group's links do not know of it.
    fn denied_by_name(
        &self,
        names: &mut Names<'a>,
        work: &mut Work,
    ) -> Result<BTreeSet<&'a str>, IdentityFileError> {
        let mut found = names.none();
        let denies = self
            .trusts
            .values()
            .flat_map(|(trust, _)| &trust.statements)
            .filter(|s| !s.allow && s.assume);
        // `*` is everyone, the groups too.
        for who in denies.flat_map(|s| &s.principals).filter(|p| *p != "*") {
            names.cover(std::slice::from_ref(who), &mut found, work)?;
        }
        Ok(names.of(&found).collect())
    }

    /// `who` and what holds for it, with what stands between it and every right in its account
    /// if it can get there.
    fn holder(
        &self,
        who: &'a str,
        work: &mut Work,
    ) -> Result<Option<Asked<'a>>, IdentityFileError> {
        let Some((account, kind)) = identity(who) else {
            return Ok(None);
        };
        let weight = self
            .policies_of(who)
            .chain(self.boundaries.get(who))
            .fold(0usize, |sum, p| sum.saturating_add(p.weight));
        work.spend(weight)?;
        let held = self.held_by(who);
        let groups = self.groups.get(who).map_or(0, BTreeSet::len);
        let versions = held.targets(NEW_VERSION).len();
        work.spend(weight.saturating_mul(2 + 2 * groups + versions))?;
        let doubts = self.becomes_admin(who, kind, &held);
        let holder = Holder {
            from: Self::end(who),
            who,
            account,
            kind,
            weight,
            // Only what other policies may deny.
            admin: doubts.as_ref().is_some_and(|d| d.len() == 1),
        };
        Ok(Some((holder, held, doubts)))
    }

    /// Finds the rights under limits that several identities have, and links each to what it
    /// leads to.
    fn join_shared(
        &self,
        denied: &BTreeSet<&str>,
        names: &mut Names<'a>,
        links: &mut Links,
        work: &mut Work,
    ) -> Result<HashMap<Limited<'a>, Shared<'a>>, IdentityFileError> {
        let mut shared: HashMap<Limited<'_>, Shared<'_>> = HashMap::new();
        for &who in self.known.iter().filter(|who| !denied.contains(*who)) {
            let Some((holder, held, _)) = self.holder(who, work)? else {
                continue;
            };
            if holder.admin || holder.kind == Kind::Group || !held.is_limited() {
                continue;
            }
            work.spend(holder.weight.saturating_mul(4))?;
            for (of_groups, part) in self.parts(who, &held) {
                shared
                    .entry((holder.account, holder.kind, of_groups, part))
                    .or_insert(Shared {
                        first: who,
                        holders: 0,
                        weight: holder.weight,
                    })
                    .holders += 1;
            }
        }
        shared.retain(|_, s| s.holders > 1);
        for ((account, kind, of_groups, held), rights) in &shared {
            // No one of them: a role that names one lets the others in no more for it.
            let who = rights
                .first
                .rfind(':')
                .map_or("", |at| &rights.first[..=at]);
            let holder = Holder {
                from: rights.end(*of_groups),
                who,
                account,
                kind: *kind,
                weight: rights.weight,
                admin: false,
            };
            self.give(&holder, held, names, links, work)?;
        }
        Ok(shared)
    }

    /// What holds for `who` in parts, so that each may be one that others have too: what its
    /// groups allow, and what its own policies do. Its limits hold for both.
    fn parts(&self, who: &str, held: &Held<'a>) -> impl Iterator<Item = (bool, Held<'a>)> {
        let groups = self.groups.get(who).into_iter().flatten().copied();
        [
            (true, self.part(groups, held)),
            (false, self.part(std::iter::once(who), held)),
        ]
        .into_iter()
        .filter(|(_, part)| part.statements.iter().any(|s| s.allow))
    }

    /// What `held` comes to with only what the policies of `of` allow.
    fn part<'b>(&self, of: impl Iterator<Item = &'b str>, held: &Held<'a>) -> Held<'a> {
        let mut statements: Vec<&Statement> = of
            .filter_map(|who| self.policies.get(who))
            .flatten()
            .flat_map(|p| p.statements)
            .filter(|s| s.allow)
            .chain(held.statements.iter().copied().filter(|s| !s.allow))
            .collect();
        // The same policies attached in another order are the same rights.
        statements.sort_unstable();
        statements.dedup();
        Held {
            statements,
            boundary: held.boundary.clone(),
            user: held.user,
        }
    }

    /// Links a user with no limits to the groups it is in, whose rights each group's own links
    /// show, and returns what holds for the user besides them; none when it is in no group.
    fn join_to_groups(&self, who: &str, held: &Held<'a>, links: &mut Links) -> Option<Held<'a>> {
        let groups = self.groups.get(who)?;
        // Only a Deny with a condition is left.
        let doubts: &[Doubt] = if held.statements.iter().any(|s| !s.allow) {
            &[Doubt::Condition]
        } else {
            &[]
        };
        for group in groups {
            links.add(&Self::end(who), &Self::end(group), "aws_member_of", doubts);
        }
        Some(self.part(std::iter::once(who), held))
    }

    /// Links `holder` to the identities, secrets and keys that what it holds leads to.
    fn give(
        &self,
        holder: &Holder<'_>,
        held: &Held<'a>,
        names: &mut Names<'a>,
        links: &mut Links,
        work: &mut Work,
    ) -> Result<(), IdentityFileError> {
        for target in names.allowed(&held.statements, ACTING, work)? {
            self.reach(holder, held, target, links, work)?;
        }
        for action in [READ_SECRET, DECRYPT] {
            let relation = format!("aws_{}", action.replace(':', "_"));
            let exact = if action == READ_SECRET {
                let mut found = names.allowed(&held.statements, &[action], work)?;
                found.retain(|s| names.secrets.contains(s) && !holder.reaches_as_admin(s));
                found
            } else {
                Vec::new()
            };
            for pattern in held.targets(action).into_iter().chain(exact) {
                work.spend(holder.weight.saturating_mul(length(pattern)))?;
                let Verdict::Allowed { conditional } = held.says(action, pattern) else {
                    continue;
                };
                let to = if pattern.contains(['*', '?', '$']) {
                    all_guarded(holder.account, pattern, action)
                } else {
                    guarded(pattern, action)
                };
                links.add(&holder.from, &to, &relation, &with(&[], conditional));
            }
        }
        if links.full() {
            return Err(IdentityFileError::TooMany);
        }
        Ok(())
    }

    /// Links `holder` to `target` by each right that lets it act as that identity.
    fn reach(
        &self,
        holder: &Holder<'_>,
        held: &Held<'_>,
        target: &str,
        links: &mut Links,
        work: &mut Work,
    ) -> Result<(), IdentityFileError> {
        let Some((home, what)) = identity(target) else {
            return Ok(());
        };
        if target == holder.who || holder.reaches_as_admin(target) {
            return Ok(());
        }
        let trust = self.trusts.get(target).map_or(0, |(_, weight)| *weight);
        let once = holder.weight.saturating_mul(4).saturating_add(trust);
        work.spend(once.saturating_mul(length(target).max(length(holder.who))))?;
        if links.full() {
            return Err(IdentityFileError::TooMany);
        }
        let to = Self::end(target);
        let same_account = holder.account == home;
        if what == Kind::Role
            && let Some(doubts) = self.assumes(holder.who, same_account, held, target)
        {
            links.add(&holder.from, &to, "aws_sts_assumerole", &doubts);
        }
        if !same_account || held.statements.is_empty() {
            return Ok(());
        }
        let rights: &[(&str, &[Doubt])] = match what {
            Kind::Role => &[
                ("iam:updateassumerolepolicy", &[]),
                ("iam:passrole", &[Doubt::PassRole]),
            ],
            Kind::User => &[
                ("iam:createaccesskey", &[]),
                ("iam:createloginprofile", &[Doubt::Setup]),
                ("iam:updateloginprofile", &[Doubt::Setup]),
            ],
            // What a group may do, its users do.
            Kind::Group if holder.kind != Kind::Role => &[("iam:addusertogroup", &[])],
            Kind::Group => &[],
        };
        for (action, doubts) in rights {
            if let Verdict::Allowed { conditional } = held.says(action, target) {
                let relation = format!("aws_{}", action.replace(':', "_"));
                links.add(&holder.from, &to, &relation, &with(doubts, conditional));
            }
        }
        Ok(())
    }

    fn assumes(
        &self,
        who: &str,
        same_account: bool,
        held: &Held<'_>,
        role: &str,
    ) -> Option<Vec<Doubt>> {
        let own = held.says(ASSUME, role);
        let Some((trust, _)) = self.trusts.get(role) else {
            return match own {
                Verdict::Allowed { conditional } => Some(with(&[Doubt::Trust], conditional)),
                Verdict::Denied | Verdict::Silent => None,
            };
        };
        match (trust.lets(who), own) {
            (Lets::Named { conditional }, Verdict::Silent) if same_account => {
                Some(with(&[], conditional))
            }
            (
                Lets::Named { conditional } | Lets::Account { conditional },
                Verdict::Allowed { conditional: own },
            ) => Some(with(&[], conditional || own)),
            _ => None,
        }
    }

    /// What stands between `who` and every right in its account; none when it cannot get there.
    fn becomes_admin(&self, who: &str, kind: Kind, held: &Held<'_>) -> Option<Vec<Doubt>> {
        let own: &[&str] = match kind {
            Kind::User => &["iam:attachuserpolicy", "iam:putuserpolicy"],
            Kind::Role => &["iam:attachrolepolicy", "iam:putrolepolicy"],
            Kind::Group => &[],
        };
        let groups: Vec<&str> = if kind == Kind::Group {
            vec![who]
        } else {
            self.groups
                .get(who)
                .into_iter()
                .flatten()
                .copied()
                .collect()
        };
        let grants = own
            .iter()
            .map(|action| (*action, who))
            .chain(groups.iter().flat_map(|group| {
                ["iam:attachgrouppolicy", "iam:putgrouppolicy"].map(|action| (action, *group))
            }))
            .filter_map(|(action, target)| match held.says(action, target) {
                Verdict::Allowed { conditional } => held.admin_by(action, &[], conditional),
                Verdict::Denied | Verdict::Silent => None,
            });
        // A new version of a policy it has itself; which ones those are, not every file says.
        let rewrites = held.targets(NEW_VERSION).into_iter().filter_map(|policy| {
            match held.says(NEW_VERSION, policy) {
                Verdict::Allowed { conditional } => {
                    held.admin_by(NEW_VERSION, &[Doubt::Setup], conditional)
                }
                Verdict::Denied | Verdict::Silent => None,
            }
        });
        grants.chain(rewrites).min_by_key(Vec::len)
    }

    /// The secrets policies and boundaries name one by one.
    fn exact_secrets(&self) -> BTreeSet<&'a str> {
        self.policies
            .values()
            .flatten()
            .chain(self.boundaries.values())
            .flat_map(|p| p.statements)
            .filter(|s| s.allow)
            .flat_map(|s| &s.resources)
            .map(String::as_str)
            .filter(|r| r.contains(":secretsmanager:") && !r.contains(['*', '?', '$']))
            .collect()
    }
}

/// `doubts`, and that other policies may deny it, which no file can rule out.
fn with(doubts: &[Doubt], conditional: bool) -> Vec<Doubt> {
    let mut all = doubts.to_vec();
    if conditional {
        all.push(Doubt::Condition);
    }
    all.push(Doubt::OtherPolicies);
    all
}

fn admin(account: &str) -> End {
    End::new(
        format!("aws:admin:{account}"),
        AssetKind::IdentityPrincipal,
        format!("AWS admin ({account})"),
    )
}

/// One secret or key, by its ARN.
fn guarded(arn: &str, action: &str) -> End {
    let kind = if action == READ_SECRET {
        AssetKind::ExposedSecret
    } else {
        AssetKind::CloudResource
    };
    End::new(format!("aws:resource:{arn}"), kind, arn)
}

/// The secrets or keys of `account` that `pattern` covers.
fn all_guarded(account: &str, pattern: &str, action: &str) -> End {
    let (what, kind, title) = if action == READ_SECRET {
        ("secrets", AssetKind::ExposedSecret, "AWS secrets")
    } else {
        ("keys", AssetKind::CloudResource, "AWS keys")
    };
    End::new(
        format!("aws:{what}:{account}:{pattern}"),
        kind,
        format!("{title} {pattern} ({account})"),
    )
}

impl Statement {
    fn covers(&self, resource: &str) -> bool {
        if !self.resources.is_empty() {
            matches_any(&self.resources, resource)
        } else {
            !matches_any(&self.not_resources, resource)
        }
    }

    /// The resources it names; all of them when it names none.
    fn targets(&self) -> impl Iterator<Item = &str> {
        let all = self.resources.is_empty().then_some("*");
        self.resources.iter().map(String::as_str).chain(all)
    }
}

/// What `held` says of `action` on `resource`: a Deny counts over every Allow, and one that
/// holds only under a condition leaves the way open under another.
fn verdict(held: &[&Statement], action: &str, resource: &str) -> Verdict {
    let (mut allowed, mut free, mut doubtful) = (false, false, false);
    for statement in held {
        if !statement.actions.iter().any(|a| a == action) || !statement.covers(resource) {
            continue;
        }
        match (statement.allow, statement.conditional) {
            (false, false) => return Verdict::Denied,
            (false, true) => doubtful = true,
            (true, conditional) => {
                allowed = true;
                free |= !conditional;
            }
        }
    }
    if allowed {
        Verdict::Allowed {
            conditional: doubtful || !free,
        }
    } else {
        Verdict::Silent
    }
}

impl Trust {
    /// What it costs to ask it about one name.
    fn weight(&self) -> usize {
        self.statements
            .iter()
            .map(|s| weight(s.subjects.iter().flatten().chain(&s.principals)).saturating_add(1))
            .fold(0, usize::saturating_add)
    }

    fn lets(&self, who: &str) -> Lets {
        let account = account_of(who);
        let (mut named, mut whole, mut doubtful) = (None, None, false);
        for s in self.statements.iter().filter(|s| s.assume) {
            // Only a Deny is read with a `*` in a name: an Allow with one lets nobody in.
            let by_name = s
                .principals
                .iter()
                .any(|p| p == who || (!s.allow && p != "*" && wildcard_match_ci(p, who)));
            let by_account = s.principals.iter().any(|p| {
                p == "*" || p == account || (p.ends_with(":root") && account_of(p) == account)
            });
            if !s.allow {
                match (by_name || by_account, s.all_but || s.conditional) {
                    (true, false) => return Lets::No,
                    (false, false) => {}
                    _ => doubtful = true,
                }
                continue;
            }
            for (found, holds) in [(&mut named, by_name), (&mut whole, by_account)] {
                if holds {
                    *found = Some(s.conditional && found.unwrap_or(true));
                }
            }
        }
        match (named, whole) {
            (Some(conditional), _) => Lets::Named {
                conditional: conditional || doubtful,
            },
            (None, Some(conditional)) => Lets::Account {
                conditional: conditional || doubtful,
            },
            (None, None) => Lets::No,
        }
    }
}
