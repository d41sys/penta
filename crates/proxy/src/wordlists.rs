//! Curated Layer-0 diagnostic wordlists embedded directly in `penta-proxy` (`caido#510`).
//!
//! Layer-0 lists are intentionally lightweight (`< 150 KB` total), high-signal, and
//! deduplicated so operators have immediate zero-download discovery primitives for web paths,
//! API routes, HTTP headers, parameters, subdomains/vhosts, backup/config artifacts, and
//! auth/JWT diagnostics.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

/// Hard ceiling for the combined byte size of all embedded Layer-0 wordlists (150 KiB).
pub const MAX_LAYER0_WORDLIST_BYTES: usize = 150 * 1024;

/// The list content discovery starts with.
pub const STARTER_WORDLIST: &str = "starter";

/// The longest line of a wordlist file that is a name, in bytes; a longer one is passed over.
const MAX_LINE: usize = 4 * 1024;

/// Where a run's names come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WordSource {
    /// A list of this file, by its id.
    Builtin(String),
    Words(Vec<String>),
    /// A file a person picked, one name a line. It is read as the run goes, never whole.
    File(PathBuf),
}

impl Default for WordSource {
    fn default() -> Self {
        Self::Builtin(STARTER_WORDLIST.to_string())
    }
}

/// A wordlist file as it was when a run read it: one that changed has other names at the same
/// places.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileState {
    length: u64,
    modified: Option<SystemTime>,
}

impl WordSource {
    /// The names, from the first. `#` lines and empty ones are no names.
    pub(crate) fn open(&self) -> Result<WordReader, String> {
        let text = |text: Box<dyn BufRead + Send>| WordReader {
            text,
            at_start: true,
        };
        Ok(match self {
            Self::Builtin(id) => {
                let list = get_wordlist(id).ok_or_else(|| format!("no wordlist named {id}"))?;
                text(Box::new(list.raw_payload().as_bytes()))
            }
            Self::Words(words) => text(Box::new(std::io::Cursor::new(
                words.join("\n").into_bytes(),
            ))),
            Self::File(path) => {
                let file = policy::open_picked_file(path).map_err(|e| unreadable(&e))?;
                text(Box::new(BufReader::with_capacity(64 * 1024, file)))
            }
        })
    }

    /// The state of the file the names come from; `None` when they do not come from one.
    pub(crate) fn state(&self) -> Result<Option<FileState>, String> {
        match self {
            Self::File(path) => {
                let file = policy::open_picked_file(path).map_err(|e| unreadable(&e))?;
                let meta = file.metadata().map_err(|e| unreadable(&e))?;
                Ok(Some(FileState {
                    length: meta.len(),
                    modified: meta.modified().ok(),
                }))
            }
            Self::Builtin(_) | Self::Words(_) => Ok(None),
        }
    }
}

pub(crate) fn unreadable(why: &dyn std::fmt::Display) -> String {
    format!("cannot read the wordlist: {why}")
}

/// The names of a [`WordSource`], one at a time, as the bytes of the list: a file may hold
/// names that are not UTF-8.
pub(crate) struct WordReader {
    text: Box<dyn BufRead + Send>,
    at_start: bool,
}

impl WordReader {
    fn line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut line = Vec::new();
        let limit = MAX_LINE as u64 + 1;
        if (&mut self.text).take(limit).read_until(b'\n', &mut line)? == 0 {
            return Ok(None);
        }
        if line.len() > MAX_LINE && !line.ends_with(b"\n") {
            line.clear();
            self.pass_line()?;
        }
        Ok(Some(line))
    }

    /// Reads to the end of the line without keeping it.
    fn pass_line(&mut self) -> std::io::Result<()> {
        loop {
            let held = self.text.fill_buf()?;
            let end = held.iter().position(|&b| b == b'\n');
            let used = end.map_or(held.len(), |at| at + 1);
            self.text.consume(used);
            if end.is_some() || used == 0 {
                return Ok(());
            }
        }
    }
}

impl Iterator for WordReader {
    type Item = std::io::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let line = match self.line() {
                Ok(line) => line?,
                Err(e) => return Some(Err(e)),
            };
            let mut word = line.as_slice();
            if std::mem::take(&mut self.at_start) {
                word = word.strip_prefix(b"\xef\xbb\xbf").unwrap_or(word);
            }
            let word = word.trim_ascii();
            if !word.is_empty() && !word.starts_with(b"#") {
                return Some(Ok(word.to_vec()));
            }
        }
    }
}

/// Functional category for a curated Layer-0 diagnostic wordlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WordlistCategory {
    WebPaths,
    ApiEndpoints,
    Headers,
    Parameters,
    Subdomains,
    BackupAndConfig,
    AuthAndJwt,
}

impl WordlistCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebPaths => "web_paths",
            Self::ApiEndpoints => "api_endpoints",
            Self::Headers => "headers",
            Self::Parameters => "parameters",
            Self::Subdomains => "subdomains",
            Self::BackupAndConfig => "backup_and_config",
            Self::AuthAndJwt => "auth_and_jwt",
        }
    }
}

/// Serializable metadata describing a curated Layer-0 wordlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WordlistMetadata {
    pub id: String,
    pub name: String,
    pub category: WordlistCategory,
    pub description: String,
    pub entry_count: usize,
    pub byte_size: usize,
}

/// An embedded, zero-allocation Layer-0 diagnostic wordlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wordlist {
    id: &'static str,
    name: &'static str,
    category: WordlistCategory,
    description: &'static str,
    payload: &'static str,
}

impl Wordlist {
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    #[must_use]
    pub const fn category(&self) -> WordlistCategory {
        self.category
    }

    #[must_use]
    pub const fn description(&self) -> &'static str {
        self.description
    }

    #[must_use]
    pub const fn raw_payload(&self) -> &'static str {
        self.payload
    }

    #[must_use]
    pub const fn byte_size(&self) -> usize {
        self.payload.len()
    }

    /// Iterate cleanly over all non-empty, non-comment entries in deterministic order.
    pub fn entries(&self) -> impl Iterator<Item = &'static str> {
        self.payload
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
    }

    /// Number of diagnostic entries in this wordlist.
    #[must_use]
    pub fn count(&self) -> usize {
        self.entries().count()
    }

    /// Exact membership check against this wordlist.
    #[must_use]
    pub fn contains(&self, value: &str) -> bool {
        self.entries().any(|entry| entry == value)
    }

    /// Materialize entries as `Vec<String>` (e.g., for `IntruderConfig.payload_lists`).
    #[must_use]
    pub fn to_vec(&self) -> Vec<String> {
        self.entries().map(ToString::to_string).collect()
    }

    /// Export serializable metadata for UI/CLI listing.
    #[must_use]
    pub fn metadata(&self) -> WordlistMetadata {
        WordlistMetadata {
            id: self.id.to_string(),
            name: self.name.to_string(),
            category: self.category,
            description: self.description.to_string(),
            entry_count: self.count(),
            byte_size: self.byte_size(),
        }
    }
}

const WEB_PATHS_PAYLOAD: &str = "\
admin
administrator
admin/login
admin/dashboard
admin/users
admin/settings
admin/config
admin/logs
admin/audit
account
accounts
auth
auth/login
auth/logout
auth/register
auth/forgot
auth/reset
auth/verify
auth/mfa
billing
callback
changelog
checkout
cms
config
console
contact
cron
dashboard
debug
debug/pprof
debug/vars
docs
documentation
download
downloads
error
events
export
faq
feed
files
forgot-password
health
healthz
help
home
import
index.html
info
internal
invite
jobs
livez
login
logout
manage
management
metrics
monitor
monitoring
new
notifications
onboarding
orders
panel
password
payments
phpinfo.php
ping
portal
preferences
pricing
privacy
profile
projects
public
ready
readyz
register
reports
reset-password
robots.txt
search
security
security.txt
server-info
server-status
sessions
settings
setup
signin
signout
signup
sitemap.xml
sso
static
status
support
system
teams
terms
test
tokens
trace
upload
uploads
user
users
version
webhooks
.well-known/apple-app-site-association
.well-known/assetlinks.json
.well-known/change-password
.well-known/jwks.json
.well-known/oauth-authorization-server
.well-known/openid-configuration
.well-known/security.txt
.well-known/webfinger
wp-admin
wp-json
wp-login.php
";

const API_ENDPOINTS_PAYLOAD: &str = "\
actuator
actuator/beans
actuator/caches
actuator/conditions
actuator/configprops
actuator/env
actuator/health
actuator/heapdump
actuator/info
actuator/loggers
actuator/mappings
actuator/metrics
actuator/prometheus
actuator/threaddump
api
api-docs
api/auth
api/auth/login
api/auth/logout
api/auth/refresh
api/auth/token
api/config
api/docs
api/graphql
api/health
api/internal
api/keys
api/me
api/metrics
api/openapi.json
api/schema
api/search
api/sessions
api/settings
api/status
api/swagger.json
api/tokens
api/users
api/v1
api/v1/admin
api/v1/auth
api/v1/auth/login
api/v1/auth/token
api/v1/config
api/v1/files
api/v1/health
api/v1/keys
api/v1/me
api/v1/notifications
api/v1/orders
api/v1/orgs
api/v1/permissions
api/v1/profile
api/v1/projects
api/v1/roles
api/v1/search
api/v1/sessions
api/v1/settings
api/v1/status
api/v1/teams
api/v1/tokens
api/v1/uploads
api/v1/users
api/v1/webhooks
api/v2
api/v2/auth
api/v2/health
api/v2/me
api/v2/search
api/v2/users
api/v3
api/version
api/webhooks
graphiql
graphql
graphql/console
graphql/playground
grpc.reflection.v1alpha.ServerReflection
jwks.json
oauth/authorize
oauth/introspect
oauth/revoke
oauth/token
oauth/userinfo
oauth2/authorize
oauth2/callback
oauth2/token
openapi.json
openapi.yaml
playground
redoc
rest
rpc
schema.graphql
swagger
swagger-resources
swagger-ui
swagger-ui.html
swagger-ui/index.html
swagger.json
swagger.yaml
v1
v1/api-docs
v1/graphql
v2
v2/api-docs
v3/api-docs
ws
wss
";

const HEADERS_PAYLOAD: &str = "\
Accept
Accept-Encoding
Accept-Language
Access-Control-Request-Headers
Access-Control-Request-Method
Authorization
Cache-Control
CF-Connecting-IP
Client-IP
Connection
Content-Encoding
Content-Length
Content-Type
Cookie
DNT
Forwarded
From
Host
Idempotency-Key
If-Match
If-Modified-Since
If-None-Match
Max-Forwards
Origin
Pragma
Proxy-Authorization
Range
Referer
TE
Transfer-Encoding
True-Client-IP
Upgrade
User-Agent
Via
X-Api-Key
X-Api-Version
X-Auth-Token
X-Client-IP
X-Correlation-Id
X-CSRF-Token
X-Custom-IP-Authorization
X-Debug
X-Forwarded-For
X-Forwarded-Host
X-Forwarded-Port
X-Forwarded-Prefix
X-Forwarded-Proto
X-Forwarded-Scheme
X-Forwarded-Server
X-Host
X-HTTP-Method-Override
X-Method-Override
X-Original-Host
X-Original-URL
X-Real-IP
X-Remote-Addr
X-Remote-IP
X-Request-Id
X-Requested-With
X-Rewrite-URL
X-Tenant-Id
X-Trace-Id
X-User-Id
X-XSRF-Token
";

const PARAMETERS_PAYLOAD: &str = "\
access_token
account
account_id
action
admin
api_key
apikey
auth
back
bucket
callback
category
client_id
client_secret
cmd
code
command
config
content
continue
cursor
data
date
debug
dest
destination
dir
domain
download
email
env
expand
fields
file
filename
filter
folder
format
from
grant_type
group
group_id
hash
header
host
id
ids
image
img
include
index
input
invite
ip
item
json
key
lang
limit
link
locale
login
mail
max
member_id
message
method
min
mode
name
next
nonce
offset
order
order_by
org
org_id
origin
out
output
page
page_size
param
pass
password
path
per_page
permission
phone
port
prefix
preview
price
profile
project
project_id
provider
q
query
raw
redirect
redirect_uri
redirect_url
ref
referer
refresh_token
region
rel
report
req
resource
response_type
return
return_to
return_url
role
roles
route
s
scope
search
secret
select
session
session_id
show
sig
signature
site
size
slug
sort
source
src
start
state
status
step
subject
tab
target
team
team_id
template
tenant
tenant_id
term
test
text
theme
timeout
title
to
token
type
uid
uri
url
user
user_id
username
uuid
val
value
ver
version
view
webhook
where
workspace
workspace_id
xml
";

const SUBDOMAINS_PAYLOAD: &str = "\
accounts
admin
analytics
api
api-dev
api-staging
app
apps
artifacts
assets
auth
autodiscover
b2b
backend
backup
beta
billing
blog
build
cdn
chat
ci
cloud
cms
console
corp
crm
dashboard
data
db
demo
dev
developer
developers
dns
docs
download
edge
email
enterprise
erp
events
exchange
files
forum
ftp
gateway
git
gitlab
grafana
graphql
help
home
id
identity
idp
images
img
imap
info
internal
intranet
jenkins
jira
k8s
kibana
lab
labs
ldap
legacy
live
log
login
logs
m
mail
manage
media
metrics
mobile
monitor
mx
my
new
ns1
ns2
oauth
office
old
ops
origin
partner
partners
pay
payments
pop
portal
preview
prod
prometheus
proxy
public
qa
queue
registry
remote
repo
reports
sandbox
s3
search
sec
security
sentry
service
services
shop
signin
smtp
sonar
sso
stage
staging
static
stats
status
storage
store
support
sync
sys
team
test
testing
tools
trace
uat
upload
uploads
vault
video
vpn
web
webhook
webhooks
webmail
wiki
ws
www
www2
";

const BACKUP_AND_CONFIG_PAYLOAD: &str = "\
.bak
.bkp
.cfg
.conf
.config
.copy
.db
.dist
.DS_Store
.env
.env.bak
.env.dev
.env.development
.env.example
.env.local
.env.old
.env.prod
.env.production
.env.sample
.env.staging
.env.test
.git/COMMIT_EDITMSG
.git/config
.git/HEAD
.git/index
.git/logs/HEAD
.gitignore
.htaccess
.htpasswd
.idea/workspace.xml
.inc
.ini
.json
.key
.local
.log
.npmrc
.old
.orig
.pem
.prev
.properties
.pypirc
.save
.sql
.sql.gz
.sqlite
.sqlite3
.svn/entries
.svn/wc.db
.swp
.tar
.tar.gz
.tgz
.tmp
.toml
.txt
.vscode/settings.json
.xml
.yaml
.yml
.zip
application.properties
application.yaml
application.yml
appsettings.Development.json
appsettings.json
backup.sql
backup.tar.gz
backup.zip
Cargo.toml
composer.json
composer.lock
config.inc.php
config.json
config.php
config.toml
config.xml
config.yaml
config.yml
crossdomain.xml
database.sql
database.yml
docker-compose.yml
Dockerfile
dump.sql
Gemfile
go.mod
helm/values.yaml
manifest.json
package-lock.json
package.json
pnpm-lock.yaml
pom.xml
pyproject.toml
requirements.txt
robots.txt
secrets.json
secrets.yaml
secrets.yml
settings.json
settings.py
settings.xml
terraform.tfstate
terraform.tfvars
tsconfig.json
web.config
wp-config.php
wp-config.php.bak
yarn.lock
";

const AUTH_AND_JWT_PAYLOAD: &str = "\
HS256
HS384
HS512
RS256
RS384
RS512
ES256
ES384
ES512
PS256
PS384
PS512
EdDSA
none
Basic
Bearer
Digest
DPoP
Negotiate
Token
alg
aud
auth_time
azp
client_id
crit
csrf_token
cty
email
email_verified
exp
groups
iat
id_token
iss
jku
jti
jwk
kid
nbf
nonce
org_id
permissions
refresh_token
role
roles
scope
scp
session
session_id
sid
sub
tenant
tenant_id
typ
x5c
x5t
x5t#S256
x5u
xsrf_token
.well-known/jwks.json
.well-known/oauth-authorization-server
.well-known/openid-configuration
auth/callback
auth/login
auth/logout
auth/refresh
auth/token
oauth/authorize
oauth/callback
oauth/introspect
oauth/revoke
oauth/token
oauth/userinfo
oidc/callback
oidc/login
oidc/logout
saml/acs
saml/login
saml/logout
saml/metadata
sso/callback
sso/login
";

const STARTER_PAYLOAD: &str = "\
.env
.git/HEAD
.git/config
.svn/entries
.hg/store
.DS_Store
.htaccess
.htpasswd
.well-known/security.txt
.well-known/openid-configuration
admin
administrator
admin.php
adminer.php
api
api/v1
api/v2
api-docs
app
assets
auth
backup
backups
backup.zip
backup.tar.gz
bin
cgi-bin
config
config.json
config.php
config.yml
console
dashboard
data
db
debug
default
dev
docs
download
downloads
dump.sql
env
error_log
export
files
graphql
graphiql
health
healthz
home
images
img
include
includes
index.php
info.php
install
internal
js
lib
log
logs
login
logout
manage
management
metrics
monitor
old
panel
phpinfo.php
phpmyadmin
portal
private
register
reset
robots.txt
server-status
server-info
service
services
settings
setup
signin
signup
sitemap.xml
source
sql
staging
stats
status
storage
swagger
swagger.json
swagger-ui
openapi.json
system
temp
test
tests
tmp
upload
uploads
user
users
v1
v2
vendor
web.config
wp-admin
wp-login.php
wp-content
www
xmlrpc.php
";

const LAYER0_WORDLISTS: &[Wordlist] = &[
    Wordlist {
        id: STARTER_WORDLIST,
        name: "Layer-0 Starter Paths",
        category: WordlistCategory::WebPaths,
        description: "Common application, admin, backup and metadata names to start with.",
        payload: STARTER_PAYLOAD,
    },
    Wordlist {
        id: "web-paths",
        name: "Layer-0 Web & Admin Paths",
        category: WordlistCategory::WebPaths,
        description: "High-signal web application, admin, health, and well-known discovery paths.",
        payload: WEB_PATHS_PAYLOAD,
    },
    Wordlist {
        id: "api-endpoints",
        name: "Layer-0 API & GraphQL Endpoints",
        category: WordlistCategory::ApiEndpoints,
        description: "Common REST, GraphQL, OpenAPI/Swagger, Actuator, OAuth, and RPC routes.",
        payload: API_ENDPOINTS_PAYLOAD,
    },
    Wordlist {
        id: "http-headers",
        name: "Layer-0 HTTP Headers",
        category: WordlistCategory::Headers,
        description: "Common HTTP routing, proxy forwarding, auth, CORS, cache, and debug headers.",
        payload: HEADERS_PAYLOAD,
    },
    Wordlist {
        id: "query-params",
        name: "Layer-0 Query & Body Parameters",
        category: WordlistCategory::Parameters,
        description: "Common identifier, redirect, auth, filter, pagination, and debug parameter names.",
        payload: PARAMETERS_PAYLOAD,
    },
    Wordlist {
        id: "subdomains",
        name: "Layer-0 Subdomains & VHosts",
        category: WordlistCategory::Subdomains,
        description: "Common public, staging, internal, and service subdomain/vhost labels.",
        payload: SUBDOMAINS_PAYLOAD,
    },
    Wordlist {
        id: "backup-config",
        name: "Layer-0 Backup & Config Artifacts",
        category: WordlistCategory::BackupAndConfig,
        description: "Common backup extensions, VCS metadata, manifests, and configuration filenames.",
        payload: BACKUP_AND_CONFIG_PAYLOAD,
    },
    Wordlist {
        id: "auth-jwt",
        name: "Layer-0 Auth, OAuth & JWT Diagnostics",
        category: WordlistCategory::AuthAndJwt,
        description: "Common JWT headers/claims, auth schemes, session tokens, and OAuth/OIDC/SAML paths.",
        payload: AUTH_AND_JWT_PAYLOAD,
    },
];

/// Return all embedded Layer-0 diagnostic wordlists.
#[must_use]
pub const fn all_wordlists() -> &'static [Wordlist] {
    LAYER0_WORDLISTS
}

/// Look up a curated Layer-0 wordlist by its canonical ID (ASCII case-insensitive).
#[must_use]
pub fn get_wordlist(id: &str) -> Option<&'static Wordlist> {
    let needle = id.trim();
    LAYER0_WORDLISTS
        .iter()
        .find(|wl| wl.id.eq_ignore_ascii_case(needle))
}

/// Filter curated Layer-0 wordlists by category.
#[must_use]
pub fn wordlists_by_category(category: WordlistCategory) -> Vec<&'static Wordlist> {
    LAYER0_WORDLISTS
        .iter()
        .filter(|wl| wl.category == category)
        .collect()
}

/// Return serializable metadata for every curated Layer-0 wordlist.
#[must_use]
pub fn list_wordlist_metadata() -> Vec<WordlistMetadata> {
    LAYER0_WORDLISTS.iter().map(Wordlist::metadata).collect()
}

/// Total raw embedded payload size in bytes across all Layer-0 wordlists.
#[must_use]
pub fn total_embedded_bytes() -> usize {
    LAYER0_WORDLISTS.iter().map(Wordlist::byte_size).sum()
}

/// Combine multiple curated Layer-0 wordlists by ID, preserving order while deduplicating entries.
/// Unknown IDs are ignored.
#[must_use]
pub fn deduplicated_entries(ids: &[&str]) -> Vec<&'static str> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for id in ids {
        if let Some(wl) = get_wordlist(id) {
            for entry in wl.entries() {
                if seen.insert(entry) {
                    out.push(entry);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wordlist_file_is_read_line_by_line_as_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("names.txt");
        let mut text = b"\xef\xbb\xbf# a comment\r\nadmin\r\n\r\n  spaced name \n".to_vec();
        text.extend(vec![b'x'; 3 * 1024 * 1024]);
        text.extend_from_slice(b"\ncaf\xe9\nlast");
        std::fs::write(&path, text)?;
        let words = WordSource::File(path.clone())
            .open()?
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            words,
            [
                b"admin".to_vec(),
                b"spaced name".to_vec(),
                b"caf\xe9".to_vec(),
                b"last".to_vec()
            ]
        );
        assert!(WordSource::File(dir.path().into()).open().is_err());
        assert!(WordSource::File(dir.path().join("none")).open().is_err());
        Ok(())
    }

    #[test]
    fn a_huge_wordlist_is_not_loaded_to_give_its_first_names()
    -> Result<(), Box<dyn std::error::Error>> {
        struct Endless(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                for (at, byte) in buf.iter_mut().enumerate() {
                    *byte = if at % 2 == 0 { b'a' } else { b'\n' };
                }
                self.0
                    .fetch_add(buf.len(), std::sync::atomic::Ordering::Relaxed);
                Ok(buf.len())
            }
        }
        let read = std::sync::Arc::default();
        let words = WordReader {
            text: Box::new(BufReader::new(Endless(std::sync::Arc::clone(&read)))),
            at_start: true,
        };
        assert_eq!(words.take(1_000).count(), 1_000);
        assert!(read.load(std::sync::atomic::Ordering::Relaxed) < 64 * 1024);
        Ok(())
    }

    #[test]
    fn embedded_wordlists_stay_strictly_under_150kb_and_deduplicated() {
        let total = total_embedded_bytes();
        assert!(total > 0, "wordlists must not be empty");
        assert!(
            total < MAX_LAYER0_WORDLIST_BYTES,
            "total embedded wordlist bytes ({total}) must be strictly < {MAX_LAYER0_WORDLIST_BYTES}"
        );
        assert!(
            total < 150_000,
            "total embedded wordlist bytes ({total}) must also stay < 150_000 decimal bytes"
        );

        let mut seen_ids = HashSet::new();
        for wl in all_wordlists() {
            assert!(
                seen_ids.insert(wl.id()),
                "duplicate wordlist id {}",
                wl.id()
            );
            let mut seen_entries = HashSet::new();
            let mut count = 0usize;
            for entry in wl.entries() {
                assert!(!entry.is_empty());
                assert_eq!(entry, entry.trim());
                assert!(
                    seen_entries.insert(entry),
                    "duplicate entry '{entry}' in wordlist '{}'",
                    wl.id()
                );
                count += 1;
            }
            assert!(
                count >= 50,
                "wordlist '{}' should have >= 50 entries, got {count}",
                wl.id()
            );
            assert_eq!(wl.count(), count);
        }
    }

    #[test]
    fn lookup_category_and_cross_list_deduplication_work() {
        assert!(get_wordlist("web-paths").is_some());
        assert!(get_wordlist("WEB-PATHS").is_some());
        assert!(get_wordlist("nonexistent").is_none());

        let api_lists = wordlists_by_category(WordlistCategory::ApiEndpoints);
        assert_eq!(api_lists.len(), 1);
        assert_eq!(api_lists[0].id(), "api-endpoints");

        // `.well-known/openid-configuration` appears in both web-paths and auth-jwt; merged list must dedup it.
        let merged = deduplicated_entries(&["web-paths", "auth-jwt", "unknown-id"]);
        let openid_count = merged
            .iter()
            .filter(|&&e| e == ".well-known/openid-configuration")
            .count();
        assert_eq!(openid_count, 1);
    }
}
