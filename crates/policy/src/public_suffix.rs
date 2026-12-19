//! Public suffixes an engagement may not wildcard: `*.co.uk` or `*.github.io` would put every
//! unrelated site under that suffix in scope. A bundled subset of the public suffix list: the
//! second-level registries of country codes, and the hosting platforms whose customers share a
//! suffix. Single-label names (`*.com`) are refused by the caller already.

/// Registry-style second levels (`co`, `com`, ...) that, under a two-letter country code, form
/// a public suffix (`co.uk`, `com.au`, `ne.jp`).
const SECOND_LEVELS: &[&str] = &[
    "co", "com", "org", "net", "gov", "edu", "ac", "ne", "or", "go", "gob", "gouv", "mil", "nom",
    "sch", "ltd", "plc", "info", "biz", "id", "web", "in", "gv",
];

/// Suffixes under which unrelated parties host their own sites.
const HOSTING_SUFFIXES: &[&str] = &[
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "amazonaws.com",
    "compute.amazonaws.com",
    "elasticbeanstalk.com",
    "cloudfront.net",
    "s3.amazonaws.com",
    "herokuapp.com",
    "herokudns.com",
    "azurewebsites.net",
    "azureedge.net",
    "cloudapp.net",
    "cloudapp.azure.com",
    "blob.core.windows.net",
    "trafficmanager.net",
    "appspot.com",
    "googleusercontent.com",
    "cloudfunctions.net",
    "run.app",
    "web.app",
    "firebaseapp.com",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "fly.dev",
    "onrender.com",
    "railway.app",
    "repl.co",
    "glitch.me",
    "blogspot.com",
    "wordpress.com",
    "wixsite.com",
    "weebly.com",
    "myshopify.com",
    "squarespace.com",
    "digitaloceanspaces.com",
    "ondigitalocean.app",
    "oraclecloud.com",
    "nip.io",
    "sslip.io",
    "xip.io",
    "ngrok.io",
    "ngrok-free.app",
    "duckdns.org",
    "dyndns.org",
    "no-ip.org",
    "cloudflare.net",
    "fastly.net",
    "akamaihd.net",
    "edgekey.net",
    "azurefd.net",
    "dev.azure.com",
    "visualstudio.com",
    "pythonanywhere.com",
    "surge.sh",
    "bubbleapps.io",
    "webflow.io",
    "carrd.co",
];

/// Whether `suffix` (lower case, no leading dot) is a public suffix: a name many unrelated
/// parties register under.
#[must_use]
pub fn is_public_suffix(suffix: &str) -> bool {
    let suffix = suffix.trim_end_matches('.');
    if !suffix.contains('.') {
        return true;
    }
    if HOSTING_SUFFIXES.contains(&suffix) {
        return true;
    }
    // `<second level>.<cc>`: two labels, the last a two-letter country code.
    let mut labels = suffix.split('.');
    match (labels.next(), labels.next(), labels.next()) {
        (Some(second), Some(tld), None) => tld.len() == 2 && SECOND_LEVELS.contains(&second),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::is_public_suffix;

    #[test]
    fn registries_and_shared_hosting_are_suffixes_and_a_customer_domain_is_not() {
        for s in [
            "com",
            "co.uk",
            "com.au",
            "ne.jp",
            "github.io",
            "amazonaws.com",
            "cloudfront.net",
        ] {
            assert!(is_public_suffix(s), "{s}");
        }
        for s in [
            "acme.com",
            "acme.co.uk",
            "app.github.io",
            "shop.example.org",
        ] {
            assert!(!is_public_suffix(s), "{s}");
        }
    }
}
