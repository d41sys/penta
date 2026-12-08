//! Property tests for dial-time pinning: an address in a private or reserved range is never
//! dialled, however it is embedded or spelled, and redirects stay on http(s), within the hop
//! cap, and never loop. Every case uses IP literals, so nothing is sent to a DNS server.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use penta_policy::{ActionRisk, DnsPinError, PinnedResolver, ScopePolicy};
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use url::Url;

/// An IPv4 address inside one of the ranges a scanner must never be steered into.
fn reserved_v4() -> impl Strategy<Value = Ipv4Addr> {
    let networks: Vec<(u32, u32)> = vec![
        (0x0000_0000, 8),  // 0.0.0.0/8 "this network"
        (0x0A00_0000, 8),  // 10.0.0.0/8 private
        (0x6440_0000, 10), // 100.64.0.0/10 carrier-grade NAT
        (0x7F00_0000, 8),  // 127.0.0.0/8 loopback
        (0xA9FE_0000, 16), // 169.254.0.0/16 link-local, cloud metadata
        (0xAC10_0000, 12), // 172.16.0.0/12 private
        (0xC000_0000, 24), // 192.0.0.0/24 IETF protocol assignments
        (0xC000_0200, 24), // 192.0.2.0/24 documentation
        (0xC0A8_0000, 16), // 192.168.0.0/16 private
        (0xC612_0000, 15), // 198.18.0.0/15 benchmarking
        (0xC633_6400, 24), // 198.51.100.0/24 documentation
        (0xCB00_7100, 24), // 203.0.113.0/24 documentation
        (0xE000_0000, 4),  // 224.0.0.0/4 multicast
        (0xF000_0000, 4),  // 240.0.0.0/4 reserved, broadcast
    ];
    (prop::sample::select(networks), any::<u32>())
        .prop_map(|((network, prefix), bits)| Ipv4Addr::from(network | (bits >> prefix)))
}

fn any_v4() -> impl Strategy<Value = Ipv4Addr> {
    prop_oneof![reserved_v4(), any::<u32>().prop_map(Ipv4Addr::from)]
}

/// `v4` itself and every IPv6 address that routes to it: IPv4-mapped, NAT64, 6to4 and the
/// deprecated IPv4-compatible form.
fn embeddings(v4: Ipv4Addr) -> [IpAddr; 5] {
    let [a, b, c, d] = v4.octets();
    let hi = u16::from(a) << 8 | u16::from(b);
    let lo = u16::from(c) << 8 | u16::from(d);
    [
        IpAddr::V4(v4),
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, hi, lo)),
        IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, hi, lo)),
        IpAddr::V6(Ipv6Addr::new(0x2002, hi, lo, 0, 0, 0, 0, 0)),
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo)),
    ]
}

/// The WHATWG-accepted numeric spellings of an IPv4 host that are not dotted decimal.
fn numeric_spelling(v4: Ipv4Addr, style: u8) -> String {
    let [a, b, c, d] = v4.octets();
    let number = u32::from(v4);
    match style {
        0 => number.to_string(),
        1 => format!("0x{number:x}"),
        2 => format!("0x{a:x}.0x{b:x}.0x{c:x}.0x{d:x}"),
        _ => format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}"),
    }
}

fn any_risk() -> impl Strategy<Value = ActionRisk> {
    prop::sample::select(vec![
        ActionRisk::Passive,
        ActionRisk::Active,
        ActionRisk::Intrusive,
    ])
}

fn block_on<F: Future>(future: F) -> Result<F::Output, TestCaseError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    Ok(runtime.block_on(future))
}

proptest! {
    #[test]
    fn reserved_address_is_refused_in_every_ipv6_embedding(
        v4 in reserved_v4(),
        allow in prop::collection::vec("[a-z]{1,8}\\.test", 0..3),
    ) {
        let policy = ScopePolicy::new(allow, vec![], false);
        for ip in embeddings(v4) {
            prop_assert!(!policy.is_dial_ip_allowed(ip), "{ip} (from {v4}) may be dialled");
        }
    }

    #[test]
    fn ipv6_embedding_never_changes_the_verdict_on_an_ipv4_address(
        v4 in any_v4(),
        loopback_lab in any::<bool>(),
    ) {
        let policy = ScopePolicy::new(vec![], vec![], loopback_lab);
        let [plain, mapped, nat64, six_to_four, compatible] = embeddings(v4);
        let verdict = policy.is_dial_ip_allowed(plain);
        for ip in [mapped, nat64, six_to_four] {
            prop_assert_eq!(policy.is_dial_ip_allowed(ip), verdict, "{} vs {}", ip, v4);
        }
        // `::` and `::1` are the IPv6 unspecified and loopback addresses, not embeddings.
        if u32::from(v4) > 1 {
            prop_assert_eq!(policy.is_dial_ip_allowed(compatible), verdict, "{} vs {}", compatible, v4);
        }
    }

    #[test]
    fn allowlisted_ip_literal_is_pinned_exactly_when_it_may_be_dialled(
        v4 in any_v4(),
        form in 0usize..5,
        bracketed in any::<bool>(),
        port in 1u16..,
        risk in any_risk(),
        loopback_lab in any::<bool>(),
    ) {
        let ip = embeddings(v4)[form];
        let literal = ip.to_string();
        let host = if bracketed && ip.is_ipv6() { format!("[{literal}]") } else { literal.clone() };
        let policy = ScopePolicy::new(vec![literal], vec![], loopback_lab);

        let pinned = block_on(async {
            PinnedResolver::from_system()?.resolve_and_pin(&policy, &host, port, risk).await
        })?;

        if policy.is_dial_ip_allowed(ip) {
            prop_assert_eq!(pinned.ok(), Some(vec![SocketAddr::new(ip, port)]), "{}", host);
        } else {
            prop_assert!(
                matches!(pinned, Err(DnsPinError::ForbiddenIp { .. })),
                "{host} was pinned or misreported: {pinned:?}"
            );
        }
    }

    #[test]
    fn reserved_address_is_refused_in_every_numeric_url_spelling(
        v4 in reserved_v4(),
        style in 0u8..4,
        port in 1u16..,
        risk in any_risk(),
    ) {
        let spelled = numeric_spelling(v4, style);
        let url = format!("http://{spelled}:{port}/");
        // Only spellings the URL parser itself resolves to `v4`; anything else would be a name.
        let parsed_host = Url::parse(&url).ok().and_then(|u| u.host_str().map(str::to_string));
        prop_assume!(parsed_host == Some(v4.to_string()));
        let policy = ScopePolicy::new(vec![v4.to_string(), spelled], vec![], false);

        let pinned = block_on(async {
            PinnedResolver::from_system()?.validate_redirect(&policy, &url, risk).await
        })?;

        prop_assert!(
            matches!(pinned, Err(DnsPinError::ForbiddenIp { .. })),
            "{url} was pinned or misreported: {pinned:?}"
        );
    }

    #[test]
    fn redirect_hops_stay_on_http_within_the_cap_and_never_loop(
        port in 1u16..,
        path in "[a-z0-9/]{0,12}",
        fragments in ("[a-z]{0,4}", "[a-z]{0,4}"),
        hop in 0usize..40,
        max_hops in 0usize..40,
        scheme in prop::sample::select(vec!["ftp", "gopher", "file", "ws", "wss", "dict", "ldap"]),
    ) {
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let target = format!("127.0.0.1:{port}/{path}");
        let within_cap = hop <= max_hops.min(penta_policy::dns_pin::MAX_REDIRECT_HOPS)
            && max_hops != 0;

        let (first, seen_after_first, repeat, other_scheme) = block_on(async {
            let resolver = PinnedResolver::from_system()?;
            let mut visited = HashSet::new();
            let first = resolver
                .validate_redirect_hop(
                    &format!("http://{target}#{}", fragments.0),
                    &policy,
                    ActionRisk::Passive,
                    hop,
                    max_hops,
                    &mut visited,
                )
                .await;
            let seen_after_first = visited.len();
            let repeat = resolver
                .validate_redirect_hop(
                    &format!("http://{target}#{}", fragments.1),
                    &policy,
                    ActionRisk::Passive,
                    hop,
                    max_hops,
                    &mut visited,
                )
                .await;
            let other_scheme = resolver
                .validate_redirect_hop(
                    &format!("{scheme}://{target}"),
                    &policy,
                    ActionRisk::Passive,
                    1,
                    5,
                    &mut HashSet::new(),
                )
                .await;
            Ok::<_, DnsPinError>((first, seen_after_first, repeat, other_scheme))
        })?
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        if within_cap {
            prop_assert!(first.is_ok(), "hop {hop}/{max_hops} refused: {first:?}");
            prop_assert!(
                matches!(repeat, Err(DnsPinError::RedirectLoop { .. })),
                "revisit differing only by fragment not caught: {repeat:?}"
            );
        } else {
            prop_assert!(
                matches!(first, Err(DnsPinError::RedirectLimitExceeded { .. })),
                "hop {hop}/{max_hops} not capped: {first:?}"
            );
            prop_assert_eq!(seen_after_first, 0, "a refused hop was recorded as visited");
        }
        prop_assert!(
            // A URL the parser rejects outright (`file://host:port/`) is refused as out of scope.
            matches!(
                other_scheme,
                Err(DnsPinError::DisallowedScheme { .. } | DnsPinError::ScopeDenied { .. })
            ),
            "{scheme} redirect not refused: {other_scheme:?}"
        );
    }
}
