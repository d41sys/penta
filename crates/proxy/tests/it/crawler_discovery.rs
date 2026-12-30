use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use policy::{AssessmentIdentity, EgressPacer, NoiseProfile, ScopePolicy};
use proxy::{
    CrawlConfig, CrawlStrategy, Crawler, DiscoveredForm, MAX_CRAWL_REDIRECT_HOPS, SiteMapTree,
    SuiteLogFilter, SuiteLogger, ToolSource, extract_fragment_routes, extract_html_surface,
    extract_js_endpoints,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct RecordedHit {
    method: String,
    path: String,
    user_agent: Option<String>,
}

async fn spawn_http_server<F>(
    handler: F,
) -> Result<(std::net::SocketAddr, oneshot::Sender<()>), std::io::Error>
where
    F: Fn(Request<hyper::body::Incoming>) -> Response<Full<Bytes>> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handler = Arc::new(handler);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let handler = Arc::clone(&handler);
                            async move { Ok::<_, hyper::Error>(handler(req)) }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    Ok((addr, shutdown_tx))
}

fn text_response(
    status: StatusCode,
    content_type: &str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .body(Full::new(body.into()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[tokio::test]
async fn crawls_multi_page_app_with_robots_sitemap_js_fragments_and_blocks_metadata_redirect()
-> TestResult {
    let hits: Arc<Mutex<Vec<RecordedHit>>> = Arc::new(Mutex::new(Vec::new()));
    let server_addr_cell: Arc<Mutex<Option<std::net::SocketAddr>>> = Arc::new(Mutex::new(None));

    let hits_clone = Arc::clone(&hits);
    let addr_cell_clone = Arc::clone(&server_addr_cell);

    let (addr, shutdown_tx) = spawn_http_server(move |req| {
        let method = req.method().as_str().to_string();
        let path = req
            .uri()
            .path_and_query()
            .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
        let user_agent = req
            .headers()
            .get(hyper::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        {
            let mut guard = hits_clone
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push(RecordedHit {
                method,
                path: path.clone(),
                user_agent,
            });
        }

        let origin = addr_cell_clone
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map_or_else(|| "http://127.0.0.1".to_string(), |a| format!("http://{a}"));

        match path.as_str() {
            "/robots.txt" => text_response(
                StatusCode::OK,
                "text/plain",
                format!("User-agent: *\nDisallow: /private-admin\nSitemap: {origin}/sitemap.xml\n"),
            ),
            "/sitemap.xml" => text_response(
                StatusCode::OK,
                "application/xml",
                format!(
                    concat!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                        "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">",
                        "<url><loc>{origin}/catalog/item-1</loc></url>",
                        "<url><loc>https://out-of-scope-sitemap.example/secret</loc></url>",
                        "</urlset>"
                    ),
                    origin = origin
                ),
            ),
            "/" => text_response(
                StatusCode::OK,
                "text/html; charset=utf-8",
                concat!(
                    "<!doctype html><html><head><script src=\"/app.js\"></script></head><body>",
                    "<a href=\"/about\">About</a>",
                    "<a href=\"#/settings/keys\">Keys</a>",
                    "<form action=\"/login\" method=\"post\">",
                    "<input type=\"email\" name=\"email\">",
                    "<input type=\"hidden\" name=\"csrf_token\" value=\"abc123\">",
                    "</form>",
                    "<a href=\"https://out-of-scope.example/leak\">External</a>",
                    "<a href=\"/private-admin\">Private Admin</a>",
                    "<a href=\"/redir-metadata\">Metadata Redirect</a>",
                    "<a href=\"/redir-admin\">Robots Redirect</a>",
                    "</body></html>"
                ),
            ),
            "/about" => text_response(
                StatusCode::OK,
                "text/html",
                concat!(
                    "<html><body>",
                    "<iframe src=\"/embed/help\"></iframe>",
                    "<script>router.push(\"#/help/shortcuts\"); const gql = \"/graphql\";</script>",
                    "</body></html>"
                ),
            ),
            "/embed/help" => text_response(
                StatusCode::OK,
                "text/html",
                "<html><body>Help panel</body></html>",
            ),
            "/catalog/item-1" => text_response(
                StatusCode::OK,
                "text/html",
                "<html><body>Catalog Item 1</body></html>",
            ),
            "/app.js" => text_response(
                StatusCode::OK,
                "application/javascript",
                "export async function loadOrders() { return fetch(\"/api/v1/orders\"); }\n",
            ),
            "/redir-metadata" => Response::builder()
                .status(StatusCode::FOUND)
                .header("Location", "http://169.254.169.254/latest/meta-data")
                .body(Full::new(Bytes::from_static(b"redirecting")))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
            "/redir-admin" => Response::builder()
                .status(StatusCode::FOUND)
                .header("Location", "/private-admin")
                .body(Full::new(Bytes::from_static(b"redirecting")))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
            "/private-admin" => text_response(
                StatusCode::OK,
                "text/html",
                "<html><body>TOP SECRET ADMIN</body></html>",
            ),
            _ => text_response(StatusCode::NOT_FOUND, "text/plain", "not found"),
        }
    })
    .await?;

    {
        let mut guard = server_addr_cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(addr);
    }

    // Enforce passive_only_lock = true to prove the crawler stays strictly read-only.
    let policy =
        ScopePolicy::new(vec![addr.to_string()], vec![], true).with_passive_only_lock(true);
    let pacer = Arc::new(EgressPacer::from_profile(NoiseProfile::Off));
    let identity_rules = vec![AssessmentIdentity {
        enabled: true,
        engagement_ref: "ENG-142".to_string(),
        allowed_origins: vec![format!("http://{addr}")],
    }];
    let site_map = Arc::new(Mutex::new(SiteMapTree::new()));
    let suite_logger = Arc::new(Mutex::new(SuiteLogger::default()));

    let crawler = Crawler::new(policy, CrawlConfig::default())
        .with_pacer(Arc::clone(&pacer))
        .with_identity_rules(identity_rules)
        .with_site_map(Arc::clone(&site_map))
        .with_suite_logger(Arc::clone(&suite_logger));

    let root_url = format!("http://{addr}/");
    let report = crawler
        .crawl([root_url.as_str()], &proxy::Upstream::direct())
        .await?;

    let _ = shutdown_tx.send(());

    // 1. Verify wire behavior: strictly GET, scoped AssessmentIdentity UA, never hit /private-admin.
    {
        let recorded = hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!recorded.is_empty());
        for hit in recorded.iter() {
            assert_eq!(
                hit.method, "GET",
                "crawler must issue strictly GET requests"
            );
            assert_eq!(
                hit.user_agent.as_deref(),
                Some("Penta-Assessment/1.0 (engagement=ENG-142)")
            );
            assert_ne!(
                hit.path, "/private-admin",
                "robots.txt disallowed path must never be requested"
            );
        }
    }

    // 2. Verify CrawlReport discovered pages, forms, SPA fragment routes, and JS endpoints.
    assert!(report.pages_crawled >= 5);
    assert!(report.discovered_urls.contains(&format!("http://{addr}/")));
    assert!(
        report
            .discovered_urls
            .contains(&format!("http://{addr}/about"))
    );
    assert!(
        report
            .discovered_urls
            .contains(&format!("http://{addr}/embed/help"))
    );
    assert!(
        report
            .discovered_urls
            .contains(&format!("http://{addr}/catalog/item-1"))
    );
    assert!(
        report
            .discovered_urls
            .contains(&format!("http://{addr}/app.js"))
    );
    assert!(
        !report
            .discovered_urls
            .iter()
            .any(|u| u.contains("/private-admin"))
    );
    assert!(
        !report
            .discovered_urls
            .iter()
            .any(|u| u.contains("out-of-scope.example"))
    );
    assert!(
        !report
            .discovered_urls
            .iter()
            .any(|u| u.contains("169.254.169.254"))
    );

    assert!(report.forms_discovered.contains(&DiscoveredForm {
        action_url: format!("http://{addr}/login"),
        destroys: false,
        method: "POST".to_string(),
        field_names: vec!["email".to_string(), "csrf_token".to_string()],
        values: vec![("csrf_token".to_string(), "abc123".to_string())],
    }));
    assert!(
        report
            .fragment_routes
            .contains(&"#/settings/keys".to_string())
    );
    assert!(
        report
            .fragment_routes
            .contains(&"#/help/shortcuts".to_string())
    );
    assert!(report.js_endpoints.contains(&"/api/v1/orders".to_string()));
    assert!(report.js_endpoints.contains(&"/graphql".to_string()));

    // Skipped counts cover /private-admin (direct + redirect), external link, external sitemap loc, and metadata redirect.
    assert_eq!(report.skipped_by_robots, 2);
    assert!(
        report.skipped_out_of_scope >= 3,
        "expected >= 3 out-of-scope skips, got {}",
        report.skipped_out_of_scope
    );
    assert!(report.timed_out_hosts.is_empty());

    // 3. Verify SiteMapTree recorded in-scope target hierarchy without disallowed/SSRF origins.
    {
        let tree = site_map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let origins = tree.all_origins();
        assert_eq!(origins.len(), 1);
        let origin = origins[0];
        assert!(origin.in_scope);
        assert_eq!(origin.host, "127.0.0.1");
        assert_eq!(origin.port, addr.port());
        assert!(origin.find_node("/about").is_some());
        assert!(origin.find_node("/catalog/item-1").is_some());
        assert!(origin.find_node("/app.js").is_some());
        assert!(origin.find_node("/embed/help").is_some());
        assert!(origin.find_node("/private-admin").is_none());
    }

    // 4. Verify SuiteLogger tagged every exchange with ToolSource::Crawler.
    {
        let logger = suite_logger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let crawler_entries = logger.filter(&SuiteLogFilter {
            tool: Some(ToolSource::Crawler),
            ..SuiteLogFilter::default()
        });
        assert_eq!(crawler_entries.len(), logger.len());
        assert!(crawler_entries.iter().any(|e| e.path == "/"));
        assert!(crawler_entries.iter().any(|e| e.path == "/about"));
        assert!(crawler_entries.iter().any(|e| e.path == "/catalog/item-1"));
        assert!(crawler_entries.iter().any(|e| e.path == "/app.js"));
        assert!(crawler_entries.iter().any(|e| e.path == "/robots.txt"));
        assert!(crawler_entries.iter().any(|e| e.path == "/sitemap.xml"));
        assert!(!crawler_entries.iter().any(|e| e.path == "/private-admin"));
        assert!(
            !crawler_entries
                .iter()
                .any(|e| e.host.contains("169.254.169.254"))
        );
    }

    // 5. Verify EgressPacer observed crawler traffic.
    let pace_stats = pacer.host_stats();
    assert!(
        pace_stats
            .iter()
            .any(|s| s.host == addr.ip().to_string() && s.requests_total >= 5)
    );

    Ok(())
}

#[tokio::test]
async fn slow_host_hits_consecutive_timeout_backoff_without_hanging() -> TestResult {
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let accepted_clone = Arc::clone(&accepted_count);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    accepted_clone.fetch_add(1, Ordering::SeqCst);
                    // Hold socket open silently to trigger client timeout.
                    tokio::spawn(async move {
                        let _keep = stream;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    });
                }
            }
        }
    });

    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let config = CrawlConfig {
        request_timeout_ms: 150,
        max_consecutive_timeouts_per_host: 2,
        respect_robots_txt: false,
        parse_sitemap_xml: false,
        ..CrawlConfig::default()
    };
    let crawler = Crawler::new(policy, config);

    let seeds: Vec<String> = (1..=6)
        .map(|i| format!("http://{addr}/slow-page-{i}"))
        .collect();

    let started = Instant::now();
    let report = crawler.crawl(&seeds, &proxy::Upstream::direct()).await?;
    let elapsed = started.elapsed();

    let _ = shutdown_tx.send(());

    assert_eq!(report.pages_crawled, 0);
    assert_eq!(report.timed_out_hosts, vec![addr.to_string()]);
    assert_eq!(
        accepted_count.load(Ordering::SeqCst),
        2,
        "host backoff must skip remaining queued URLs after hitting max_consecutive_timeouts_per_host"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "crawler waited too long instead of backing off slow host: {elapsed:?}"
    );
    Ok(())
}

#[tokio::test]
async fn blocks_metadata_ssrf_even_when_allowlisted_and_caps_redirect_loops() -> TestResult {
    let loop_hits = Arc::new(AtomicUsize::new(0));
    let loop_hits_clone = Arc::clone(&loop_hits);

    let (addr, shutdown_tx) = spawn_http_server(move |req| {
        let path = req.uri().path();
        if path == "/loop-a" || path == "/loop-b" {
            loop_hits_clone.fetch_add(1, Ordering::SeqCst);
            let next = if path == "/loop-a" {
                "/loop-b"
            } else {
                "/loop-a"
            };
            return Response::builder()
                .status(StatusCode::FOUND)
                .header("Location", next)
                .body(Full::new(Bytes::new()))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
        }
        text_response(StatusCode::NOT_FOUND, "text/plain", "not found")
    })
    .await?;

    // Adversarial policy: even if metadata IP is mistakenly in allow_hosts, PinnedResolver must block it.
    let policy = ScopePolicy::new(
        vec![addr.to_string(), "169.254.169.254".to_string()],
        vec![],
        true,
    );
    let config = CrawlConfig {
        respect_robots_txt: false,
        parse_sitemap_xml: false,
        ..CrawlConfig::default()
    };
    let crawler = Crawler::new(policy, config);

    let report = crawler
        .crawl(
            [
                "http://169.254.169.254/latest/meta-data",
                &format!("http://{addr}/loop-a"),
            ],
            &proxy::Upstream::direct(),
        )
        .await?;

    let _ = shutdown_tx.send(());

    assert_eq!(report.pages_crawled, 0);
    // The hops of the loop answered; neither is a page.
    assert_eq!(
        report.discovered_urls,
        [
            format!("http://{addr}/loop-a"),
            format!("http://{addr}/loop-b")
        ]
    );
    assert_eq!(report.skipped_out_of_scope, 1);
    // Initial request + MAX_CRAWL_REDIRECT_HOPS hops = MAX_CRAWL_REDIRECT_HOPS + 1 requests max.
    assert_eq!(
        loop_hits.load(Ordering::SeqCst),
        MAX_CRAWL_REDIRECT_HOPS + 1
    );
    Ok(())
}

#[tokio::test]
async fn bfs_vs_dfs_strategy_and_body_and_hidden_link_bounds() -> TestResult {
    let oversized_html = format!("<html><body>{}</body></html>", "A".repeat(4096));
    let hidden_flood_html = {
        let mut s = String::from("<html><body>");
        for i in 0..12 {
            s.push_str(&format!(
                "<a style=\"display:none\" href=\"/hidden-{i}\">h{i}</a>"
            ));
        }
        s.push_str("</body></html>");
        s
    };

    let (addr, shutdown_tx) = spawn_http_server(move |req| match req.uri().path() {
        "/" => text_response(
            StatusCode::OK,
            "text/html",
            "<html><body><a href=\"/a\">A</a><a href=\"/b\">B</a></body></html>",
        ),
        "/a" => text_response(
            StatusCode::OK,
            "text/html",
            "<html><body><a href=\"/a/deep\">A Deep</a></body></html>",
        ),
        "/b" => text_response(
            StatusCode::OK,
            "text/html",
            "<html><body><a href=\"/b/deep\">B Deep</a></body></html>",
        ),
        "/a/deep" | "/b/deep" => text_response(StatusCode::OK, "text/html", "<html>leaf</html>"),
        "/oversized" => text_response(StatusCode::OK, "text/html", oversized_html.clone()),
        "/hidden-flood" => text_response(StatusCode::OK, "text/html", hidden_flood_html.clone()),
        p if p.starts_with("/hidden-") => {
            text_response(StatusCode::OK, "text/html", "<html>hidden</html>")
        }
        _ => text_response(StatusCode::NOT_FOUND, "text/plain", "not found"),
    })
    .await?;

    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);

    // 1. BreadthFirst with max_pages = 3 visits /, /a, /b (sibling breadth before /a/deep).
    let bfs_report = Crawler::new(
        policy.clone(),
        CrawlConfig {
            strategy: CrawlStrategy::BreadthFirst,
            max_pages: 3,
            respect_robots_txt: false,
            parse_sitemap_xml: false,
            ..CrawlConfig::default()
        },
    )
    .crawl([format!("http://{addr}/")], &proxy::Upstream::direct())
    .await?;
    assert_eq!(bfs_report.pages_crawled, 3);
    assert!(bfs_report.truncated);
    assert!(
        bfs_report
            .discovered_urls
            .contains(&format!("http://{addr}/a"))
    );
    assert!(
        bfs_report
            .discovered_urls
            .contains(&format!("http://{addr}/b"))
    );
    assert!(
        !bfs_report
            .discovered_urls
            .contains(&format!("http://{addr}/a/deep"))
    );

    // 2. DepthFirst with max_pages = 3 visits /, /a, /a/deep before sibling /b.
    let dfs_report = Crawler::new(
        policy.clone(),
        CrawlConfig {
            strategy: CrawlStrategy::DepthFirst,
            max_pages: 3,
            respect_robots_txt: false,
            parse_sitemap_xml: false,
            ..CrawlConfig::default()
        },
    )
    .crawl([format!("http://{addr}/")], &proxy::Upstream::direct())
    .await?;
    assert_eq!(dfs_report.pages_crawled, 3);
    assert!(dfs_report.truncated);
    assert!(
        dfs_report
            .discovered_urls
            .contains(&format!("http://{addr}/a"))
    );
    assert!(
        dfs_report
            .discovered_urls
            .contains(&format!("http://{addr}/a/deep"))
    );
    assert!(
        !dfs_report
            .discovered_urls
            .contains(&format!("http://{addr}/b"))
    );

    // 3. Body cap truncates oversized responses cleanly.
    let body_cap_report = Crawler::new(
        policy.clone(),
        CrawlConfig {
            max_body_bytes: 512,
            respect_robots_txt: false,
            parse_sitemap_xml: false,
            ..CrawlConfig::default()
        },
    )
    .crawl(
        [format!("http://{addr}/oversized")],
        &proxy::Upstream::direct(),
    )
    .await?;
    assert_eq!(body_cap_report.pages_crawled, 1);
    assert!(body_cap_report.truncated);

    // 4. Hidden link cap bounds extraction and marks report truncated.
    let hidden_cap_report = Crawler::new(
        policy,
        CrawlConfig {
            max_hidden_links: 3,
            respect_robots_txt: false,
            parse_sitemap_xml: false,
            ..CrawlConfig::default()
        },
    )
    .crawl(
        [format!("http://{addr}/hidden-flood")],
        &proxy::Upstream::direct(),
    )
    .await?;
    assert_eq!(hidden_cap_report.pages_crawled, 4); // /hidden-flood + 3 hidden links
    assert!(hidden_cap_report.truncated);

    let _ = shutdown_tx.send(());
    Ok(())
}

#[test]
fn js_extractor_handles_multibyte_utf8_escapes_without_panicking() {
    let eps = extract_js_endpoints("fetch(\"/api/v1/\\é\");", 64);
    assert!(eps.contains(&"/api/v1/".to_string()));

    let replacement_escape = "fetch(\"/api/v2/\\\u{FFFD}orders\");";
    let eps2 = extract_js_endpoints(replacement_escape, 64);
    assert!(eps2.contains(&"/api/v2/orders".to_string()));

    // Trailing backslash at EOF and >512-byte string containing multi-byte UTF-8 must not panic.
    let _ = extract_js_endpoints("fetch(\"/api/v1/\\", 64);
    let long_utf8 = format!("fetch(\"/api/{}\");", "é".repeat(400));
    let _ = extract_js_endpoints(&long_utf8, 64);
}

#[test]
fn html_extractor_handles_adversarial_unclosed_tags_in_linear_time() -> TestResult {
    let base = Url::parse("http://127.0.0.1:8080/")?;
    let cfg = CrawlConfig::default();

    let payload = format!("{}<a href=\"/after\">ok</a>", "<a ".repeat(10_000));
    let started = Instant::now();
    let extracted = extract_html_surface(&payload, &base, &cfg);
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(200),
        "extract_html_surface took {elapsed:?} on unclosed <a tags (expected < 200ms)"
    );
    assert!(
        extracted
            .links
            .iter()
            .any(|u| u.as_str() == "http://127.0.0.1:8080/after")
    );

    let unclosed_quotes = "<a href=\"x".repeat(5_000);
    let started_q = Instant::now();
    let _ = extract_html_surface(&unclosed_quotes, &base, &cfg);
    let elapsed_q = started_q.elapsed();
    assert!(
        elapsed_q < Duration::from_millis(200),
        "extract_html_surface took {elapsed_q:?} on unclosed quotes (expected < 200ms)"
    );
    Ok(())
}

#[test]
fn fragment_route_extractor_handles_unclosed_template_interpolations_in_linear_time() {
    let payload = "#/${".repeat(50_000);
    let started = Instant::now();
    let routes = extract_fragment_routes(&payload, 64);
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(200),
        "extract_fragment_routes took {elapsed:?} on unclosed interpolations (expected < 200ms)"
    );
    assert!(routes.contains(&"#/".to_string()));

    let trailing_brace = format!("{payload}}}");
    let started2 = Instant::now();
    let _ = extract_fragment_routes(&trailing_brace, 64);
    let elapsed2 = started2.elapsed();
    assert!(
        elapsed2 < Duration::from_millis(200),
        "extract_fragment_routes took {elapsed2:?} with trailing brace (expected < 200ms)"
    );
}

#[tokio::test]
async fn stopped_control_halts_the_crawl_before_any_request() -> TestResult {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let (addr, shutdown) = spawn_http_server(move |_req| {
        counter.fetch_add(1, Ordering::SeqCst);
        text_response(StatusCode::OK, "text/html", "<a href=\"/next\">next</a>")
    })
    .await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let config = CrawlConfig {
        respect_robots_txt: false,
        parse_sitemap_xml: false,
        ..CrawlConfig::default()
    };
    let control = Arc::new(proxy::AttackControl::default());
    control.stop();
    let options = proxy::CrawlOptions::default().with_control(control);
    let report = proxy::crawl_targets(
        &[format!("http://{addr}/")],
        &policy,
        &proxy::Upstream::direct(),
        &config,
        &options,
    )
    .await?;
    assert_eq!(report.pages_crawled, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn stop_during_a_crawl_halts_it_at_the_next_page() -> TestResult {
    const STOP_AFTER: usize = 3;
    let hits = Arc::new(AtomicUsize::new(0));
    let control = Arc::new(proxy::AttackControl::default());
    let (counter, stopper) = (Arc::clone(&hits), Arc::clone(&control));
    let (addr, shutdown) = spawn_http_server(move |req| {
        let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
        if n == STOP_AFTER {
            stopper.stop();
        }
        let next = req
            .uri()
            .path()
            .trim_start_matches("/p")
            .parse::<usize>()
            .unwrap_or(0)
            + 1;
        text_response(
            StatusCode::OK,
            "text/html",
            format!("<a href=\"/p{next}\">next</a>"),
        )
    })
    .await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let config = CrawlConfig {
        respect_robots_txt: false,
        parse_sitemap_xml: false,
        max_depth: 50,
        max_pages: 50,
        ..CrawlConfig::default()
    };
    let options = proxy::CrawlOptions::default().with_control(control);
    let report = proxy::crawl_targets(
        &[format!("http://{addr}/p0")],
        &policy,
        &proxy::Upstream::direct(),
        &config,
        &options,
    )
    .await?;
    assert_eq!(hits.load(Ordering::SeqCst), STOP_AFTER);
    assert!(report.pages_crawled <= STOP_AFTER);
    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn a_hop_that_redirects_is_an_address_of_the_site() -> Result<(), Box<dyn std::error::Error>>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let response = match req.uri().path() {
                        "/" => text_response(
                            StatusCode::OK,
                            "text/html",
                            r#"<a href="/out?url=/home">go</a>"#,
                        ),
                        "/out" => Response::builder()
                            .status(StatusCode::FOUND)
                            .header("location", "/home")
                            .body(Full::new(Bytes::new()))
                            .unwrap_or_default(),
                        _ => text_response(StatusCode::OK, "text/html", "home"),
                    };
                    Ok::<_, std::convert::Infallible>(response)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let report = Crawler::new(policy, CrawlConfig::default())
        .crawl([format!("http://{addr}/")], &proxy::Upstream::direct())
        .await?;
    for path in ["/out?url=/home", "/home"] {
        let url = format!("http://{addr}{path}");
        assert!(report.discovered_urls.contains(&url), "{report:?}");
    }
    Ok(())
}

#[test]
fn a_form_keeps_the_values_it_came_with() -> Result<(), Box<dyn std::error::Error>> {
    let page = r#"<form method="post" action="/pay">
        <input type="hidden" name="_token" value="a&amp;b">
        <input type="hidden" name="next" value="">
        <input name="amount">
        <input name="currency" value="EUR">
        <input type="radio" name="plan" value="free">
        <input type="radio" name="plan" value="pro" checked>
        <select name="country"><option value="fr">France</option><option value="vn" selected>VN</option></select>
        <select name="size"><option>small</option><option>large</option></select>
        <textarea name="note">hello</textarea>
      </form>"#;
    let base = Url::parse("http://127.0.0.1/")?;
    let extracted = extract_html_surface(page, &base, &CrawlConfig::default());
    let values: Vec<(&str, &str)> = extracted.forms[0]
        .values
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        values,
        [
            ("_token", "a&b"),
            ("next", ""),
            ("currency", "EUR"),
            ("plan", "pro"),
            ("country", "vn"),
            ("size", "small"),
            ("note", "hello"),
        ]
    );
    Ok(())
}

#[test]
fn an_input_that_names_its_form_is_a_field_of_that_form() -> Result<(), Box<dyn std::error::Error>>
{
    let base = Url::parse("http://h.test/")?;
    let extracted = extract_html_surface(
        r#"<form id="a" method="post" action="/a"><input name="q">
           <input type="hidden" form="a" name="csrf" value="tok"></form>
           <form id="b" method="post" action="/b"><input form="a" name="note" value="n"></form>"#,
        &base,
        &CrawlConfig::default(),
    );
    let [a, b] = extracted.forms.as_slice() else {
        return Err("two forms".into());
    };
    assert_eq!(a.field_names, ["q", "csrf", "note"]);
    let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
    assert_eq!(a.values, [pair("csrf", "tok"), pair("note", "n")]);
    assert!(b.field_names.is_empty());
    Ok(())
}

#[test]
fn a_form_that_may_sign_out_or_delete_says_so() -> Result<(), Box<dyn std::error::Error>> {
    let base = Url::parse("http://127.0.0.1/")?;
    for form in [
        r#"<form method="post" action="/items/5/remove"></form>"#,
        r#"<form method="post" action="/items/5"><input type="hidden" name="_method" value="DELETE"></form>"#,
        r#"<form method="post" action="/x"><input type="hidden" name="X-HTTP-Method-Override" value="delete"></form>"#,
        r#"<form method="post" action="/x"><input type="hidden" name="intent" value="delete-account"></form>"#,
        r#"<form method="post" action="/x"><input type="submit" name="delete" value="OK"></form>"#,
        r#"<form method="post" action="/x"><input type="submit" value="Remove member"></form>"#,
        r#"<form method="post" action="/x"><button><i class="bin"></i> Delete</button></form>"#,
        r#"<form method="post" action="/x"><button formaction="/x/destroy">Go</button></form>"#,
        r#"<form method="get" action="/logout"><button>Bye</button></form>"#,
        // Buttons and inputs that name the form from outside it.
        r#"<button form="f1">Delete</button><form id="f1" method="post" action="/x"></form>"#,
        r#"<form id="f1" method="post" action="/x"></form><input type="submit" form="f1" value="Delete">"#,
        r#"<form id="f1" method="post" action="/x"></form><input type="image" form="f1" alt="Delete">"#,
        r#"<form id="f1" method="post" action="/x"></form><input type="hidden" form="f1" name="_method" value="delete">"#,
        r#"<form id="f1" method="post" action="/x"></form><button form="f1" formaction="/x/destroy">Go</button>"#,
        // Pictures on buttons.
        r#"<form method="post" action="/x"><input type="image" src="bin.png" alt="Delete"></form>"#,
        r#"<form method="post" action="/x"><button><img src="bin.png" alt="Delete"></button></form>"#,
        r#"<form method="post" action="/x"><button><span aria-label="Delete"></span></button></form>"#,
        // Words.
        r#"<form method="post" action="/x"><button>Yes, remove my whole account</button></form>"#,
        r#"<form method="post" action="/x"><button>Unsubscribe</button></form>"#,
        r#"<form method="post" action="/x"><button>Cancel account</button></form>"#,
        r#"<form method="post" action="/x"><button>Close account</button></form>"#,
        r#"<form method="post" action="/x"><button>Drop database</button></form>"#,
        r#"<form method="post" action="/x"><button>Revoke</button></form>"#,
        r#"<form method="post" action="/x"><button>Deactivate</button></form>"#,
        r#"<form method="post" action="/x"><button>Purge</button></form>"#,
        r#"<form method="post" action="/x"><button>Erase all</button></form>"#,
        r#"<form method="post" action="/x"><button>Terminate</button></form>"#,
        r#"<form method="post" action="/x"><button>Xóa bài viết</button></form>"#,
        r#"<form method="post" action="/x"><button>Xoá</button></form>"#,
        r#"<form method="post" action="/x"><button>Hủy tài khoản</button></form>"#,
        r#"<form method="post" action="/x"><button>Đăng xuất</button></form>"#,
        r#"<form method="post" action="/x"><input type="hidden" name="intent" value="unsubscribe"></form>"#,
        r#"<form method="post" action="/newsletter/unsubscribe"><button>Confirm</button></form>"#,
    ] {
        let extracted = extract_html_surface(form, &base, &CrawlConfig::default());
        assert!(extracted.forms[0].destroys, "{form}");
        assert!(
            !extracted.links.iter().any(|url| url.path() == "/logout"),
            "{form}"
        );
    }
    for form in [
        r#"<form method="post" action="/comment"><textarea name="body">please do not delete this post</textarea><button>Save</button></form>"#,
        r#"<form method="post" action="/list"><button type="button">Remove row</button><input type="reset" value="Reset"><button>Add</button></form>"#,
        r#"<form method="get" action="/search"><input name="q"><input type="submit" value="Search"></form>"#,
        r#"<form id="f1" method="post" action="/x"><button>Save</button></form><button form="f2">Delete</button>"#,
        r#"<form method="post" action="/dragdrop"><button>Close</button><button>Cancel</button></form>"#,
        r#"<form method="post" action="/login"><input type="hidden" name="redirect_to" value="https://app.test/blog/how-to-delete-your-account"></form>"#,
    ] {
        let extracted = extract_html_surface(form, &base, &CrawlConfig::default());
        assert!(!extracted.forms[0].destroys, "{form}");
    }
    Ok(())
}
