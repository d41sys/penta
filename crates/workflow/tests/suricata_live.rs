//! A generated Suricata rule run in a real container over a capture. Ignored by default: it
//! needs a Docker daemon and a Suricata image. Set `PENTA_SURICATA_IMAGE` to the image
//! reference (pinned by digest) to run the rule in, then
//! `cargo test -p workflow --test suricata_live -- --ignored`.

use std::path::Path;

use agent::poc_intake::{PocOracle, PocSource, parse_poc};
use agent::verifier::Oracle;
use plugins::{DockerClient, PluginManifest};
use workflow::poc_detection::{RuleMeta, SuricataRunner, generate_suricata, test_suricata};

fn exchange(path: &str, status: u16) -> (Vec<u8>, Vec<u8>) {
    (
        format!("GET {path} HTTP/1.1\r\nHost: shop.test\r\n\r\n").into_bytes(),
        format!("HTTP/1.1 {status} X\r\nContent-Length: 2\r\n\r\nok").into_bytes(),
    )
}

#[tokio::test]
#[ignore = "needs a Docker daemon and PENTA_SURICATA_IMAGE"]
async fn a_generated_rule_alerts_on_the_attack_and_on_nothing_benign()
-> Result<(), Box<dyn std::error::Error>> {
    let image = std::env::var("PENTA_SURICATA_IMAGE")?;
    let plugin_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/suricata");
    let (mut manifest, _) = PluginManifest::load_from_dir(&plugin_dir)?;
    if let Some(c) = manifest.runtime.container.as_mut() {
        c.image = image;
    }
    let poc = parse_poc(
        &PocSource::Curl(
            "curl 'http://shop.test/api/products/search?q=%27%20OR%201%3D1--&page=2'".into(),
        ),
        Some(PocOracle::Http {
            oracle: Oracle::BodyRegex {
                pattern: "SQL".into(),
            },
        }),
    )?;
    let meta = RuleMeta {
        title: "SQL injection in product search".into(),
        description: "A quote and a tautology in the search term".into(),
        cwe: Some("CWE-89".into()),
        cve: None,
        attack_ids: vec!["T1190".into()],
        date: "2026-01-01".into(),
    };
    let rules = generate_suricata(&poc, &meta)?;
    let sids: Vec<u32> = rules
        .lines()
        .filter_map(|l| l.split("sid:").nth(1)?.split(';').next()?.parse().ok())
        .collect();
    let client = DockerClient::prepare().await?;
    let base = std::env::temp_dir().join(format!("penta-suri-live-{}", std::process::id()));
    let (inputs, out) = (base.clone(), base.join("out"));
    std::fs::create_dir_all(&inputs)?;
    std::fs::create_dir_all(&out)?;
    let runner = SuricataRunner {
        manifest: &manifest,
        client: &client,
        workspace_dir: &inputs,
        run_dir: &out,
    };
    let attacks = [
        exchange("/api/products/search?q=%27%20OR%201%3D1--&page=2", 500),
        exchange("/api/products/search?q=%27%20OR%201%3D1--", 500),
    ];
    let control = exchange("/api/products/search?q=&page=2", 200);
    let benign = [
        exchange("/api/products/search?q=phone", 200),
        exchange("/api/products/search?q=laptop&page=2", 200),
        exchange("/api/health", 200),
    ];
    let report = test_suricata(&runner, &rules, &sids, &attacks, &control, &benign).await;
    let _ = std::fs::remove_dir_all(&base);
    let report = report?;
    assert!(report.passed, "{report:?}");
    assert_eq!((report.tp, report.fp, report.fn_count), (2, 0, 0));
    Ok(())
}
