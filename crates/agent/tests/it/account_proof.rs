//! `verify_poc` and retest between accounts that sign in by themselves (S18, part B2): what
//! becomes of the finding, what its proof holds, and what the server saw.

use agent::{AgentMessage, ProxyRoute, RetestCheck, RetestReport, ScriptHistory, run_retest};
use domain::{ControlCheck, RetestVerdict};
use proxy::session_rules::save_session_rules;
use serde_json::{Value, json};

use crate::account_server::{
    CAROL, STALE, assert_no_secret, locked, login_rule, logins_of, requests, seed, serve, sid,
};
use crate::account_tools::{Env, Step, TestResult, Told, call, result_in};

const ATTACK: &str = "/leaky/bob-1";
const CONTROL: &str = "/leaky/alice-1";

/// The History id in the result of the call of step `n`.
fn traffic_id(messages: &[AgentMessage], n: usize) -> i64 {
    result_in(messages, n)
        .and_then(|result| result.split_once("traffic_id="))
        .and_then(|(_, rest)| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .unwrap_or(0)
}

/// Alice reads bob's record: the attack and the control are sent as her, then `before` is done
/// to the server and the proof is submitted with bob as the victim.
fn proof(
    env: &Env,
    before: impl FnOnce(&mut crate::account_server::App) + Send + 'static,
) -> Vec<Step> {
    let attack = env.url(ATTACK);
    let control = env.url(CONTROL);
    let app = env.app.clone();
    let submit: Step = Box::new(move |told| {
        before(&mut locked(&app));
        (
            "verify_poc",
            json!({
                "finding_id": "F-1",
                "title": "alice reads bob's record",
                "cwe": "CWE-639",
                "summary": "The record is given to any signed-in user.",
                "cvss_metrics": {
                    "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                    "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
                },
                "attack": { "method": "GET", "url": attack, "role": "alice" },
                "control": { "method": "GET", "url": control, "role": "alice" },
                "victim_role": "bob",
                "oracle": { "type": "body_regex", "pattern": "bob\\.lee@corp\\.test" },
                "evidence": { "traffic_ids": [traffic_id(told, 1)] },
                "counterevidence": {
                    "control_traffic_id": traffic_id(told, 2),
                    "note": "alice's own record does not name bob"
                }
            }),
        )
    });
    vec![env.get(ATTACK, "alice"), env.get(CONTROL, "alice"), submit]
}

/// The status of the one finding.
fn status(env: &Env) -> TestResult<String> {
    let findings = env.store.list_findings()?;
    assert_eq!(findings.len(), 1, "{findings:?}");
    Ok(findings[0].status.clone())
}

/// Held: kept as a candidate, neither confirmed nor dismissed.
fn assert_held(env: &Env, told: &Told) -> TestResult {
    let result = told.result(3)?;
    assert_eq!(status(env)?, "candidate", "{result}");
    assert!(env.store.finding_retest_check("F-1")?.is_none(), "{result}");
    Ok(())
}

async fn held_when(soft: bool, end: (bool, &'static str, &'static str)) -> TestResult<(Env, Told)> {
    let env = Env::new().await?;
    let told = env
        .run(proof(&env, move |app| {
            app.soft = soft;
            app.ends.push(end);
        }))
        .await?;
    assert!(
        locked(&env.app).ends.is_empty(),
        "the session never came to its end: {}",
        told.result(3)?
    );
    assert_held(&env, &told)?;
    env.no_secret(&[&told])?;
    Ok((env, told))
}

#[tokio::test]
async fn a_real_bypass_between_two_accounts_is_confirmed() -> TestResult {
    let env = Env::new().await?;

    let told = env.run(proof(&env, |_| {})).await?;

    assert_eq!(status(&env)?, "verified", "{}", told.result(3)?);
    assert_eq!(
        (logins_of(&env.app, "alice"), logins_of(&env.app, "bob")),
        (1, 1)
    );
    let asked = requests(&env.app, "GET /leaky/bob-1 ");
    let users: Vec<Option<String>> = asked
        .iter()
        .map(|r| sid(r).and_then(|sid| locked(&env.app).sessions.get(sid).cloned()))
        .collect();
    assert!(users.contains(&Some("alice".to_string())), "{users:?}");
    assert!(users.contains(&Some("bob".to_string())), "{users:?}");
    assert!(users.contains(&None), "the visitor: {users:?}");
    assert!(asked.iter().all(|r| !r.contains(STALE)), "{asked:?}");

    let saved = env
        .store
        .finding_retest_check("F-1")?
        .ok_or("no saved check")?;
    let check: Value = serde_json::from_str(&saved)?;
    assert_eq!(check["proof"]["attack"]["account"], "alice", "{saved}");
    assert_eq!(check["proof"]["control"]["account"], "alice", "{saved}");
    assert!(
        check["proof"]["victim"].to_string().contains("bob"),
        "{saved}"
    );
    assert!(!saved.contains(STALE), "{saved}");

    let findings = env.store.enriched_findings()?;
    let exports = [
        saved,
        domain::export_findings_markdown(&findings),
        domain::export_findings_sarif(&findings),
        domain::export_findings_json(&findings),
    ];
    assert_no_secret(&env.app, env.dir.path(), &exports)?;
    env.no_secret(&[&told])
}

#[tokio::test]
async fn an_account_that_cannot_sign_in_again_before_the_attack_holds_the_finding() -> TestResult {
    let (env, _) = held_when(false, (false, ATTACK, "alice")).await?;
    let tried = logins_of(&env.app, "alice");
    assert!(tried <= 3, "{tried}");
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_unseen_before_the_attack_does_not_dismiss_the_finding() -> TestResult {
    held_when(true, (false, ATTACK, "alice")).await?;
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_unseen_before_the_control_does_not_confirm_the_finding() -> TestResult
{
    held_when(true, (false, CONTROL, "alice")).await?;
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_unseen_before_the_victim_holds_the_finding() -> TestResult {
    held_when(true, (false, ATTACK, "bob")).await?;
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_right_after_the_attack_was_answered_holds_the_finding() -> TestResult {
    held_when(true, (true, ATTACK, "alice")).await?;
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_right_after_the_control_was_answered_holds_the_finding() -> TestResult
{
    held_when(true, (true, CONTROL, "alice")).await?;
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_right_after_the_victim_was_answered_holds_the_finding() -> TestResult {
    held_when(true, (true, ATTACK, "bob")).await?;
    Ok(())
}

#[tokio::test]
async fn two_roles_of_one_user_that_end_each_others_session_give_no_verdict() -> TestResult {
    let env = Env::new().await?;
    // Both logins type alice's name, and the site allows one session for each user.
    save_session_rules(
        &env.store,
        &[
            login_rule(env.addr, "alice", "alice", true)?,
            login_rule(env.addr, "bob", "alice", true)?,
        ],
    )?;
    locked(&env.app).single_session = true;

    let told = env.run(proof(&env, |_| {})).await?;

    assert_held(&env, &told)?;
    env.no_secret(&[&told])
}

#[tokio::test]
async fn a_proof_as_an_account_whose_login_cannot_be_used_is_not_sent() -> TestResult {
    let env = Env::new().await?;
    let request = |path: &str| json!({ "method": "GET", "url": env.url(path), "role": "dave" });

    let told = env
        .run(vec![call(
            "verify_poc",
            json!({
                "finding_id": "F-1",
                "title": "dave",
                "cwe": "CWE-639",
                "summary": "x",
                "cvss_metrics": {
                    "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                    "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
                },
                "attack": request(ATTACK),
                "control": request(CONTROL),
                "victim_role": "bob",
                "oracle": { "type": "body_regex", "pattern": "bob" },
                "evidence": { "traffic_ids": [1] },
                "counterevidence": { "control_traffic_id": 1, "note": "x" }
            }),
        )])
        .await?;

    let result = told.result(1)?;
    assert!(
        result.contains("dave") && result.contains("check page"),
        "{result}"
    );
    assert!(locked(&env.app).seen.is_empty(), "{result}");
    assert!(env.store.list_findings()?.is_empty(), "{result}");
    Ok(())
}

#[tokio::test]
async fn an_account_is_not_used_through_an_external_proxy() -> TestResult {
    let env = Env::new().await?;
    let (proxy, behind_proxy) = serve().await?;
    let proxy = format!("http://{proxy}");

    let told = env
        .run_through(
            proof(&env, |_| {}),
            Some(ProxyRoute::External(&proxy, &proxy::Upstream::direct())),
        )
        .await?;

    let result = told.result(3)?;
    assert!(!result.contains("no credential is stored"), "{result}");
    assert!(
        locked(&behind_proxy).seen.is_empty(),
        "the proxy was given something: {result}"
    );
    let findings = env.store.list_findings()?;
    assert!(
        findings.iter().all(|f| f.status == "candidate"),
        "{findings:?} {result}"
    );
    env.no_secret(&[&told])
}

// ---- retest ----------------------------------------------------------------------------

/// The saved check of a bypass that was just proven.
async fn proven() -> TestResult<(Env, RetestCheck)> {
    let env = Env::new().await?;
    let told = env.run(proof(&env, |_| {})).await?;
    assert_eq!(status(&env)?, "verified", "{}", told.result(3)?);
    let saved = env
        .store
        .finding_retest_check("F-1")?
        .ok_or("no saved check")?;
    let check = serde_json::from_str(&saved)?;
    locked(&env.app).seen.clear();
    Ok((env, check))
}

/// A retest as the Findings pane runs it. The one place that names its arguments.
async fn retest(env: &Env, check: &RetestCheck) -> TestResult<RetestReport> {
    let report = run_retest(
        &env.policy(),
        check,
        ProxyRoute::History {
            store: &env.store,
            blobs: Some(&env.blobs),
        },
        Some(&env.vault),
        Some(ScriptHistory {
            store: &env.store,
            blobs: &env.blobs,
        }),
        &proxy::SessionRegistry::new(),
    )
    .await;
    let evidence = String::from_utf8(report.evidence_json())?;
    assert_no_secret(
        &env.app,
        env.dir.path(),
        &[evidence, report.summary.clone()],
    )?;
    Ok(report)
}

/// Nothing was found out about the flaw, because an account could not be used.
fn assert_auth_failed(report: &RetestReport) {
    assert_eq!(
        report.verdict,
        RetestVerdict::AuthFailed,
        "{}",
        report.summary
    );
}

#[tokio::test]
async fn a_retest_signs_in_as_the_stored_accounts_and_finds_the_flaw_still_open() -> TestResult {
    let (env, check) = proven().await?;
    locked(&env.app).sessions.clear();

    let report = retest(&env, &check).await?;

    assert_eq!(
        report.verdict,
        RetestVerdict::StillVulnerable,
        "{}",
        report.summary
    );
    let sent = requests(&env.app, "GET /leaky/");
    assert!(sent.iter().all(|r| !r.contains(STALE)), "{sent:?}");
    Ok(())
}

#[tokio::test]
async fn a_retest_of_a_mended_site_says_fixed() -> TestResult {
    let (env, check) = proven().await?;
    locked(&env.app).fixed = true;

    let report = retest(&env, &check).await?;

    assert_eq!(report.verdict, RetestVerdict::Fixed, "{}", report.summary);
    Ok(())
}

#[tokio::test]
async fn a_session_that_dies_during_a_retest_is_not_read_as_fixed() -> TestResult {
    let (env, check) = proven().await?;
    {
        let mut app = locked(&env.app);
        app.fixed = true;
        app.soft = true;
        app.ends.push((false, ATTACK, "alice"));
    }

    let report = retest(&env, &check).await?;

    assert_auth_failed(&report);
    Ok(())
}

#[tokio::test]
async fn a_check_page_that_cannot_answer_does_not_let_a_retest_say_fixed() -> TestResult {
    let (env, check) = proven().await?;
    {
        let mut app = locked(&env.app);
        app.fixed = true;
        app.page_down = true;
    }

    let report = retest(&env, &check).await?;

    assert_auth_failed(&report);
    Ok(())
}

#[tokio::test]
async fn retests_with_a_changed_password_fail_as_sign_in_and_never_try_a_fourth_time() -> TestResult
{
    let (env, check) = proven().await?;
    {
        let mut app = locked(&env.app);
        app.lock_out("alice");
        app.lock_out("bob");
    }

    for _ in 0..5 {
        let report = retest(&env, &check).await?;
        assert_auth_failed(&report);
        assert!(report.summary.contains("alice"), "{}", report.summary);
    }

    let tried = logins_of(&env.app, "alice");
    assert!(tried <= 3, "{tried}");
    assert!(requests(&env.app, "GET /leaky/").is_empty());
    Ok(())
}

/// The retest sends nothing as anybody, neither as the account nor with its stored token.
async fn not_sent_after(change: impl FnOnce(&Env) -> TestResult) -> TestResult {
    let (env, check) = proven().await?;
    change(&env)?;

    let report = retest(&env, &check).await?;

    assert_eq!(
        report.control_check,
        ControlCheck::AuthFailed,
        "{}",
        report.summary
    );
    assert_auth_failed(&report);
    assert!(report.summary.contains("alice"), "{}", report.summary);
    let sent = requests(&env.app, "GET /leaky/");
    assert!(sent.is_empty(), "{sent:?}");
    Ok(())
}

#[tokio::test]
async fn a_retest_after_the_login_was_removed_sends_nothing() -> TestResult {
    not_sent_after(|env| Ok(save_session_rules(&env.store, &[])?)).await
}

#[tokio::test]
async fn a_retest_after_the_login_lost_its_check_page_sends_nothing() -> TestResult {
    not_sent_after(|env| {
        Ok(save_session_rules(
            &env.store,
            &[
                login_rule(env.addr, "alice", "alice", false)?,
                login_rule(env.addr, "bob", "bob", true)?,
            ],
        )?)
    })
    .await
}

#[tokio::test]
async fn a_retest_after_the_account_was_renamed_sends_nothing() -> TestResult {
    not_sent_after(|env| {
        let renamed = env
            .store
            .get_kv(domain::AUTHZ_SETTINGS_KEY)?
            .ok_or("no settings")?
            .replace("alice", "alicia");
        env.store.set_kv(domain::AUTHZ_SETTINGS_KEY, &renamed, 2)?;
        Ok(save_session_rules(
            &env.store,
            &[
                login_rule(env.addr, "alicia", "alice", true)?,
                login_rule(env.addr, "bob", "bob", true)?,
            ],
        )?)
    })
    .await
}

#[tokio::test]
async fn a_proof_stored_before_accounts_retests_with_the_headers_it_holds() -> TestResult {
    let env = Env::new().await?;
    seed(&env.store, env.addr)?;
    let request = |path: &str| json!({ "method": "GET", "url": env.url(path), "headers": { "Authorization": CAROL } });
    let check: RetestCheck = serde_json::from_value(json!({
        "proof": {
            "attack": request(ATTACK),
            "control": request("/leaky/carol-1"),
            "oracle": { "type": "body_regex", "pattern": "bob\\.lee@corp\\.test" }
        },
        "control_then": {
            "status": 200,
            "body": r#"{"object":"carol-1","email":"carol.lee@corp.test","total":975}"#
        }
    }))?;

    let report = retest(&env, &check).await?;

    assert_eq!(
        report.verdict,
        RetestVerdict::StillVulnerable,
        "{}",
        report.summary
    );
    assert!(requests(&env.app, "POST /login ").is_empty());
    Ok(())
}
