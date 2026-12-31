//! Layer 4 `CdpSession` lifecycle, `CookieJar`, `CollectingEventSink`, `InMemoryLedger`,
//! fingerprint rotation, and multi-browser Chromium launch tests.

use std::sync::Arc;

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    ChromiumBrowser, headless_from_env, installed_chromium_browsers, launch_options_for,
};
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{require, require_contains};
use seleniumbase_rs::browser::config::Browser as BrowserName;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::session::{
    CdpSession, CollectingEventSink, CookieJar, EventSink, InMemoryLedger, Ledger, SessionError,
    SessionEvent,
};

const COOKIE_NAME: &str = "sbrs_l4_session";
const COOKIE_VALUE: &str = "ledger-verified";

async fn verify_initial_fetch_cookies_and_events(
    session: &mut CdpSession,
    server: &LoopbackServer,
    sink: &CollectingEventSink,
    ledger: &InMemoryLedger,
) -> Result<()> {
    let first = session.fetch(&server.url("/")).await?;
    require(
        first.status == 200,
        format!("first fetch expected HTTP 200, got {}", first.status),
    )?;
    require_contains(&first.body, "Ready", "first loopback body")?;

    let set_cookie_js = format!(r#"document.cookie = "{COOKIE_NAME}={COOKIE_VALUE}; path=/""#);
    session.page().evaluate(&set_cookie_js).await?;

    let cdp_cookies = session.page().cookies().all().await?;
    let jar = CookieJar::from_cdp(&cdp_cookies, 0);
    let in_jar = jar
        .cookies()
        .iter()
        .any(|cookie| cookie.name == COOKIE_NAME && cookie.value == COOKIE_VALUE);
    require(
        in_jar,
        format!(
            "CookieJar::from_cdp missing `{COOKIE_NAME}` (jar count: {})",
            jar.len()
        ),
    )?;

    let identity = session.export_identity().await?;
    let in_identity = identity
        .session
        .cookies()
        .iter()
        .any(|cookie| cookie.name == COOKIE_NAME && cookie.value == COOKIE_VALUE);
    require(
        in_identity,
        format!("exported identity missing `{COOKIE_NAME}`"),
    )?;

    let saw_request_event = sink
        .events()
        .iter()
        .any(|event| matches!(event, SessionEvent::Request { status: 200, .. }));
    require(
        saw_request_event,
        format!(
            "CollectingEventSink did not record an HTTP 200 Request event (count: {})",
            sink.len()
        ),
    )?;

    let sites = ledger.sites().await.map_err(SessionError::from)?;
    require(
        sites.iter().any(|site| site == "127.0.0.1"),
        format!("InMemoryLedger missing 127.0.0.1 in recorded sites: {sites:?}"),
    )?;
    let first_record = ledger
        .get("127.0.0.1")
        .await
        .map_err(SessionError::from)?
        .ok_or_else(|| SeleniumBaseError::assertion_failed("ledger record for 127.0.0.1 absent"))?;
    require(
        first_record.successes >= 1 && first_record.blocks == 0,
        format!("unexpected initial ledger record: {first_record:?}"),
    )
}

async fn verify_fingerprint_rotation_and_second_fetch(
    session: &mut CdpSession,
    server: &LoopbackServer,
    sink: &CollectingEventSink,
    ledger: &InMemoryLedger,
) -> Result<()> {
    let seed_before = session.seed();
    session.rotate_fingerprint().await?;
    let seed_after = session.seed();
    require(
        seed_after != seed_before,
        format!("rotate_fingerprint kept identical seed {seed_before}"),
    )?;

    let saw_rotation_event = sink.events().iter().any(|event| {
        matches!(
            event,
            SessionEvent::FingerprintRotated { from_seed, to_seed }
                if *from_seed == seed_before && *to_seed == seed_after
        )
    });
    require(
        saw_rotation_event,
        "CollectingEventSink missing FingerprintRotated event after rotation",
    )?;

    let second = session.fetch(&server.url("/")).await?;
    require(
        second.status == 200,
        format!(
            "post-rotation fetch expected HTTP 200, got {}",
            second.status
        ),
    )?;
    require_contains(&second.body, "Ready", "post-rotation loopback body")?;

    let second_record = ledger
        .get("127.0.0.1")
        .await
        .map_err(SessionError::from)?
        .ok_or_else(|| {
            SeleniumBaseError::assertion_failed("ledger record missing after second fetch")
        })?;
    require(
        second_record.successes >= 2 && second_record.blocks == 0,
        format!("expected at least 2 ledger successes after rotation: {second_record:?}"),
    )
}

async fn exercise_cdp_session(
    session: &mut CdpSession,
    server: &LoopbackServer,
    sink: &CollectingEventSink,
    ledger: &InMemoryLedger,
) -> Result<()> {
    verify_initial_fetch_cookies_and_events(session, server, sink, ledger).await?;
    verify_fingerprint_rotation_and_second_fetch(session, server, sink, ledger).await
}

#[tokio::test]
async fn cdp_session_records_events_cookies_ledger_and_rotates_fingerprint() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let sink = Arc::new(CollectingEventSink::new());
    let ledger = Arc::new(InMemoryLedger::new());

    let sink_handle = Arc::clone(&sink);
    let event_sink: Arc<dyn EventSink> = sink_handle;
    let ledger_handle = Arc::clone(&ledger);
    let state_ledger: Arc<dyn Ledger> = ledger_handle;

    let mut session = CdpSession::builder()
        .headless(headless_from_env())
        .seed(42)
        .event_sink(event_sink)
        .ledger(state_ledger)
        .build()
        .await?;

    let outcome = exercise_cdp_session(&mut session, &server, &sink, &ledger).await;
    let close_res = session.close().await;
    outcome?;
    close_res?;
    Ok(())
}

#[tokio::test]
async fn cdp_session_launches_installed_brave_or_edge_if_present() -> Result<()> {
    let candidates: Vec<(BrowserName, std::path::PathBuf)> = installed_chromium_browsers()
        .into_iter()
        .filter_map(|(kind, path)| match kind {
            ChromiumBrowser::Brave => Some((BrowserName::Brave, path)),
            ChromiumBrowser::Edge => Some((BrowserName::Edge, path)),
            ChromiumBrowser::Chrome | ChromiumBrowser::Chromium => None,
        })
        .collect();

    if candidates.is_empty() {
        return Ok(());
    }

    let server = LoopbackServer::start().await?;
    for (browser_name, executable) in candidates {
        let options = launch_options_for(Some(&executable))?;
        let mut session = CdpSession::builder()
            .launch_options(options)
            .browser(browser_name)
            .headless(headless_from_env())
            .seed(101)
            .build()
            .await?;

        let check = async {
            require(
                session.browser_kind() == browser_name,
                format!(
                    "expected browser_kind {browser_name:?}, got {:?}",
                    session.browser_kind()
                ),
            )?;
            let fetched = session.fetch(&server.url("/")).await?;
            require(
                fetched.status == 200,
                format!(
                    "{browser_name} fetch expected HTTP 200, got {}",
                    fetched.status
                ),
            )?;
            require_contains(&fetched.body, "Ready", "multi-browser loopback body")
        }
        .await;

        let close_res = session.close().await;
        check?;
        close_res?;
    }

    Ok(())
}
