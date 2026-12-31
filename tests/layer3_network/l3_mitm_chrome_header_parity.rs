//! Layer 3b live Chrome + `MitmProxy` wire-header to JavaScript `navigator` parity tests.

#![cfg(feature = "network")]

use std::fmt::Display;
use std::sync::Arc;
use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::advanced::NoopEventSink;
use seleniumbase_rs_stealth::client::{
    LaunchOptionsFingerprintExt, PageFingerprintExt, StealthLayer,
};
use seleniumbase_rs_stealth::identity::{BrowserBrand, Fingerprint, OsType};
use seleniumbase_rs_stealth::network::{
    MitmOptions, MitmProxy, MitmStats, NetworkAccess, WireFormat,
};
use serde_json::Value;

const ECHO_PARITY_JS: &str = r#"(() => ({
    rawBody: document.body ? document.body.innerText : "",
    userAgent: navigator.userAgent,
    languages: Array.from(navigator.languages || []),
    uaDataBrands: navigator.userAgentData
        ? (navigator.userAgentData.brands || []).map((b) => b.brand)
        : []
}))()"#;

const fn host_os() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::Macos
    } else if cfg!(target_os = "linux") {
        OsType::Linux
    } else {
        OsType::Windows
    }
}

fn fail(context: &str, err: &dyn Display) -> SeleniumBaseError {
    SeleniumBaseError::assertion_failed(format!("{context}: {err}"))
}

fn verify_header_parity(snapshot: &Value, stats: &MitmStats) -> Result<()> {
    let raw_body = require_non_empty_str(snapshot, "rawBody", "mitm_echo")?;
    let wire_headers: Value = serde_json::from_str(raw_body)
        .map_err(|err| fail("parse /echo-headers response JSON", &err))?;

    let wire_ua = require_non_empty_str(&wire_headers, "user-agent", "wire_headers")?;
    let js_ua = require_non_empty_str(snapshot, "userAgent", "js_navigator")?;
    require_not_contains_ci(wire_ua, "HeadlessChrome", "wire user-agent")?;
    require_not_contains_ci(js_ua, "HeadlessChrome", "js navigator.userAgent")?;
    require(
        wire_ua == js_ua,
        format!("wire user-agent `{wire_ua}` != JS navigator.userAgent `{js_ua}`"),
    )?;

    let wire_accept_lang = require_non_empty_str(&wire_headers, "accept-language", "wire_headers")?;
    let js_languages = snapshot
        .get("languages")
        .and_then(Value::as_array)
        .ok_or_else(|| SeleniumBaseError::assertion_failed("missing JS navigator.languages"))?;
    let primary_lang = js_languages
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| SeleniumBaseError::assertion_failed("empty JS navigator.languages"))?;
    let primary_prefix = primary_lang.split('-').next().unwrap_or(primary_lang);
    require(
        wire_accept_lang
            .to_ascii_lowercase()
            .starts_with(&primary_prefix.to_ascii_lowercase()),
        format!(
            "wire accept-language `{wire_accept_lang}` does not match JS primary language `{primary_lang}`"
        ),
    )?;

    if let Some(sec_ch_ua) = wire_headers.get("sec-ch-ua").and_then(Value::as_str) {
        require_not_contains_ci(sec_ch_ua, "HeadlessChrome", "wire sec-ch-ua")?;
        require_contains(sec_ch_ua, "Chromium", "wire sec-ch-ua")?;
        if let Some(brands) = snapshot.get("uaDataBrands").and_then(Value::as_array)
            && !brands.is_empty()
        {
            let has_chromium = brands
                .iter()
                .filter_map(Value::as_str)
                .any(|brand| brand.contains("Chromium"));
            require(
                has_chromium,
                format!("JS navigator.userAgentData.brands missing Chromium: {brands:?}"),
            )?;
        }
    }

    require(
        stats.connections >= 1 && stats.forwarded >= 1,
        format!("expected MitmStats to record proxied requests, got {stats:?}"),
    )
}

#[tokio::test]
async fn mitm_proxy_preserves_wire_to_js_header_parity_for_chrome() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let os = host_os();
    let profile = WireFormat::for_brand(BrowserBrand::Chrome, os)
        .map_err(|err| fail("Chrome WireFormat", &err))?;
    let profile_ua = profile.client_headers().user_agent.clone();
    let profile_major = profile.major();

    let mitm_options = MitmOptions::default().network_access(NetworkAccess::AllowPrivate);
    let mitm = MitmProxy::start(profile, None, mitm_options, Arc::new(NoopEventSink))
        .await
        .map_err(|err| fail("MitmProxy::start", &err))?;

    // Pin the Chrome major version to the measured wire profile so MITM accepts every host Chrome.
    let fingerprint =
        Fingerprint::randomized_for_brand_with_major(BrowserBrand::Chrome, os, 77, profile_major)
            .to_builder()
            .user_agent(profile_ua)
            .locale("en-US")
            .languages("en-US,en")
            .accept_languages("en-US,en;q=0.9")
            .build()
            .map_err(|err| fail("build pinned Chrome fingerprint", &err))?;
    let layer = StealthLayer::new(fingerprint);

    let launch_opts = mitm
        .configure_launch(launch_options_for(None)?)?
        .with_stealth(&layer)?;
    let browser = Browser::launch(launch_opts).await?;

    let probe_result = async {
        let page = browser.new_page().await?;
        page.apply_stealth(&layer).await?;
        mitm.prime_page(&page).await?;
        page.goto(&server.url("/echo-headers")).await?;
        page.evaluate(ECHO_PARITY_JS).await
    }
    .await;

    let stats = mitm.stats();
    browser.close().await?;
    mitm.shutdown(Duration::from_secs(5)).await;

    let snapshot = probe_result?;
    verify_header_parity(&snapshot, &stats)
}
