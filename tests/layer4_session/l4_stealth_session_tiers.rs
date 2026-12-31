#![cfg(feature = "network")]
//! Layer 4 `StealthSession` preset tiers (`Fast`, `Balanced`, `Strict`) against
//! `LoopbackServer` and `https://httpbin.org/headers`.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::headless_from_env;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::network::{NetworkAccess, StealthPreset, WireProtocol};
use seleniumbase_rs_stealth::session::{
    EscalationMode, HybridError, HybridFetch, StealthSession, StealthSessionBuilder,
};
use serde_json::Value;

const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(20);
const LIVE_TIMEOUT: Duration = Duration::from_secs(25);
const HTTPBIN_HEADERS_URL: &str = "https://httpbin.org/headers";

fn extract_user_agent<'a>(payload: &'a Value, context: &str) -> Result<&'a str> {
    let header_map = payload
        .get("headers")
        .and_then(Value::as_object)
        .or_else(|| payload.as_object())
        .ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!(
                "{context}: response body was not an object"
            ))
        })?;

    let user_agent = header_map
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("user-agent"))
        .and_then(|(_, val)| val.as_str())
        .ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!(
                "{context}: missing User-Agent header in {header_map:?}"
            ))
        })?;

    require(
        !user_agent.trim().is_empty(),
        format!("{context}: echoed User-Agent header was empty"),
    )?;
    Ok(user_agent)
}

fn verify_impersonated_user_agent(user_agent: &str, context: &str) -> Result<()> {
    require_contains(user_agent, "Mozilla/5.0", context)?;
    require_not_contains_ci(user_agent, "HeadlessChrome", context)?;
    require_not_contains_ci(user_agent, "reqwest", context)?;
    Ok(())
}

async fn verify_tier_on_loopback(
    builder: StealthSessionBuilder,
    expected_preset: StealthPreset,
    server: &LoopbackServer,
) -> Result<()> {
    let mut session = Box::pin(
        builder
            .network_access(NetworkAccess::AllowPrivate)
            .headless(headless_from_env())
            .timeout(LOOPBACK_TIMEOUT)
            .build(),
    )
    .await?;

    let check = Box::pin(async {
        require(
            session.preset() == expected_preset,
            format!(
                "expected preset {expected_preset:?}, got {:?}",
                session.preset()
            ),
        )?;

        let url = server.url("/echo-headers");
        let response = Box::pin(
            session
                .get(url.as_str())
                .via_http()
                .protocol(WireProtocol::Http1)
                .send(),
        )
        .await?;
        require(
            response.status() == 200 && response.is_success(),
            format!(
                "{expected_preset:?} loopback StealthRequest expected 200, got {}",
                response.status()
            ),
        )?;
        let json_body: Value = response.json().map_err(HybridError::from)?;
        let ua = extract_user_agent(&json_body, "loopback StealthRequest")?;
        verify_impersonated_user_agent(ua, "loopback StealthRequest User-Agent")?;

        let fetched: HybridFetch = Box::pin(session.fetch(&url)).await?;
        require(
            fetched.status == 200 && fetched.attempts >= 1,
            format!(
                "{expected_preset:?} loopback HybridFetch failed: status={} attempts={}",
                fetched.status, fetched.attempts
            ),
        )?;
        let fetch_json: Value = serde_json::from_str(&fetched.body)?;
        let fetch_ua = extract_user_agent(&fetch_json, "loopback HybridFetch")?;
        verify_impersonated_user_agent(fetch_ua, "loopback HybridFetch User-Agent")
    })
    .await;

    let close_res = Box::pin(session.close()).await;
    check?;
    close_res?;
    Ok(())
}

async fn verify_tier_on_httpbin(
    builder: StealthSessionBuilder,
    expected_preset: StealthPreset,
) -> Result<()> {
    let mut session = Box::pin(
        builder
            .headless(headless_from_env())
            .escalation(EscalationMode::HttpOnly)
            .timeout(LIVE_TIMEOUT)
            .build(),
    )
    .await?;

    let check = Box::pin(async {
        require(
            session.preset() == expected_preset,
            format!(
                "expected preset {expected_preset:?}, got {:?}",
                session.preset()
            ),
        )?;
        let response = Box::pin(session.get(HTTPBIN_HEADERS_URL).via_http().send()).await?;
        require(
            response.status() == 200 && response.is_success(),
            format!(
                "{expected_preset:?} httpbin expected 200, got {}",
                response.status()
            ),
        )?;
        let payload: Value = response.json().map_err(HybridError::from)?;
        let ua = extract_user_agent(&payload, "httpbin /headers")?;
        verify_impersonated_user_agent(ua, "httpbin User-Agent")
    })
    .await;

    let close_res = Box::pin(session.close()).await;
    check?;
    close_res?;
    Ok(())
}

#[tokio::test]
async fn stealth_session_fast_balanced_strict_echo_headers_on_loopback() -> Result<()> {
    let server = LoopbackServer::start().await?;
    Box::pin(verify_tier_on_loopback(
        StealthSession::fast(),
        StealthPreset::Fast,
        &server,
    ))
    .await?;
    Box::pin(verify_tier_on_loopback(
        StealthSession::balanced(),
        StealthPreset::Balanced,
        &server,
    ))
    .await?;
    Box::pin(verify_tier_on_loopback(
        StealthSession::strict(),
        StealthPreset::Strict,
        &server,
    ))
    .await?;
    Ok(())
}

#[tokio::test]
async fn stealth_session_tiers_impersonate_headers_against_httpbin() -> Result<()> {
    Box::pin(verify_tier_on_httpbin(
        StealthSession::fast(),
        StealthPreset::Fast,
    ))
    .await?;
    Box::pin(verify_tier_on_httpbin(
        StealthSession::balanced(),
        StealthPreset::Balanced,
    ))
    .await?;
    Box::pin(verify_tier_on_httpbin(
        StealthSession::strict(),
        StealthPreset::Strict,
    ))
    .await?;
    Ok(())
}
