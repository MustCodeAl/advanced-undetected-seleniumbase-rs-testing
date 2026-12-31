//! Layer 0 Pure CDP test verifying cookie, `localStorage`, timezone, and locale isolation across contexts.

use std::fmt;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::{Browser, ContextOptions};
use serde::Deserialize;

const CONTEXT_PROBE_JS: &str = r#"(() => ({
    cookie: document.cookie,
    storage: window.localStorage.getItem("ctx_secret"),
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    language: navigator.language
}))()"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContextProbe {
    cookie: String,
    storage: Option<String>,
    time_zone: String,
    language: String,
}

impl fmt::Debug for ContextProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextProbe")
            .field("cookie", &"<redacted>")
            .field("storage", &self.storage)
            .field("time_zone", &self.time_zone)
            .field("language", &self.language)
            .finish()
    }
}

fn verify_isolation(us: &ContextProbe, de: &ContextProbe) -> Result<()> {
    require_contains(&us.cookie, "ctx_cookie=ctx1_only", "context 1 cookie")?;
    require(
        us.storage.as_deref() == Some("only_ctx_1"),
        format!("expected context 1 localStorage key, got {:?}", us.storage),
    )?;

    require_not_contains_ci(&de.cookie, "ctx_cookie", "context 2 cookie isolation")?;
    require_not_contains_ci(&de.cookie, "ctx1_only", "context 2 cookie value isolation")?;
    require(
        de.storage.is_none(),
        format!(
            "context 2 leaked localStorage from context 1: {:?}",
            de.storage
        ),
    )?;

    require(
        us.time_zone == "America/New_York",
        format!(
            "expected context 1 timezone America/New_York, got `{}`",
            us.time_zone
        ),
    )?;
    require(
        de.time_zone == "Europe/Berlin",
        format!(
            "expected context 2 timezone Europe/Berlin, got `{}`",
            de.time_zone
        ),
    )?;
    require(
        us.time_zone != de.time_zone,
        format!(
            "expected distinct timezones, both reported `{}`",
            us.time_zone
        ),
    )?;

    require(
        us.language.to_ascii_lowercase().starts_with("en"),
        format!("expected context 1 en-* language, got `{}`", us.language),
    )?;
    require(
        de.language.to_ascii_lowercase().starts_with("de"),
        format!("expected context 2 de-* language, got `{}`", de.language),
    )?;
    require(
        !us.language.eq_ignore_ascii_case(&de.language),
        format!(
            "expected distinct navigator.language values, got `{}`",
            us.language
        ),
    )?;

    Ok(())
}

#[tokio::test]
async fn pure_cdp_browser_contexts_isolate_storage_cookies_and_emulation() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let url = server.base_url();
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let ctx_us = browser.new_context_with(ContextOptions::new()).await?;
    let ctx_de = browser.new_context_with(ContextOptions::new()).await?;

    let outcome: Result<()> = async {
        let page_us = ctx_us.new_page().await?;
        page_us.emulation().timezone("America/New_York").await?;
        page_us.emulation().locale("en-US").await?;
        page_us.goto(&url).await?;

        let page_de = ctx_de.new_page().await?;
        page_de.emulation().timezone("Europe/Berlin").await?;
        page_de.emulation().locale("de-DE").await?;
        page_de.goto(&url).await?;

        page_us
            .evaluate(
                "window.localStorage.setItem('ctx_secret', 'only_ctx_1'); \
                 document.cookie = 'ctx_cookie=ctx1_only; path=/';",
            )
            .await?;

        let us: ContextProbe = page_us.evaluate_as(CONTEXT_PROBE_JS).await?;
        let de: ContextProbe = page_de.evaluate_as(CONTEXT_PROBE_JS).await?;
        verify_isolation(&us, &de)
    }
    .await;

    if let Err(err) = ctx_us.dispose().await {
        tracing::debug!(%err, "failed to dispose US browser context");
    }
    if let Err(err) = ctx_de.dispose().await {
        tracing::debug!(%err, "failed to dispose DE browser context");
    }
    let close_res = browser.close().await;
    outcome?;
    close_res
}
