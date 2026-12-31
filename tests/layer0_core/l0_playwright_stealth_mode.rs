//! Layer 0 Stealthy Playwright Mode tests (`PlaywrightPage` and `PlaywrightSidecar` over Pure CDP and UC `BaseCase`).

use advanced_undetected_seleniumbase_rs_testing::browsers::headless_from_env;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::NAVIGATOR_AUDIT_JS;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::browser::config::{Browser as WdBrowser, BrowserConfig, DriverMode};
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs::{BaseCase, Result};
use seleniumbase_rs_playwright::rustwright::ActionOptions;
use seleniumbase_rs_playwright::{PlaywrightPage, PlaywrightSidecar};
use seleniumbase_rs_stealth::prelude::{
    BrowserConfigFingerprintExt, LaunchOptionsFingerprintExt, OsType, PageFingerprintExt,
    StealthLayer,
};

#[tokio::test]
async fn playwright_page_over_stealth_cdp_passes_locators_and_stealth_audit() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let layer = StealthLayer::balanced(OsType::Macos, 909);
    let opts = LaunchOptions::builder()
        .headless(headless_from_env())
        .build()?
        .with_stealth(&layer)?;
    let browser = Browser::launch(opts).await?;
    let raw_page = browser.new_page().await?;
    raw_page.apply_stealth(&layer).await?;

    let outcome: Result<()> = async {
        let pw = PlaywrightPage::new(raw_page.clone());
        pw.goto(&server.url("/kinematics")).await?;

        let target_count = pw.locator("#target").count().await?;
        require(
            target_count == 1,
            format!("PlaywrightPage expected 1 #target, found {target_count}"),
        )?;
        pw.locator("#target").click().await?;
        pw.locator("#input").fill("playwright-stealth").await?;

        let state = raw_page
            .evaluate(
                "({ clicks: window.__kinematics.clicks, value: document.getElementById('input').value })",
            )
            .await?;
        require(
            state.get("clicks").and_then(serde_json::Value::as_u64) == Some(1),
            format!("PlaywrightPage click was not recorded: {state}"),
        )?;
        require(
            state.get("value").and_then(serde_json::Value::as_str) == Some("playwright-stealth"),
            format!("PlaywrightPage fill value mismatch: {state}"),
        )?;

        let audit = raw_page.evaluate(NAVIGATOR_AUDIT_JS).await?;
        let ua = require_non_empty_str(&audit, "userAgent", "PlaywrightPage stealth audit")?;
        require_not_contains_ci(ua, "HeadlessChrome", "PlaywrightPage UA")?;
        require(
            audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
            format!("PlaywrightPage leaked navigator.webdriver: {audit}"),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn playwright_sidecar_attaches_to_pure_cdp_and_detaches_without_closing_tab() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let layer = StealthLayer::balanced(OsType::Macos, 910);
    let opts = LaunchOptions::builder()
        .headless(headless_from_env())
        .build()?
        .with_stealth(&layer)?;
    let browser = Browser::launch(opts).await?;
    let page = browser.default_page().await?;
    page.apply_stealth(&layer).await?;

    let outcome: Result<()> = async {
        page.goto(&server.base_url()).await?;

        let sidecar = PlaywrightSidecar::attach(&page).await?;
        let pw_title = sidecar.run(|pw| pw.title(ActionOptions::default())).await?;
        require_contains(&pw_title, "Stealth Probe", "PlaywrightSidecar CDP title")?;
        sidecar.close().await?;

        let audit = page.evaluate(NAVIGATOR_AUDIT_JS).await?;
        require(
            audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
            format!("CDP page after PlaywrightSidecar detach leaked webdriver: {audit}"),
        )?;
        let heading = page.locator("#status").text().await?;
        require_contains(&heading, "Ready", "tab stays alive after sidecar detach")?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn playwright_sidecar_attaches_to_uc_basecase_and_inherits_uc_stealth() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let layer = StealthLayer::balanced(OsType::Macos, 911);
    let config = BrowserConfig::builder()
        .browser(WdBrowser::Chrome)
        .mode(DriverMode::Uc)
        .headless(headless_from_env())
        .build()?
        .with_stealth(&layer)?;

    let mut sb = Box::pin(BaseCase::new(config)).await?;
    let outcome: Result<()> = async {
        sb.open(&server.base_url()).await?;

        let sidecar = PlaywrightSidecar::attach(&sb).await?;
        let pw_title = sidecar.run(|pw| pw.title(ActionOptions::default())).await?;
        require_contains(&pw_title, "Stealth Probe", "PlaywrightSidecar UC title")?;
        sidecar.close().await?;

        sb.assert_text("Ready", "#status").await?;
        let audit = sb
            .execute_script(&format!("return {NAVIGATOR_AUDIT_JS};"))
            .await?;
        let ua = require_non_empty_str(&audit, "userAgent", "UC + PlaywrightSidecar audit")?;
        require_not_contains_ci(ua, "HeadlessChrome", "UC + PlaywrightSidecar UA")?;
        require(
            audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
            format!("UC + PlaywrightSidecar leaked webdriver: {audit}"),
        )?;
        Ok(())
    }
    .await;

    let _ = sb.quit().await;
    outcome
}
