//! Layer 0 engine-mode matrix: `DriverMode::WebDriver`, `DriverMode::Cdp`, `DriverMode::Uc`, and Pure CDP.

use advanced_undetected_seleniumbase_rs_testing::browsers::headless_from_env;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::NAVIGATOR_AUDIT_JS;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::browser::config::{Browser as WdBrowser, BrowserConfig, DriverMode};
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs::{BaseCase, Result};

#[tokio::test]
async fn driver_mode_webdriver_standard_launches_and_exposes_baseline_dom() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let config = BrowserConfig::builder()
        .browser(WdBrowser::Chrome)
        .mode(DriverMode::WebDriver)
        .headless(headless_from_env())
        .build()?;

    let mut sb = Box::pin(BaseCase::new(config)).await?;
    let outcome: Result<()> = async {
        sb.open(&server.base_url()).await?;
        sb.assert_text("Ready", "#status").await?;
        let audit = sb
            .execute_script(&format!("return {NAVIGATOR_AUDIT_JS};"))
            .await?;
        let ua = require_non_empty_str(&audit, "userAgent", "DriverMode::WebDriver audit")?;
        require_contains(ua, "Mozilla/5.0", "DriverMode::WebDriver UA")?;
        Ok(())
    }
    .await;

    let _ = sb.quit().await;
    outcome
}

#[tokio::test]
async fn driver_mode_cdp_activates_cdp_and_hides_automation_markers() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let config = BrowserConfig::builder()
        .browser(WdBrowser::Chrome)
        .mode(DriverMode::Cdp)
        .headless(headless_from_env())
        .build()?;

    let mut sb = Box::pin(BaseCase::new(config)).await?;
    let outcome: Result<()> = async {
        sb.activate_cdp_mode().await?;
        sb.open(&server.base_url()).await?;
        sb.assert_text("Ready", "#status").await?;
        let cdp_version = sb.execute_cdp("Browser.getVersion").await?;
        require_non_empty_str(
            &cdp_version,
            "product",
            "DriverMode::Cdp Browser.getVersion",
        )?;

        let audit = sb
            .execute_script(&format!("return {NAVIGATOR_AUDIT_JS};"))
            .await?;
        let ua = require_non_empty_str(&audit, "userAgent", "DriverMode::Cdp audit")?;
        require_not_contains_ci(ua, "HeadlessChrome", "DriverMode::Cdp UA")?;
        require(
            audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
            format!("DriverMode::Cdp must hide navigator.webdriver: {audit}"),
        )?;
        Ok(())
    }
    .await;

    let _ = sb.quit().await;
    outcome
}

#[tokio::test]
async fn driver_mode_uc_supports_uc_open_with_reconnect_and_cdp_commands() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let config = BrowserConfig::builder()
        .browser(WdBrowser::Chrome)
        .mode(DriverMode::Uc)
        .headless(headless_from_env())
        .build()?;

    let mut sb = Box::pin(BaseCase::new(config)).await?;
    let outcome: Result<()> = async {
        Box::pin(sb.uc_open_with_reconnect(&server.base_url())).await?;
        sb.assert_text("Ready", "#status").await?;
        let cdp_version = sb.execute_cdp("Browser.getVersion").await?;
        require_non_empty_str(&cdp_version, "product", "DriverMode::Uc Browser.getVersion")?;

        let audit = sb
            .execute_script(&format!("return {NAVIGATOR_AUDIT_JS};"))
            .await?;
        let ua = require_non_empty_str(&audit, "userAgent", "DriverMode::Uc audit")?;
        require_not_contains_ci(ua, "HeadlessChrome", "DriverMode::Uc UA")?;
        require(
            audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
            format!("DriverMode::Uc must hide navigator.webdriver: {audit}"),
        )?;
        let win_leaks = audit
            .get("windowLeaks")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        let doc_leaks = audit
            .get("documentLeaks")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        require(
            win_leaks == 0 && doc_leaks == 0,
            format!("DriverMode::Uc leaked cdc/webdriver globals: {audit}"),
        )?;
        Ok(())
    }
    .await;

    let _ = sb.quit().await;
    outcome
}

#[tokio::test]
async fn pure_cdp_mode_launches_driverless_and_passes_stealth_audit() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let opts = LaunchOptions::builder()
        .headless(headless_from_env())
        .build()?;
    let browser = Browser::launch(opts).await?;
    let page = browser.new_page().await?;

    let outcome: Result<()> = async {
        page.goto(&server.base_url()).await?;
        page.locator("#status")
            .expect()
            .to_contain_text("Ready")
            .await?;
        let audit = page.evaluate(NAVIGATOR_AUDIT_JS).await?;
        let ua = require_non_empty_str(&audit, "userAgent", "Pure CDP audit")?;
        require_not_contains_ci(ua, "HeadlessChrome", "Pure CDP UA")?;
        require(
            audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
            format!("Pure CDP must hide navigator.webdriver: {audit}"),
        )?;
        let win_leaks = audit
            .get("windowLeaks")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        let doc_leaks = audit
            .get("documentLeaks")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        require(
            win_leaks == 0 && doc_leaks == 0,
            format!("Pure CDP leaked automation globals: {audit}"),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
