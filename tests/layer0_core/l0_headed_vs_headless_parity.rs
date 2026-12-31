//! Layer 0 headed vs headless parity tests across Pure CDP, `StealthLayer`, and UC WebDriver.

use advanced_undetected_seleniumbase_rs_testing::browsers::headless_from_env;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::{
    GEO_LOCALE_SCREEN_JS, NAVIGATOR_AUDIT_JS,
};
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::browser::config::{Browser as WdBrowser, BrowserConfig, DriverMode};
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs::{BaseCase, Result};
use seleniumbase_rs_stealth::prelude::{
    BrowserConfigFingerprintExt, LaunchOptionsFingerprintExt, OsType, PageFingerprintExt,
    StealthLayer,
};

fn validate_mode_snapshot(
    label: &str,
    audit: &serde_json::Value,
    screen: &serde_json::Value,
) -> Result<()> {
    let ua = require_non_empty_str(audit, "userAgent", label)?;
    require_not_contains_ci(ua, "HeadlessChrome", label)?;
    require(
        audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
        format!("{label}: navigator.webdriver must be false ({audit})"),
    )?;
    require(
        audit.get("hasChrome").and_then(serde_json::Value::as_bool) == Some(true),
        format!("{label}: window.chrome must be present"),
    )?;
    let plugins = audit
        .get("pluginsLength")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    require(
        plugins > 0,
        format!("{label}: navigator.plugins must not be empty"),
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
        format!("{label}: leaked automation globals ({audit})"),
    )?;

    let inner_w = screen
        .get("innerWidth")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let inner_h = screen
        .get("innerHeight")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let outer_w = screen
        .get("outerWidth")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let outer_h = screen
        .get("outerHeight")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let screen_w = screen
        .get("screenWidth")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    require(
        inner_w > 0 && inner_h > 0 && outer_w >= inner_w && outer_h >= inner_h,
        format!("{label}: invalid headless/headed window geometry ({screen})"),
    )?;
    require(
        screen_w >= inner_w,
        format!("{label}: screenWidth must be >= innerWidth ({screen})"),
    )?;
    Ok(())
}

#[tokio::test]
async fn cdp_headless_and_headed_stealth_parity_hold() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let modes: &[bool] = if headless_from_env() {
        &[true]
    } else {
        &[true, false]
    };

    for &headless in modes {
        let label = if headless {
            "cdp-headless"
        } else {
            "cdp-headed"
        };
        let layer = StealthLayer::balanced(OsType::Macos, 55);
        let opts = LaunchOptions::builder()
            .headless(headless)
            .build()?
            .with_stealth(&layer)?;
        let browser = Browser::launch(opts).await?;
        let page = browser.new_page().await?;
        page.apply_stealth(&layer).await?;
        page.goto(&server.base_url()).await?;

        let audit = page.evaluate(NAVIGATOR_AUDIT_JS).await?;
        let screen = page.evaluate(GEO_LOCALE_SCREEN_JS).await?;
        let close_res = browser.close().await;
        validate_mode_snapshot(label, &audit, &screen)?;
        close_res?;
    }
    Ok(())
}

#[tokio::test]
async fn uc_webdriver_headless_mode_passes_stealth_and_geometry_audit() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let layer = StealthLayer::balanced(OsType::Macos, 56);
    let config = BrowserConfig::builder()
        .browser(WdBrowser::Chrome)
        .mode(DriverMode::Uc)
        .headless(true)
        .build()?
        .with_stealth(&layer)?;

    let mut sb = Box::pin(BaseCase::new(config)).await?;
    let outcome: Result<()> = async {
        sb.open(&server.base_url()).await?;
        let audit = sb
            .execute_script(&format!("return {NAVIGATOR_AUDIT_JS};"))
            .await?;
        let screen = sb
            .execute_script(&format!("return {GEO_LOCALE_SCREEN_JS};"))
            .await?;
        validate_mode_snapshot("uc-webdriver-headless", &audit, &screen)
    }
    .await;

    let _ = sb.quit().await;
    outcome
}
