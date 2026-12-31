//! Layer 0 multi-family stealth audits across Chromium (CDP), Gecko (Firefox `BiDi`), and `WebKit` (Safari).

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    ChromiumBrowser, headless_from_env, installed_chromium_browsers, installed_firefox,
    launch_options_for, safari_driver_path,
};
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::NAVIGATOR_AUDIT_JS;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::firefox_bidi::{FirefoxBidiBrowser, FirefoxBidiOptions};
use seleniumbase_rs::sb_cdp::Browser as CdpBrowser;
use seleniumbase_rs::{
    BaseCase, Browser as WebDriverBrowser, BrowserConfig, Result, SeleniumBaseError,
};
use serde_json::Value;

const FIREFOX_AUDIT_JS: &str = r#"JSON.stringify({
    userAgent: navigator.userAgent,
    webdriver: navigator.webdriver === true,
    hasChrome: typeof window.chrome !== "undefined"
})"#;

const SAFARI_AUDIT_JS: &str = r#"return {
    userAgent: navigator.userAgent,
    vendor: navigator.vendor,
    hasChrome: typeof window.chrome !== "undefined"
};"#;

fn verify_chromium_audit(kind: ChromiumBrowser, audit: &Value) -> Result<()> {
    let label = kind.label();
    require(
        audit.get("webdriver").and_then(Value::as_bool) == Some(false),
        format!("{label}: expected navigator.webdriver == false, got {audit}"),
    )?;

    let window_leaks = audit
        .get("windowLeaks")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!("{label}: missing windowLeaks"))
        })?;
    require(
        window_leaks.is_empty(),
        format!("{label}: window automation leaks detected: {window_leaks:?}"),
    )?;

    let document_leaks = audit
        .get("documentLeaks")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!("{label}: missing documentLeaks"))
        })?;
    require(
        document_leaks.is_empty(),
        format!("{label}: document automation leaks detected: {document_leaks:?}"),
    )?;

    let user_agent = require_non_empty_str(audit, "userAgent", label)?;
    require_not_contains_ci(user_agent, "HeadlessChrome", label)?;
    Ok(())
}

#[tokio::test]
async fn chromium_family_installed_browsers_pass_stealth_audit() -> Result<()> {
    let installed = installed_chromium_browsers();
    require(
        !installed.is_empty(),
        "expected at least one installed Chromium-family browser (Chrome, Brave, Edge, or Chromium)",
    )?;

    let server = LoopbackServer::start().await?;
    let url = server.base_url();
    let mut tested = 0_usize;

    for (kind, path) in installed {
        tracing::info!(
            browser = kind.label(),
            ?path,
            "auditing Chromium-family browser"
        );
        let browser = CdpBrowser::launch(launch_options_for(Some(&path))?).await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(&url).await?;
            let audit = page.evaluate(NAVIGATOR_AUDIT_JS).await?;
            verify_chromium_audit(kind, &audit)
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
        tested += 1;
    }

    require(
        tested >= 1,
        "expected at least one Chromium-family browser audit to complete",
    )
}

#[tokio::test]
async fn gecko_family_firefox_bidi_stealth_audit() -> Result<()> {
    let Some(firefox_path) = installed_firefox() else {
        tracing::info!("skipping Firefox BiDi stealth audit: no Firefox binary found on host");
        return Ok(());
    };

    let server = LoopbackServer::start().await?;
    let options = FirefoxBidiOptions::builder()
        .executable_path(firefox_path)
        .headless(headless_from_env())
        .build();
    let browser = FirefoxBidiBrowser::launch(options).await?;

    let outcome: Result<()> = async {
        let context = match browser.default_context() {
            Some(existing) => existing.to_owned(),
            None => browser.create_context("tab").await?,
        };
        browser.navigate(&context, &server.base_url()).await?;

        let raw = browser.evaluate(&context, FIREFOX_AUDIT_JS, false).await?;
        let encoded = raw
            .pointer("/result/value")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed(format!(
                    "Firefox BiDi script.evaluate returned unexpected shape: {raw}"
                ))
            })?;
        let audit: Value = serde_json::from_str(encoded).map_err(|err| {
            SeleniumBaseError::assertion_failed(format!(
                "invalid Firefox audit JSON `{encoded}`: {err}"
            ))
        })?;

        let user_agent = require_non_empty_str(&audit, "userAgent", "firefox bidi")?;
        require_contains(user_agent, "Firefox", "firefox navigator.userAgent")?;
        require(
            audit.get("webdriver").and_then(Value::as_bool) == Some(false),
            format!("Firefox BiDi exposed navigator.webdriver == true: {audit}"),
        )?;
        require(
            audit.get("hasChrome").and_then(Value::as_bool) == Some(false),
            format!("Firefox BiDi leaked Chromium window.chrome global: {audit}"),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn webkit_family_safari_webdriver_stealth_audit() -> Result<()> {
    let safari_enabled = std::env::var("SB_RUN_SAFARI").is_ok_and(|val| val.trim() == "1");
    let Some(driver_path) = safari_driver_path() else {
        tracing::info!("skipping Safari WebDriver stealth audit: safaridriver not present");
        return Ok(());
    };
    if !safari_enabled {
        tracing::info!(
            ?driver_path,
            "skipping Safari WebDriver stealth audit: set SB_RUN_SAFARI=1 after `safaridriver --enable`"
        );
        return Ok(());
    }

    let server = LoopbackServer::start().await?;
    let config = BrowserConfig::builder()
        .browser(WebDriverBrowser::Safari)
        .headless(false)
        .build()?;
    let mut case = Box::pin(BaseCase::new(config)).await?;

    let outcome: Result<()> = async {
        case.open(&server.base_url()).await?;
        let audit = case.execute_script(SAFARI_AUDIT_JS).await?;

        let user_agent = require_non_empty_str(&audit, "userAgent", "safari webdriver")?;
        require_contains(user_agent, "AppleWebKit", "safari navigator.userAgent")?;

        let vendor = require_non_empty_str(&audit, "vendor", "safari webdriver")?;
        require(
            vendor == "Apple Computer, Inc.",
            format!("expected Safari navigator.vendor `Apple Computer, Inc.`, got `{vendor}`"),
        )?;
        require(
            audit.get("hasChrome").and_then(Value::as_bool) == Some(false),
            format!("Safari leaked Chromium window.chrome global: {audit}"),
        )?;
        Ok(())
    }
    .await;

    let quit_res = case.quit().await;
    outcome?;
    quit_res
}
