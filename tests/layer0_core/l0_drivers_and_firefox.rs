//! Layer 0 driver-level tests (`chromedriver`, `geckodriver`, `FirefoxBidiBrowser`) and real driver binary patching.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use advanced_undetected_seleniumbase_rs_testing::browsers::{headless_from_env, installed_firefox};
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::NAVIGATOR_AUDIT_JS;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::browser::config::{Browser, BrowserConfig, DriverMode};
use seleniumbase_rs::firefox_bidi::{FirefoxBidiBrowser, FirefoxBidiOptions};
use seleniumbase_rs::undetected::patcher::{BinaryMarkerReport, ChromedriverPatcher, EnginePatch};
use seleniumbase_rs::{BaseCase, Result, SeleniumBaseError};
use seleniumbase_rs_stealth::prelude::{BrowserConfigFingerprintExt, OsType, StealthLayer};

fn parse_bidi_string_result(response: &serde_json::Value) -> Result<serde_json::Value> {
    let raw = response
        .pointer("/result/result/value")
        .or_else(|| response.pointer("/result/value"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!(
                "unexpected Firefox BiDi evaluate payload: {response}"
            ))
        })?;
    serde_json::from_str(raw).map_err(|err| {
        SeleniumBaseError::assertion_failed(format!("failed to parse BiDi probe JSON: {err}"))
    })
}

fn find_cached_chromedriver() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from("downloaded_drivers/chromedriver")];
    if let Ok(home) = std::env::var("HOME") {
        let cache = PathBuf::from(&home).join("Library/Caches/seleniumbase-rs");
        if let Ok(entries) = fs::read_dir(&cache) {
            for entry in entries.flatten() {
                let path = entry.path().join("chromedriver");
                if path.is_file() {
                    candidates.push(path);
                }
            }
        }
        candidates.push(
            PathBuf::from(&home)
                .join("Documents/GitFolder/seleniumbase-rs/downloaded_drivers/chromedriver"),
        );
    }
    candidates.into_iter().find(|path| path.is_file())
}

#[tokio::test]
async fn chromedriver_uc_mode_with_stealth_layer_passes_navigator_audit() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let layer = StealthLayer::balanced(OsType::Macos, 314);
    let config = BrowserConfig::builder()
        .browser(Browser::Chrome)
        .mode(DriverMode::Uc)
        .headless(headless_from_env())
        .build()?
        .with_stealth(&layer)?;

    let mut sb = Box::pin(BaseCase::new(config)).await?;
    let outcome: Result<()> = async {
        sb.open(&server.base_url()).await?;
        let audit = sb
            .execute_script(&format!("return {NAVIGATOR_AUDIT_JS};"))
            .await?;
        let ua = require_non_empty_str(&audit, "userAgent", "chromedriver UC audit")?;
        require_not_contains_ci(ua, "HeadlessChrome", "chromedriver UC UA")?;
        require(
            audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
            format!("chromedriver UC mode leaked navigator.webdriver: {audit}"),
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
            format!("chromedriver UC mode leaked cdc/webdriver globals: {audit}"),
        )?;
        require(
            audit.get("hasChrome").and_then(serde_json::Value::as_bool) == Some(true),
            "chromedriver UC mode should expose window.chrome",
        )?;
        Ok(())
    }
    .await;

    let _ = sb.quit().await;
    outcome
}

#[test]
fn real_chromedriver_copy_patches_cleanly_and_executes_version() -> Result<()> {
    let Some(source) = find_cached_chromedriver() else {
        tracing::info!("no local cached chromedriver found; skipping real-driver patch test");
        return Ok(());
    };

    let dir = tempfile::tempdir()?;
    let copy = dir.path().join("chromedriver");
    fs::copy(&source, &copy)?;
    let original_len = fs::metadata(&copy)?.len();

    ChromedriverPatcher::new(&copy).patch(EnginePatch::all())?;

    let patched_len = fs::metadata(&copy)?.len();
    require(
        patched_len == original_len,
        format!("patched chromedriver byte length drifted: {patched_len} != {original_len}"),
    )?;
    let report = BinaryMarkerReport::inspect(&copy)?;
    require(
        !report.needs_patch(),
        format!(
            "patched real chromedriver still has core markers: {}",
            report.summary()
        ),
    )?;

    let output = Command::new(&copy).arg("--version").output()?;
    require(
        output.status.success(),
        format!(
            "patched chromedriver --version failed with status {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ),
    )?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    require(
        !stdout.trim().is_empty(),
        "patched chromedriver --version returned empty output",
    )?;
    Ok(())
}

#[tokio::test]
async fn firefox_bidi_driverless_headless_and_headed_pass_gecko_audit() -> Result<()> {
    let Some(firefox_path) = installed_firefox() else {
        tracing::info!("Firefox binary not installed on host; skipping live BiDi Firefox test");
        return Ok(());
    };
    let server = LoopbackServer::start().await?;
    let modes: &[bool] = if headless_from_env() {
        &[true]
    } else {
        &[true, false]
    };

    for &headless in modes {
        let options = FirefoxBidiOptions::builder()
            .executable_path(&firefox_path)
            .headless(headless)
            .build();
        let browser = FirefoxBidiBrowser::launch(options).await?;
        let context = browser
            .default_context()
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed("Firefox BiDi missing default context")
            })?
            .to_owned();

        let outcome: Result<()> = async {
            browser.navigate(&context, &server.base_url()).await?;
            let expr = format!("JSON.stringify({NAVIGATOR_AUDIT_JS})");
            let raw = browser.evaluate(&context, &expr, false).await?;
            let audit = parse_bidi_string_result(&raw)?;
            let ua = require_non_empty_str(&audit, "userAgent", "Firefox BiDi audit")?;
            require_contains(ua, "Firefox", "Firefox BiDi UA")?;
            require(
                audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
                format!("Firefox BiDi leaked navigator.webdriver (headless={headless}): {audit}"),
            )?;
            require(
                audit.get("hasChrome").and_then(serde_json::Value::as_bool) == Some(false),
                format!("Firefox BiDi should not expose window.chrome (headless={headless})"),
            )?;
            let win_leaks = audit
                .get("windowLeaks")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            require(
                win_leaks == 0,
                format!("Firefox BiDi leaked automation globals (headless={headless}): {audit}"),
            )?;
            Ok(())
        }
        .await;

        let _ = browser.close().await;
        outcome?;
    }
    Ok(())
}

#[tokio::test]
async fn firefox_geckodriver_webdriver_passes_gecko_audit() -> Result<()> {
    let Some(firefox_path) = installed_firefox() else {
        tracing::info!("Firefox binary not installed on host; skipping geckodriver WebDriver test");
        return Ok(());
    };
    let geckodriver_available = Command::new("geckodriver")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success());
    if !geckodriver_available {
        tracing::info!("geckodriver not found on PATH; skipping geckodriver WebDriver test");
        return Ok(());
    }

    let server = LoopbackServer::start().await?;
    let config = BrowserConfig::builder()
        .browser(Browser::Firefox)
        .binary_location(firefox_path.display().to_string())
        .headless(true)
        .build()?;

    let mut sb = Box::pin(BaseCase::new(config)).await?;
    let outcome: Result<()> = async {
        sb.open(&server.base_url()).await?;
        let audit = sb
            .execute_script(&format!("return {NAVIGATOR_AUDIT_JS};"))
            .await?;
        let ua = require_non_empty_str(&audit, "userAgent", "geckodriver Firefox audit")?;
        require_contains(ua, "Firefox", "geckodriver Firefox UA")?;
        require(
            audit.get("hasChrome").and_then(serde_json::Value::as_bool) == Some(false),
            "geckodriver Firefox must not expose window.chrome",
        )?;
        Ok(())
    }
    .await;

    let _ = sb.quit().await;
    outcome
}
