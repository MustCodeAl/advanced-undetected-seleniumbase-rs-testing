//! Live `BrowserLeaks` JavaScript telemetry verification under Pure CDP Chrome.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use serde_json::Value;

const BROWSERLEAKS_JS_URL: &str = "https://browserleaks.com/javascript";
const DETECTOR_TIMEOUT: Duration = Duration::from_secs(30);

const BROWSERLEAKS_READY_JS: &str = r#"(() => {
    const rows = Array.from(document.querySelectorAll("table tr"));
    if (rows.length < 10) return false;
    let hasUa = false;
    let hasPlatform = false;
    for (const row of rows) {
        const cells = row.querySelectorAll("th, td");
        if (cells.length < 2) continue;
        const label = (cells[0].innerText || "").trim().toLowerCase();
        const value = (cells[1].innerText || "").trim();
        if (!value) continue;
        if (label.includes("user-agent") || label.includes("useragent")) hasUa = true;
        if (label === "platform" || label.endsWith(".platform")) hasPlatform = true;
    }
    return hasUa && hasPlatform;
})()"#;

const BROWSERLEAKS_EXTRACT_JS: &str = r#"(() => {
    const rows = [];
    for (const row of document.querySelectorAll("table tr")) {
        const cells = row.querySelectorAll("th, td");
        if (cells.length < 2) continue;
        const label = (cells[0].innerText || "").trim();
        const value = (cells[1].innerText || "").trim();
        if (label) {
            rows.push({ label, value });
        }
    }
    return {
        webdriver: navigator.webdriver === true,
        userAgent: navigator.userAgent,
        rows
    };
})()"#;

fn find_row_value<'a>(rows: &'a [Value], predicates: &[&str]) -> Option<&'a str> {
    rows.iter().find_map(|row| {
        let label = row.get("label").and_then(Value::as_str)?;
        let normalized = label.trim().to_ascii_lowercase();
        let matched = predicates
            .iter()
            .any(|needle| normalized == *needle || normalized.ends_with(needle));
        if matched {
            row.get("value").and_then(Value::as_str)
        } else {
            None
        }
    })
}

#[tokio::test]
async fn browserleaks_javascript_reports_clean_navigator_and_telemetry() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(BROWSERLEAKS_JS_URL).await?;
        page.with_timeout(DETECTOR_TIMEOUT)
            .wait_for_function(BROWSERLEAKS_READY_JS)
            .await?;

        let report: Value = page.evaluate(BROWSERLEAKS_EXTRACT_JS).await?;
        let webdriver = report
            .get("webdriver")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        require(
            !webdriver,
            "navigator.webdriver was true on browserleaks.com/javascript",
        )?;

        let direct_ua = require_non_empty_str(&report, "userAgent", "browserleaks probe")?;
        require_not_contains_ci(
            direct_ua,
            "HeadlessChrome",
            "browserleaks navigator.userAgent",
        )?;

        let rows = report
            .get("rows")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed("browserleaks telemetry table rows missing")
            })?;

        let table_ua = find_row_value(rows, &["user-agent", "useragent", ".useragent"])
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed("browserleaks table missing User-Agent row")
            })?;
        require(
            !table_ua.trim().is_empty(),
            "browserleaks rendered User-Agent row was empty",
        )?;
        require_not_contains_ci(table_ua, "HeadlessChrome", "browserleaks table User-Agent")?;

        let table_platform = find_row_value(rows, &["platform", ".platform"]).ok_or_else(|| {
            SeleniumBaseError::assertion_failed("browserleaks table missing Platform row")
        })?;
        require(
            !table_platform.trim().is_empty(),
            "browserleaks rendered Platform row was empty",
        )?;

        if let Some(table_webdriver) = find_row_value(rows, &["webdriver", ".webdriver"]) {
            require(
                !table_webdriver.trim().eq_ignore_ascii_case("true"),
                format!("browserleaks table reported webdriver={table_webdriver}"),
            )?;
        }

        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}
