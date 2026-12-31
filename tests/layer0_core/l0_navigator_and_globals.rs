//! Layer 0 Pure CDP audit for navigator fields, automation globals, and native `toString`.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::NAVIGATOR_AUDIT_JS;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use serde_json::Value;

fn verify_navigator_audit(audit: &Value) -> Result<()> {
    require(
        audit.get("webdriver").and_then(Value::as_bool) == Some(false),
        format!("expected navigator.webdriver == false, got {audit}"),
    )?;

    let window_leaks = audit
        .get("windowLeaks")
        .and_then(Value::as_array)
        .ok_or_else(|| SeleniumBaseError::assertion_failed("missing windowLeaks array"))?;
    require(
        window_leaks.is_empty(),
        format!("detected automation globals on window: {window_leaks:?}"),
    )?;

    let document_leaks = audit
        .get("documentLeaks")
        .and_then(Value::as_array)
        .ok_or_else(|| SeleniumBaseError::assertion_failed("missing documentLeaks array"))?;
    require(
        document_leaks.is_empty(),
        format!("detected automation globals on document: {document_leaks:?}"),
    )?;

    require(
        audit.get("hasChrome").and_then(Value::as_bool) == Some(true),
        format!("expected window.chrome object to exist, got {audit}"),
    )?;

    let plugins_len = audit
        .get("pluginsLength")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    require(
        plugins_len > 0,
        format!("expected navigator.plugins.length > 0, got {plugins_len}"),
    )?;

    let languages = audit
        .get("languages")
        .and_then(Value::as_array)
        .ok_or_else(|| SeleniumBaseError::assertion_failed("missing languages array"))?;
    require(
        !languages.is_empty(),
        "expected navigator.languages to be non-empty",
    )?;

    let cores = audit
        .get("hardwareConcurrency")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    require(
        cores > 0,
        format!("expected navigator.hardwareConcurrency > 0, got {cores}"),
    )?;

    let user_agent = require_non_empty_str(audit, "userAgent", "navigator audit")?;
    require_not_contains_ci(user_agent, "HeadlessChrome", "navigator.userAgent")?;

    let perms_to_string = require_non_empty_str(audit, "permsToString", "navigator audit")?;
    require_contains(
        perms_to_string,
        "[native code]",
        "navigator.permissions.query.toString()",
    )?;

    Ok(())
}

#[tokio::test]
async fn pure_cdp_navigator_and_globals_pass_stealth_audit() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.goto(server.base_url()).await?;
        let audit = page.evaluate(NAVIGATOR_AUDIT_JS).await?;
        verify_navigator_audit(&audit)
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
