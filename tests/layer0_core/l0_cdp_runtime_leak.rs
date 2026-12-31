//! Layer 0 Pure CDP audit for `Runtime.enable` console traps, stack leaks, and `domAutomation`.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::CDP_RUNTIME_LEAK_JS;
use advanced_undetected_seleniumbase_rs_testing::require;
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::Browser;
use serde_json::Value;

fn verify_runtime_probe(probe: &Value) -> Result<()> {
    let console_triggered = probe.get("consoleGetterTriggered").and_then(Value::as_bool);
    let doc_webdriver_null = probe.get("docWebdriverAttr").is_some_and(Value::is_null);
    let has_dom_automation = probe.get("hasDomAutomation").and_then(Value::as_bool);
    let stack_has_cdp = probe.get("stackHasCdpSourceUrl").and_then(Value::as_bool);

    tracing::info!(
        ?console_triggered,
        doc_webdriver_null,
        ?has_dom_automation,
        ?stack_has_cdp,
        "CDP runtime leak probe completed"
    );

    require(
        doc_webdriver_null,
        format!("expected documentElement[webdriver] to be null, got {probe}"),
    )?;
    require(
        has_dom_automation == Some(false),
        format!("expected domAutomation globals to be absent, got {probe}"),
    )?;
    require(
        stack_has_cdp == Some(false),
        format!("detected CDP evaluation source URL in Error.stack: {probe}"),
    )?;
    require(
        console_triggered == Some(false),
        format!("Runtime.enable console getter trap fired: {probe}"),
    )?;

    Ok(())
}

#[tokio::test]
async fn pure_cdp_avoids_runtime_console_and_stack_leaks() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.goto(server.base_url()).await?;
        let probe = page.evaluate(CDP_RUNTIME_LEAK_JS).await?;
        verify_runtime_probe(&probe)
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
