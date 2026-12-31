//! Live `FingerprintJS` `BotD` detector verification under Pure CDP with `StealthLayer::balanced`.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::client::{LaunchOptionsFingerprintExt, StealthLayer};
use seleniumbase_rs_stealth::identity::OsType;
use serde_json::Value;

const BOTD_URL: &str = "https://fingerprintjs.github.io/BotD/main/";
const DETECTOR_TIMEOUT: Duration = Duration::from_secs(30);

const BOTD_READY_JS: &str = r#"(() => {
    const blocks = Array.from(document.querySelectorAll("pre, code"));
    for (const block of blocks) {
        const text = (block.textContent || "").trim();
        if (text.includes('"bot"') && (text.includes("false") || text.includes("true"))) {
            return true;
        }
    }
    const body = document.body ? document.body.innerText : "";
    return /"bot"\s*:\s*(true|false)/.test(body);
})()"#;

const BOTD_EXTRACT_JS: &str = r#"(() => {
    const blocks = Array.from(document.querySelectorAll("pre, code"));
    for (const block of blocks) {
        const text = (block.textContent || "").trim();
        if (!text.startsWith("{")) continue;
        try {
            const parsed = JSON.parse(text);
            if (parsed && typeof parsed.bot === "boolean") {
                return {
                    found: true,
                    bot: parsed.bot,
                    botKind: parsed.botKind || null,
                    raw: text,
                    webdriver: navigator.webdriver === true,
                    userAgent: navigator.userAgent
                };
            }
        } catch (_err) {}
    }
    const body = document.body ? document.body.innerText : "";
    const match = body.match(/\{[^{}]*"bot"\s*:\s*(true|false)[^{}]*\}/);
    if (match) {
        try {
            const parsed = JSON.parse(match[0]);
            if (typeof parsed.bot === "boolean") {
                return {
                    found: true,
                    bot: parsed.bot,
                    botKind: parsed.botKind || null,
                    raw: match[0],
                    webdriver: navigator.webdriver === true,
                    userAgent: navigator.userAgent
                };
            }
        } catch (_err) {}
    }
    return {
        found: false,
        bot: null,
        botKind: null,
        raw: body.slice(0, 600),
        webdriver: navigator.webdriver === true,
        userAgent: navigator.userAgent
    };
})()"#;

const fn host_os() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::Macos
    } else if cfg!(target_os = "windows") {
        OsType::Windows
    } else {
        OsType::Linux
    }
}

#[tokio::test]
async fn botd_reports_not_a_bot_with_balanced_stealth_layer() -> Result<()> {
    let layer = StealthLayer::balanced(host_os(), 42);
    let options = launch_options_for(None)?.with_stealth(layer)?;
    let browser = Browser::launch(options).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(BOTD_URL).await?;
        page.with_timeout(DETECTOR_TIMEOUT)
            .wait_for_function(BOTD_READY_JS)
            .await?;

        let report: Value = page.evaluate(BOTD_EXTRACT_JS).await?;
        let found = report
            .get("found")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let raw = report
            .get("raw")
            .and_then(Value::as_str)
            .unwrap_or_default();
        require(
            found,
            format!("BotD detection JSON did not render on page: {raw}"),
        )?;

        let bot = report.get("bot").and_then(Value::as_bool).ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!("BotD JSON missing boolean `bot`: {raw}"))
        })?;
        require(!bot, format!("BotD flagged session as bot: {raw}"))?;
        require_not_contains_ci(raw, "\"bot\": true", "BotD output")?;

        let webdriver = report
            .get("webdriver")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        require(!webdriver, "navigator.webdriver was true on BotD page")?;

        let user_agent = require_non_empty_str(&report, "userAgent", "BotD probe")?;
        require_not_contains_ci(user_agent, "HeadlessChrome", "BotD navigator.userAgent")
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}
