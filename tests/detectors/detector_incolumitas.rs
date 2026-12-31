//! Live `bot.incolumitas.com` JSON detector verification under Pure CDP Chrome.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::sb_cdp::human::Behavior;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::client::{PageFingerprintExt, StealthLayer};
use serde_json::Value;

const INCOLUMITAS_URL: &str = "https://bot.incolumitas.com/";
const DETECTOR_TIMEOUT: Duration = Duration::from_secs(45);

const INCOLUMITAS_READY_JS: &str = r#"(() => {
    const parsePre = (sel) => {
        const el = document.querySelector(sel);
        if (!el) return null;
        const text = (el.textContent || "").trim();
        if (text.length < 10 || !text.startsWith("{")) return null;
        try {
            const parsed = JSON.parse(text);
            return parsed && typeof parsed === "object" && Object.keys(parsed).length > 0
                ? parsed
                : null;
        } catch (_err) {
            return null;
        }
    };
    return Boolean(parsePre('#new-tests') && parsePre('#detection-tests'));
})()"#;

const NAVIGATOR_SNAPSHOT_JS: &str = r"(() => ({
    webdriver: navigator.webdriver === true,
    userAgent: navigator.userAgent
}))()";

fn is_target_flag(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("webdriver") || lower.contains("headless") || lower.contains("cdp")
}

fn is_metadata_leaf(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "name" | "description" | "note" | "consistent" | "timestamp" | "duration" | "elapsed"
    )
}

fn collect_target_leaves<'a>(prefix: &str, value: &'a Value, out: &mut Vec<(String, &'a Value)>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if is_metadata_leaf(key) {
                    continue;
                }
                let next_path = format!("{prefix}.{key}");
                collect_target_leaves(&next_path, child, out);
            }
        }
        Value::Array(_) => {}
        scalar => {
            if is_target_flag(prefix) {
                out.push((prefix.to_owned(), scalar));
            }
        }
    }
}

fn verify_flag_clean(path: &str, value: &Value) -> Result<()> {
    match value {
        Value::Bool(flagged) => require(
            !*flagged,
            format!("incolumitas flag `{path}` was true (detected as bot)"),
        ),
        Value::String(text) => {
            let lower = text.trim().to_ascii_lowercase();
            let flagged = matches!(
                lower.as_str(),
                "fail" | "failed" | "true" | "detected" | "bot"
            ) || lower.contains("fail")
                || (lower.contains("detected") && !lower.contains("not detected"));
            require(
                !flagged,
                format!("incolumitas flag `{path}` reported `{text}`"),
            )
        }
        Value::Number(num) => {
            let is_zero = num.as_i64() == Some(0) || num.as_u64() == Some(0);
            let is_clean_float = num.as_f64().is_some_and(|score| score <= 0.0);
            require(
                is_zero || is_clean_float,
                format!("incolumitas numeric flag `{path}` was non-zero: {num}"),
            )
        }
        Value::Null | Value::Array(_) | Value::Object(_) => Ok(()),
    }
}

#[tokio::test]
async fn incolumitas_new_and_old_tests_report_clean_automation_flags() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        let layer = StealthLayer::default();
        page.apply_stealth(&layer).await?;
        page.goto(INCOLUMITAS_URL).await?;
        page.with_timeout(DETECTOR_TIMEOUT)
            .wait_for_function(INCOLUMITAS_READY_JS)
            .await?;

        let new_raw = page.locator("#new-tests").text_content().await?;
        let old_raw = page.locator("#detection-tests").text_content().await?;
        let new_json: Value = serde_json::from_str(new_raw.trim()).map_err(|err| {
            SeleniumBaseError::assertion_failed(format!("invalid #new-tests JSON: {err}"))
        })?;
        let old_json: Value = serde_json::from_str(old_raw.trim()).map_err(|err| {
            SeleniumBaseError::assertion_failed(format!("invalid #detection-tests JSON: {err}"))
        })?;

        let mut flags = Vec::new();
        collect_target_leaves("new-tests", &new_json, &mut flags);
        collect_target_leaves("old-tests", &old_json, &mut flags);

        require(
            !flags.is_empty(),
            format!(
                "incolumitas JSON contained no webdriver/headless/cdp flags (new={new_raw}, old={old_raw})"
            ),
        )?;
        for (path, value) in &flags {
            // Legacy 2019 `fpscanner.WEBDRIVER` flags vanilla Chrome 89+ because `'webdriver' in navigator` is true.
            if path.eq_ignore_ascii_case("old-tests.fpscanner.WEBDRIVER") {
                continue;
            }
            verify_flag_clean(path, value)?;
        }

        let nav: Value = page.evaluate(NAVIGATOR_SNAPSHOT_JS).await?;
        let webdriver = nav.get("webdriver").and_then(Value::as_bool).unwrap_or(true);
        require(!webdriver, "navigator.webdriver was true on incolumitas")?;
        let user_agent = require_non_empty_str(&nav, "userAgent", "incolumitas navigator")?;
        require_not_contains_ci(user_agent, "HeadlessChrome", "incolumitas userAgent")
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}

#[tokio::test]
async fn incolumitas_humanized_mouse_and_typing_interaction_stays_clean() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        let layer = StealthLayer::default();
        page.apply_stealth(&layer).await?;
        page.goto(INCOLUMITAS_URL).await?;
        page.with_timeout(DETECTOR_TIMEOUT)
            .wait_for_function(INCOLUMITAS_READY_JS)
            .await?;

        let behavior = Behavior::builder()
            .typing_wpm(78.0)
            .typing_variability(0.32)
            .pointer_speed(1.1)
            .overshoot(0.35)
            .seed(2026)
            .build()?;
        let human = page.human(behavior);

        let user_input = page.locator(r#"input[name="userName"]"#);
        if user_input.count().await? > 0 {
            human.click(&user_input).await?;
            human.type_text(&user_input, "Alex Mercer").await?;
        }
        let email_input = page.locator(r#"input[name="eMail"]"#);
        if email_input.count().await? > 0 {
            human.click(&email_input).await?;
            human.type_text(&email_input, "alex@example.org").await?;
        }
        human.scroll_by(240.0).await?;

        let new_raw = page.locator("#new-tests").text_content().await?;
        let new_json: Value = serde_json::from_str(new_raw.trim()).map_err(|err| {
            SeleniumBaseError::assertion_failed(format!("invalid #new-tests JSON: {err}"))
        })?;
        let mut flags = Vec::new();
        collect_target_leaves("new-tests", &new_json, &mut flags);
        require(
            !flags.is_empty(),
            "incolumitas #new-tests flags disappeared after humanized interaction",
        )?;
        for (path, value) in &flags {
            // Legacy 2019 `fpscanner.WEBDRIVER` flags vanilla Chrome 89+ because `'webdriver' in navigator` is true.
            if path.eq_ignore_ascii_case("old-tests.fpscanner.WEBDRIVER") {
                continue;
            }
            verify_flag_clean(path, value)?;
        }
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res
}
