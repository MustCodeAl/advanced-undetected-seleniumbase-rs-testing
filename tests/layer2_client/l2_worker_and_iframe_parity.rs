//! Layer 2 live Chrome parity tests across main `window`, `srcdoc` / same-origin iframes, and dedicated `Worker`.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::WORKER_AND_IFRAME_JS;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::client::{
    LaunchOptionsFingerprintExt, PageFingerprintExt, StealthLayer,
};
use seleniumbase_rs_stealth::identity::OsType;
use serde_json::Value;

fn require_section<'a>(root: &'a Value, key: &str) -> Result<&'a Value> {
    root.get(key)
        .filter(|val| val.is_object())
        .ok_or_else(|| SeleniumBaseError::assertion_failed(format!("missing object `{key}`")))
}

fn require_false_flag(obj: &Value, key: &str, context: &str) -> Result<()> {
    let flag = obj.get(key).and_then(Value::as_bool).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing bool `{key}`"))
    })?;
    require(!flag, format!("{context}: expected `{key}` to be false"))
}

fn require_string_array(obj: &Value, key: &str, context: &str) -> Result<Vec<String>> {
    let list = obj.get(key).and_then(Value::as_array).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing array `{key}`"))
    })?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let text = item.as_str().ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!("{context}: non-string entry in `{key}`"))
        })?;
        out.push(text.to_owned());
    }
    require(
        !out.is_empty(),
        format!("{context}: array `{key}` must not be empty"),
    )?;
    Ok(out)
}

#[tokio::test]
async fn balanced_stealth_layer_aligns_main_iframes_and_worker() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let layer = StealthLayer::balanced(OsType::Windows, 1337);
    let options = launch_options_for(None)?.with_stealth(&layer)?;
    let browser = Browser::launch(options).await?;

    let probe_result = async {
        let page = browser.default_page().await?;
        // Re-apply the same layer to pin page and worker versions together.
        page.apply_stealth(&layer).await?;
        page.goto(&server.base_url()).await?;
        page.evaluate(WORKER_AND_IFRAME_JS).await
    }
    .await;

    browser.close().await?;
    let snapshot = probe_result?;

    let main = require_section(&snapshot, "main")?;
    let srcdoc = require_section(&snapshot, "srcdoc")?;
    let same_origin = require_section(&snapshot, "sameOrigin")?;
    let worker = require_section(&snapshot, "worker")?;

    require_false_flag(main, "webdriver", "main")?;
    require_false_flag(srcdoc, "webdriver", "srcdoc")?;
    require_false_flag(same_origin, "webdriver", "sameOrigin")?;

    let main_ua = require_non_empty_str(main, "userAgent", "main")?;
    let main_platform = require_non_empty_str(main, "platform", "main")?;
    let main_tz = require_non_empty_str(main, "timeZone", "main")?;
    let main_langs = require_string_array(main, "languages", "main")?;
    require_not_contains_ci(main_ua, "HeadlessChrome", "main.userAgent")?;

    let srcdoc_ua = require_non_empty_str(srcdoc, "userAgent", "srcdoc")?;
    let srcdoc_platform = require_non_empty_str(srcdoc, "platform", "srcdoc")?;
    require(
        srcdoc_ua == main_ua,
        format!("srcdoc.userAgent `{srcdoc_ua}` != main.userAgent `{main_ua}`"),
    )?;
    require(
        srcdoc_platform == main_platform,
        format!("srcdoc.platform `{srcdoc_platform}` != main.platform `{main_platform}`"),
    )?;

    let same_origin_ua = require_non_empty_str(same_origin, "userAgent", "sameOrigin")?;
    let same_origin_platform = require_non_empty_str(same_origin, "platform", "sameOrigin")?;
    require(
        same_origin_ua == main_ua,
        format!("sameOrigin.userAgent `{same_origin_ua}` != main.userAgent `{main_ua}`"),
    )?;
    require(
        same_origin_platform == main_platform,
        format!("sameOrigin.platform `{same_origin_platform}` != main.platform `{main_platform}`"),
    )?;

    let worker_ua = require_non_empty_str(worker, "userAgent", "worker")?;
    let worker_platform = require_non_empty_str(worker, "platform", "worker")?;
    let worker_tz = require_non_empty_str(worker, "timeZone", "worker")?;
    let worker_langs = require_string_array(worker, "languages", "worker")?;

    require(
        worker_ua == main_ua,
        format!("worker.userAgent `{worker_ua}` != main.userAgent `{main_ua}`"),
    )?;
    require(
        worker_platform == main_platform,
        format!("worker.platform `{worker_platform}` != main.platform `{main_platform}`"),
    )?;
    require(
        worker_tz == main_tz,
        format!("worker.timeZone `{worker_tz}` != main.timeZone `{main_tz}`"),
    )?;
    require(
        worker_langs == main_langs,
        format!("worker.languages `{worker_langs:?}` != main.languages `{main_langs:?}`"),
    )
}
