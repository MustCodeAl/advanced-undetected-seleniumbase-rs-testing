//! Layer 2 live Chrome Canvas 2D, `OffscreenCanvas`, WebGL, and `OfflineAudioContext` stability tests.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::MEDIA_FINGERPRINT_JS;
use advanced_undetected_seleniumbase_rs_testing::{require, require_non_empty_str};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::client::{
    LaunchOptionsFingerprintExt, PageFingerprintExt, StealthLayer,
};
use seleniumbase_rs_stealth::identity::OsType;
use serde_json::Value;

fn require_true_flag(obj: &Value, key: &str, context: &str) -> Result<()> {
    let flag = obj.get(key).and_then(Value::as_bool).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing bool `{key}`"))
    })?;
    require(flag, format!("{context}: expected `{key}` to be true"))
}

fn require_u64_field(obj: &Value, key: &str, context: &str) -> Result<u64> {
    obj.get(key).and_then(Value::as_u64).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing u64 `{key}`"))
    })
}

fn require_f64_field(obj: &Value, key: &str, context: &str) -> Result<f64> {
    obj.get(key).and_then(Value::as_f64).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing f64 `{key}`"))
    })
}

async fn capture_media_snapshot(server: &LoopbackServer, seed: u64) -> Result<Value> {
    let layer = StealthLayer::strict(OsType::Windows, seed);
    let options = launch_options_for(None)?.with_stealth(&layer)?;
    let browser = Browser::launch(options).await?;

    let probe_result = async {
        let page = browser.default_page().await?;
        page.apply_stealth(&layer).await?;
        page.goto(&server.base_url()).await?;
        page.evaluate(MEDIA_FINGERPRINT_JS).await
    }
    .await;

    browser.close().await?;
    probe_result
}

fn verify_media_session(label: &str, snapshot: &Value) -> Result<String> {
    require_true_flag(snapshot, "canvasStable", label)?;
    require_true_flag(snapshot, "offscreenSupported", label)?;

    let canvas_len = require_u64_field(snapshot, "canvasLen", label)?;
    require(
        canvas_len > 100,
        format!("{label}: expected canvasLen > 100, got {canvas_len}"),
    )?;

    let canvas_data = require_non_empty_str(snapshot, "canvas1", label)?;
    require(
        canvas_data.starts_with("data:image/png;base64,"),
        format!("{label}: expected PNG data URL prefix"),
    )?;

    let audio_sum = require_f64_field(snapshot, "audioSum", label)?;
    require(
        audio_sum.is_finite() && audio_sum > 0.0,
        format!("{label}: expected finite positive audioSum, got {audio_sum}"),
    )?;

    if let Some(webgl) = snapshot.get("webgl").filter(|val| val.is_object()) {
        let _vendor = require_non_empty_str(webgl, "vendor", label)?;
        let _renderer = require_non_empty_str(webgl, "renderer", label)?;
        let ext_count = require_u64_field(webgl, "extensionCount", label)?;
        require(
            ext_count > 0,
            format!("{label}: expected WebGL extensionCount > 0, got {ext_count}"),
        )?;
    }

    Ok(canvas_data.to_owned())
}

#[tokio::test]
async fn strict_seeds_keep_within_session_stability_and_diverge_across_seeds() -> Result<()> {
    let server = LoopbackServer::start().await?;

    let first_snapshot = Box::pin(capture_media_snapshot(&server, 101)).await?;
    let first_canvas = verify_media_session("strict_windows_101", &first_snapshot)?;

    let second_snapshot = Box::pin(capture_media_snapshot(&server, 202)).await?;
    let second_canvas = verify_media_session("strict_windows_202", &second_snapshot)?;

    require(
        first_canvas != second_canvas,
        "distinct strict seeds (101 vs 202) must produce distinct canvas data URLs",
    )
}
