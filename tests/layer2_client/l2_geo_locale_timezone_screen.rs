//! Layer 2 live Chrome timezone, locale, desktop screen geometry, and media-query coherence tests.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::GEO_LOCALE_SCREEN_JS;
use advanced_undetected_seleniumbase_rs_testing::{require, require_non_empty_str};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::client::{
    LaunchOptionsFingerprintExt, PageFingerprintExt, StealthLayer,
};
use seleniumbase_rs_stealth::identity::{Fingerprint, ScreenSize};
use serde_json::Value;

fn require_i64_field(obj: &Value, key: &str, context: &str) -> Result<i64> {
    obj.get(key).and_then(Value::as_i64).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing i64 `{key}`"))
    })
}

fn require_f64_field(obj: &Value, key: &str, context: &str) -> Result<f64> {
    obj.get(key).and_then(Value::as_f64).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing f64 `{key}`"))
    })
}

fn require_true_flag(obj: &Value, key: &str, context: &str) -> Result<()> {
    let flag = obj.get(key).and_then(Value::as_bool).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing bool `{key}`"))
    })?;
    require(flag, format!("{context}: expected `{key}` to be true"))
}

fn require_false_flag(obj: &Value, key: &str, context: &str) -> Result<()> {
    let flag = obj.get(key).and_then(Value::as_bool).ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{context}: missing bool `{key}`"))
    })?;
    require(!flag, format!("{context}: expected `{key}` to be false"))
}

fn verify_berlin_locale_and_timezone(snapshot: &Value, ctx: &str) -> Result<()> {
    let time_zone = require_non_empty_str(snapshot, "timeZone", ctx)?;
    require(
        time_zone == "Europe/Berlin",
        format!("{ctx}: expected timeZone `Europe/Berlin`, got `{time_zone}`"),
    )?;

    let offset = require_i64_field(snapshot, "timezoneOffset", ctx)?;
    // Europe/Berlin is UTC+1 (-60) in CET and UTC+2 (-120) in CEST.
    require(
        offset == -60 || offset == -120,
        format!("{ctx}: expected Europe/Berlin offset -60 or -120, got {offset}"),
    )?;

    let language = require_non_empty_str(snapshot, "language", ctx)?;
    require(
        language.to_ascii_lowercase().starts_with("de"),
        format!("{ctx}: expected German language tag, got `{language}`"),
    )?;

    let languages = snapshot
        .get("languages")
        .and_then(Value::as_array)
        .ok_or_else(|| SeleniumBaseError::assertion_failed(format!("{ctx}: missing languages")))?;
    let first_lang = languages.first().and_then(Value::as_str).unwrap_or("");
    require(
        first_lang.to_ascii_lowercase().starts_with("de"),
        format!(
            "{ctx}: expected first navigator.languages entry to start with `de`, got `{first_lang}`"
        ),
    )
}

fn verify_desktop_geometry(snapshot: &Value, ctx: &str) -> Result<()> {
    let inner_width = require_i64_field(snapshot, "innerWidth", ctx)?;
    let inner_height = require_i64_field(snapshot, "innerHeight", ctx)?;
    let outer_width = require_i64_field(snapshot, "outerWidth", ctx)?;
    let outer_height = require_i64_field(snapshot, "outerHeight", ctx)?;
    let screen_width = require_i64_field(snapshot, "screenWidth", ctx)?;
    let screen_height = require_i64_field(snapshot, "screenHeight", ctx)?;
    let avail_height = require_i64_field(snapshot, "availHeight", ctx)?;

    require(
        outer_width >= inner_width && inner_width > 0,
        format!("{ctx}: expected outerWidth ({outer_width}) >= innerWidth ({inner_width}) > 0"),
    )?;
    require(
        outer_height >= inner_height && inner_height > 0,
        format!("{ctx}: expected outerHeight ({outer_height}) >= innerHeight ({inner_height}) > 0"),
    )?;
    require(
        screen_width >= inner_width,
        format!("{ctx}: expected screenWidth ({screen_width}) >= innerWidth ({inner_width})"),
    )?;
    require(
        avail_height > 0 && avail_height <= screen_height,
        format!(
            "{ctx}: expected 0 < availHeight ({avail_height}) <= screenHeight ({screen_height})"
        ),
    )?;

    let dpr = require_f64_field(snapshot, "devicePixelRatio", ctx)?;
    require(
        dpr.is_finite() && dpr > 0.0,
        format!("{ctx}: expected finite positive devicePixelRatio, got {dpr}"),
    )?;

    require_true_flag(snapshot, "hoverHover", ctx)?;
    require_true_flag(snapshot, "anyHoverHover", ctx)?;
    require_true_flag(snapshot, "pointerFine", ctx)?;
    require_true_flag(snapshot, "anyPointerFine", ctx)
}

#[tokio::test]
async fn berlin_locale_timezone_and_desktop_geometry_stay_coherent() -> Result<()> {
    let fingerprint = Fingerprint::windows_desktop()
        .to_builder()
        .timezone("Europe/Berlin")
        .locale("de-DE")
        .languages("de-DE,de,en-US,en")
        .accept_languages("de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7")
        .screen(1440, 900)
        .avail_screen(ScreenSize::new(1440, 860))
        .build()
        .map_err(|err| {
            SeleniumBaseError::assertion_failed(format!(
                "failed to build Berlin fingerprint: {err}"
            ))
        })?;
    let layer = StealthLayer::new(fingerprint);

    let server = LoopbackServer::start().await?;
    let options = launch_options_for(None)?.with_stealth(&layer)?;
    let browser = Browser::launch(options).await?;

    let probe_result = async {
        let page = browser.default_page().await?;
        page.apply_stealth(&layer).await?;
        page.goto(&server.base_url()).await?;
        page.evaluate(GEO_LOCALE_SCREEN_JS).await
    }
    .await;

    browser.close().await?;
    let snapshot = probe_result?;

    verify_berlin_locale_and_timezone(&snapshot, "berlin_desktop")?;
    verify_desktop_geometry(&snapshot, "berlin_desktop")
}

#[tokio::test]
async fn mobile_android_persona_exposes_touch_media_queries_and_mobile_viewport() -> Result<()> {
    let fingerprint = Fingerprint::android_mobile()
        .to_builder()
        .timezone("Asia/Tokyo")
        .locale("ja-JP")
        .languages("ja-JP,ja,en")
        .accept_languages("ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7")
        .screen(390, 844)
        .build()?;
    let layer = StealthLayer::new(fingerprint);

    let server = LoopbackServer::start().await?;
    let options = launch_options_for(None)?.with_stealth(&layer)?;
    let browser = Browser::launch(options).await?;

    let probe_result = async {
        let page = browser.default_page().await?;
        page.apply_stealth(&layer).await?;
        page.goto(&server.base_url()).await?;
        page.evaluate(GEO_LOCALE_SCREEN_JS).await
    }
    .await;

    browser.close().await?;
    let snapshot = probe_result?;
    let ctx = "android_mobile";

    let time_zone = require_non_empty_str(&snapshot, "timeZone", ctx)?;
    require(
        time_zone == "Asia/Tokyo",
        format!("{ctx}: expected timeZone `Asia/Tokyo`, got `{time_zone}`"),
    )?;
    require(
        require_i64_field(&snapshot, "timezoneOffset", ctx)? == -540,
        format!("{ctx}: expected Asia/Tokyo offset -540, got {snapshot}"),
    )?;
    let language = require_non_empty_str(&snapshot, "language", ctx)?;
    require(
        language.to_ascii_lowercase().starts_with("ja"),
        format!("{ctx}: expected Japanese language tag, got `{language}`"),
    )?;
    require(
        require_i64_field(&snapshot, "screenWidth", ctx)? == 390
            && require_i64_field(&snapshot, "screenHeight", ctx)? == 844,
        format!("{ctx}: expected mobile screen 390x844, got {snapshot}"),
    )?;

    require_true_flag(&snapshot, "hoverNone", ctx)?;
    require_true_flag(&snapshot, "pointerCoarse", ctx)?;
    require_false_flag(&snapshot, "hoverHover", ctx)?;
    require_false_flag(&snapshot, "pointerFine", ctx)
}
