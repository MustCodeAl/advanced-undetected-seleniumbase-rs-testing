//! Layer 2 low-level vs high-level spoofing and cross-level leak detection tests.
//!
//! Verifies that low-level protocol/wire overrides (HTTP headers, CDP Emulation, layout engine
//! CSS media queries, child realms) and high-level JS evasions (`StealthLayer`, `StealthScriptBundle`)
//! agree with zero leaks between levels.

use advanced_undetected_seleniumbase_rs_testing::browsers::headless_from_env;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs_stealth::prelude::{
    LaunchOptionsFingerprintExt, OsType, PageFingerprintExt, StealthLayer,
};

const CROSS_LEVEL_LEAK_JS: &str = r#"(async () => {
    const res = await fetch("/echo-headers");
    const wireHeaders = await res.json();

    const ownNavKeys = Object.getOwnPropertyNames(navigator);
    const protoDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver");
    const webdriverToString = protoDesc && protoDesc.get
        ? Function.prototype.toString.call(protoDesc.get)
        : "";

    const frame = document.createElement("iframe");
    frame.srcdoc = "<!doctype html><p>realm</p>";
    document.body.appendChild(frame);
    await new Promise((resolve) => setTimeout(resolve, 120));

    const glCanvas = document.createElement("canvas");
    const gl = glCanvas.getContext("webgl") || glCanvas.getContext("experimental-webgl");
    let unmaskedRenderer = null;
    if (gl) {
        const ext = gl.getExtension("WEBGL_debug_renderer_info");
        if (ext) {
            unmaskedRenderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
        }
    }

    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    const janOffset = new Date(Date.UTC(2026, 0, 15, 12, 0, 0)).getTimezoneOffset();
    const julOffset = new Date(Date.UTC(2026, 6, 15, 12, 0, 0)).getTimezoneOffset();

    return {
        wireUa: wireHeaders["user-agent"] || "",
        wireAcceptLang: wireHeaders["accept-language"] || "",
        wireSecChUa: wireHeaders["sec-ch-ua"] || "",
        wireSecChPlatform: wireHeaders["sec-ch-ua-platform"] || "",
        jsUa: navigator.userAgent,
        jsPlatform: navigator.platform,
        jsLang: navigator.language,
        jsLanguages: Array.from(navigator.languages || []),
        jsWebdriver: navigator.webdriver === true,
        ownNavHasWebdriver: ownNavKeys.includes("webdriver"),
        ownNavHasUserAgent: ownNavKeys.includes("userAgent"),
        webdriverToString,
        frameUa: frame.contentWindow.navigator.userAgent,
        framePlatform: frame.contentWindow.navigator.platform,
        frameWebdriver: frame.contentWindow.navigator.webdriver === true,
        timeZone: tz,
        janOffset,
        julOffset,
        unmaskedRenderer,
        innerWidth: window.innerWidth,
        screenWidth: window.screen.width,
        dpr: window.devicePixelRatio,
        cssMatchesWidth: window.matchMedia(`(min-width: ${Math.max(1, window.innerWidth - 1)}px)`).matches
    };
})()"#;

#[tokio::test]
async fn low_level_cdp_emulation_spoofs_match_wire_headers_and_js() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let opts = LaunchOptions::builder()
        .headless(headless_from_env())
        .build()?;
    let browser = Browser::launch(opts).await?;
    let page = browser.new_page().await?;

    let outcome: Result<()> = async {
        page.emulation().timezone("Europe/Berlin").await?;
        page.emulation().locale("de-DE").await?;
        page.goto(&server.base_url()).await?;

        let snap = page.evaluate(CROSS_LEVEL_LEAK_JS).await?;
        let wire_ua = require_non_empty_str(&snap, "wireUa", "low-level wire UA")?;
        let js_ua = require_non_empty_str(&snap, "jsUa", "low-level JS UA")?;
        require(
            wire_ua == js_ua,
            format!("low-level HTTP User-Agent leaked mismatch vs JS: `{wire_ua}` != `{js_ua}`"),
        )?;
        require_not_contains_ci(wire_ua, "HeadlessChrome", "low-level wire UA")?;
        require(
            require_non_empty_str(&snap, "timeZone", "low-level tz")? == "Europe/Berlin",
            format!("CDP Emulation timezone mismatch: {snap}"),
        )?;
        require(
            snap.get("janOffset").and_then(serde_json::Value::as_i64) == Some(-60),
            format!("Europe/Berlin January getTimezoneOffset must be -60: {snap}"),
        )?;
        require(
            snap.get("julOffset").and_then(serde_json::Value::as_i64) == Some(-120),
            format!("Europe/Berlin July getTimezoneOffset must be -120: {snap}"),
        )?;
        let js_lang = require_non_empty_str(&snap, "jsLang", "low-level locale")?;
        require_contains(js_lang, "de", "CDP Emulation locale")?;
        require(
            snap.get("frameUa").and_then(serde_json::Value::as_str) == Some(js_ua),
            format!("iframe UA leaked mismatch vs main window: {snap}"),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn high_level_stealth_layer_has_zero_wire_realm_prototype_or_gpu_leaks() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let layer = StealthLayer::strict(OsType::Windows, 8080);

    let opts = LaunchOptions::builder()
        .headless(headless_from_env())
        .build()?
        .with_stealth(&layer)?;
    let browser = Browser::launch(opts).await?;
    let page = browser.new_page().await?;
    page.apply_stealth(&layer).await?;

    let outcome: Result<()> = async {
        page.goto(&server.base_url()).await?;
        let snap = page.evaluate(CROSS_LEVEL_LEAK_JS).await?;

        let wire_ua = require_non_empty_str(&snap, "wireUa", "high-level wire UA")?;
        let js_ua = require_non_empty_str(&snap, "jsUa", "high-level JS UA")?;
        require(
            wire_ua == js_ua,
            format!(
                "cross-level UA leak between HTTP header and JS navigator: `{wire_ua}` != `{js_ua}`"
            ),
        )?;
        require_not_contains_ci(wire_ua, "HeadlessChrome", "high-level wire UA")?;
        require_contains(js_ua, "Windows", "Windows persona UA")?;

        let wire_platform = snap
            .get("wireSecChPlatform")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !wire_platform.is_empty() {
            require_contains(
                wire_platform,
                "Windows",
                "wire Sec-CH-UA-Platform vs Windows persona",
            )?;
        }

        require(
            snap.get("jsWebdriver").and_then(serde_json::Value::as_bool) == Some(false),
            format!("main window leaked navigator.webdriver: {snap}"),
        )?;
        require(
            snap.get("frameWebdriver")
                .and_then(serde_json::Value::as_bool)
                == Some(false),
            format!("iframe realm leaked navigator.webdriver: {snap}"),
        )?;
        require(
            snap.get("frameUa").and_then(serde_json::Value::as_str) == Some(js_ua),
            format!("iframe realm leaked host UA instead of spoofed UA: {snap}"),
        )?;
        require(
            snap.get("framePlatform")
                .and_then(serde_json::Value::as_str)
                == snap.get("jsPlatform").and_then(serde_json::Value::as_str),
            format!("iframe realm leaked host platform: {snap}"),
        )?;
        require(
            snap.get("ownNavHasWebdriver")
                .and_then(serde_json::Value::as_bool)
                == Some(false),
            "webdriver must not be defined as an own property on navigator instance",
        )?;
        require(
            snap.get("ownNavHasUserAgent")
                .and_then(serde_json::Value::as_bool)
                == Some(false),
            "userAgent must not be defined as an own property on navigator instance",
        )?;
        let to_str = snap
            .get("webdriverToString")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !to_str.is_empty() {
            require_contains(to_str, "[native code]", "webdriver getter toString")?;
        }

        if let Some(renderer) = snap
            .get("unmaskedRenderer")
            .and_then(serde_json::Value::as_str)
        {
            require_not_contains_ci(
                renderer,
                "Apple M",
                "Windows persona WebGL renderer must not leak host Apple Silicon GPU",
            )?;
        }

        require(
            snap.get("cssMatchesWidth")
                .and_then(serde_json::Value::as_bool)
                == Some(true),
            format!("CSS media query width disagreed with window.innerWidth: {snap}"),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
