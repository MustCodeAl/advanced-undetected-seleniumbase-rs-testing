//! Layer 2 low-level vs high-level spoofing and cross-level leak detection tests.
//!
//! Verifies that low-level protocol/wire overrides (HTTP headers, CDP Emulation, layout engine
//! CSS media queries, child realms) and high-level JS evasions (`StealthLayer`, `StealthScriptBundle`)
//! agree with zero leaks between levels.

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    headless_from_env, launch_options_for,
};
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::prelude::{
    Fingerprint, LaunchOptionsFingerprintExt, OsType, PageFingerprintExt, StealthLayer,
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

const DESCRIPTOR_AND_WORKER_TZ_JS: &str = r#"(async () => {
    const webdriverDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver");
    const getterNames = [
        "webdriver",
        "userAgent",
        "platform",
        "languages",
        "hardwareConcurrency",
        "plugins",
        "vendor"
    ];
    const getterToStrings = {};
    for (const name of getterNames) {
        const desc = Object.getOwnPropertyDescriptor(Navigator.prototype, name);
        getterToStrings[name] = desc && typeof desc.get === "function"
            ? Function.prototype.toString.call(desc.get)
            : null;
    }
    const permQueryToString = navigator.permissions && navigator.permissions.query
        ? Function.prototype.toString.call(navigator.permissions.query)
        : null;
    const fnToStringSelf = Function.prototype.toString.call(Function.prototype.toString);

    const worker = await new Promise((resolve, reject) => {
        const w = new Worker("/worker.js");
        const timer = setTimeout(() => { w.terminate(); reject(new Error("worker timeout")); }, 5000);
        w.onmessage = (ev) => { clearTimeout(timer); w.terminate(); resolve(ev.data); };
        w.onerror = (err) => { clearTimeout(timer); w.terminate(); reject(err); };
        w.postMessage("go");
    });

    return {
        webdriverValue: navigator.webdriver,
        ownNavHasWebdriver: Object.prototype.hasOwnProperty.call(navigator, "webdriver"),
        webdriverDesc: webdriverDesc ? {
            hasGetter: typeof webdriverDesc.get === "function",
            hasSetter: typeof webdriverDesc.set === "function",
            enumerable: Boolean(webdriverDesc.enumerable),
            configurable: Boolean(webdriverDesc.configurable)
        } : null,
        getterToStrings,
        permQueryToString,
        fnToStringSelf,
        mainTz: {
            timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            timezoneOffset: new Date().getTimezoneOffset(),
            janOffset: new Date(Date.UTC(2026, 0, 15, 12, 0, 0)).getTimezoneOffset(),
            julOffset: new Date(Date.UTC(2026, 6, 15, 12, 0, 0)).getTimezoneOffset()
        },
        workerTz: {
            timeZone: worker.timeZone,
            timezoneOffset: worker.timezoneOffset,
            janOffset: worker.janOffset,
            julOffset: worker.julOffset
        }
    };
})()"#;

fn verify_native_descriptors(snap: &serde_json::Value) -> Result<()> {
    require(
        snap.get("webdriverValue")
            .and_then(serde_json::Value::as_bool)
            == Some(false),
        format!("navigator.webdriver must evaluate to false: {snap}"),
    )?;
    require(
        snap.get("ownNavHasWebdriver")
            .and_then(serde_json::Value::as_bool)
            == Some(false),
        "navigator must not carry an own `webdriver` property",
    )?;

    let desc = snap.get("webdriverDesc").ok_or_else(|| {
        SeleniumBaseError::assertion_failed(
            "missing Navigator.prototype webdriver descriptor in probe",
        )
    })?;
    require(
        desc.get("hasGetter").and_then(serde_json::Value::as_bool) == Some(true)
            && desc.get("hasSetter").and_then(serde_json::Value::as_bool) == Some(false)
            && desc.get("enumerable").and_then(serde_json::Value::as_bool) == Some(true)
            && desc
                .get("configurable")
                .and_then(serde_json::Value::as_bool)
                == Some(true),
        format!("Navigator.prototype webdriver descriptor shape drifted: {desc}"),
    )?;

    let to_strings = snap
        .get("getterToStrings")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| SeleniumBaseError::assertion_failed("missing getterToStrings map"))?;
    for (prop, raw) in to_strings {
        let rendered = raw.as_str().ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!(
                "Navigator.prototype.{prop} missing getter function"
            ))
        })?;
        require_contains(
            rendered,
            "[native code]",
            &format!("Navigator.prototype.{prop} getter toString"),
        )?;
        require_not_contains_ci(
            rendered,
            "return",
            &format!("Navigator.prototype.{prop} getter body leaked JS source"),
        )?;
    }

    let perm_str = require_non_empty_str(snap, "permQueryToString", "permissions.query toString")?;
    require_contains(perm_str, "[native code]", "permissions.query toString")?;
    let fn_self = require_non_empty_str(snap, "fnToStringSelf", "Function.prototype.toString")?;
    require_contains(fn_self, "[native code]", "Function.prototype.toString self")
}

fn verify_main_and_worker_timezone(snap: &serde_json::Value) -> Result<()> {
    let main_tz = snap
        .get("mainTz")
        .ok_or_else(|| SeleniumBaseError::assertion_failed("missing mainTz"))?;
    let worker_tz = snap
        .get("workerTz")
        .ok_or_else(|| SeleniumBaseError::assertion_failed("missing workerTz"))?;

    let main_iana = require_non_empty_str(main_tz, "timeZone", "main timeZone")?;
    let worker_iana = require_non_empty_str(worker_tz, "timeZone", "worker timeZone")?;
    require(
        main_iana == "America/New_York" && worker_iana == "America/New_York",
        format!(
            "expected America/New_York in main & worker, got main={main_iana} worker={worker_iana}"
        ),
    )?;

    let main_now = main_tz
        .get("timezoneOffset")
        .and_then(serde_json::Value::as_i64);
    let worker_now = worker_tz
        .get("timezoneOffset")
        .and_then(serde_json::Value::as_i64);
    require(
        main_now.is_some()
            && main_now == worker_now
            && (main_now == Some(300) || main_now == Some(240)),
        format!(
            "main/worker current getTimezoneOffset drifted for America/New_York: main={main_tz} worker={worker_tz}"
        ),
    )?;
    require(
        main_tz.get("janOffset").and_then(serde_json::Value::as_i64) == Some(300)
            && worker_tz
                .get("janOffset")
                .and_then(serde_json::Value::as_i64)
                == Some(300),
        format!(
            "January EST offset must be 300 in main & worker: main={main_tz} worker={worker_tz}"
        ),
    )?;
    require(
        main_tz.get("julOffset").and_then(serde_json::Value::as_i64) == Some(240)
            && worker_tz
                .get("julOffset")
                .and_then(serde_json::Value::as_i64)
                == Some(240),
        format!("July EDT offset must be 240 in main & worker: main={main_tz} worker={worker_tz}"),
    )
}

#[tokio::test]
async fn spoofed_getters_preserve_native_descriptors_and_worker_timezone_offset_parity()
-> Result<()> {
    let server = LoopbackServer::start().await?;
    let fingerprint = Fingerprint::windows_desktop()
        .to_builder()
        .timezone("America/New_York")
        .hardware_concurrency(12)
        .build()?;
    let layer = StealthLayer::new(fingerprint);

    let opts = launch_options_for(None)?.with_stealth(&layer)?;
    let browser = Browser::launch(opts).await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.apply_stealth(&layer).await?;
        page.goto(&server.base_url()).await?;
        let snap = page.evaluate(DESCRIPTOR_AND_WORKER_TZ_JS).await?;
        verify_native_descriptors(&snap)?;
        verify_main_and_worker_timezone(&snap)
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
