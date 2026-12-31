//! Live-website tests for persistent identities, WebRTC Shield leak protection, HTTPS supercookie
//! container isolation, and dedicated plugins (`BrowserSession`, `Shield`, `BlockResources`,
//! `AntibotDetector`) against real public sites (`browserleaks.com`, `httpbin.org`, `seleniumbase.io`).

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    launch_options_builder_for, launch_options_for,
};
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use antibot_detector::{AntibotDetector, BotProtectionKind, Cookie as DetectorCookie, Page};
use seleniumbase_rs::plugin_api::PluginSet;
use seleniumbase_rs::sb_cdp::{Browser, ContextOptions};
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_plugin_block_resources::BlockResources;
use seleniumbase_rs_plugin_browser::{BrowserSession, RestoreTabs, SaveOnClose, SessionConfig};
use seleniumbase_rs_plugin_shield::{Level, Shield, ShieldConfig, Toggle, WebRtcMode};
use seleniumbase_rs_stealth::client::{PageFingerprintExt, StealthLayer};
use seleniumbase_rs_stealth::identity::fingerprint::CanvasNoise;
use seleniumbase_rs_stealth::identity::{Fingerprint, OsType};
use serde_json::Value;
use tempfile::TempDir;

const BROWSERLEAKS_CANVAS_URL: &str = "https://browserleaks.com/canvas";
const BROWSERLEAKS_WEBRTC_URL: &str = "https://browserleaks.com/webrtc";
const HTTPBIN_COOKIES_SET_URL: &str = "https://httpbin.org/cookies/set/live_sc_cookie/ctx_a_only";
const HTTPBIN_COOKIES_URL: &str = "https://httpbin.org/cookies";
const HTTPBIN_HEADERS_URL: &str = "https://httpbin.org/headers";
const DEMO_PAGE_URL: &str = "https://seleniumbase.io/demo_page";
const TURNSTILE_URL: &str = "https://seleniumbase.io/apps/turnstile";
const LIVE_TIMEOUT: Duration = Duration::from_secs(35);

const CANVAS_SIG_READY_JS: &str = r##"(() => {
    const el = document.querySelector("#canvas-signature, #crc, .signature, td[data-signature]");
    if (el && (el.innerText || "").trim().length >= 6) return true;
    const body = document.body ? document.body.innerText : "";
    return /Signature\s+[0-9A-Fa-f]{6,}/.test(body);
})()"##;

const CANVAS_SIG_EXTRACT_JS: &str = r##"(() => {
    const el = document.querySelector("#canvas-signature, #crc, .signature, td[data-signature]");
    if (el && (el.innerText || "").trim().length >= 6) {
        return (el.innerText || "").trim();
    }
    const body = document.body ? document.body.innerText : "";
    const m = body.match(/Signature\s+([0-9A-Fa-f]{6,})/);
    return m ? m[1] : "";
})()"##;

const WEBRTC_READY_JS: &str = r#"(() => {
    const body = document.body ? document.body.innerText : "";
    return body.includes("WebRTC") && (body.includes("Local IP") || body.includes("Public IP") || body.includes("RTCPeerConnection"));
})()"#;

fn plugin_err(err: impl std::fmt::Display) -> SeleniumBaseError {
    SeleniumBaseError::invalid_config(format!("plugin error: {err}"))
}

#[tokio::test]
async fn live_browserleaks_canvas_identity_persists_across_restart_and_diverges_across_containers()
-> Result<()> {
    let temp = TempDir::new()?;
    let profile_dir = temp.path().join("profile-a");
    let persona_path = temp.path().join("persona-a.json");

    let persona_a = Fingerprint::windows_desktop()
        .to_builder()
        .timezone("America/Chicago")
        .locale("en-US")
        .canvas_noise(CanvasNoise::Persistent)
        .seed(90_001)
        .build()?;
    let persona_b = Fingerprint::macos_desktop()
        .to_builder()
        .timezone("Europe/Berlin")
        .locale("de-DE")
        .canvas_noise(CanvasNoise::Persistent)
        .seed(90_002)
        .build()?;
    std::fs::write(&persona_path, serde_json::to_string_pretty(&persona_a)?)?;

    // Launch 1: measure BrowserLeaks Canvas signature for Persona A.
    let sig_a1 = {
        let layer_a = StealthLayer::new(persona_a);
        let opts = launch_options_builder_for(None)
            .user_data_dir(&profile_dir)
            .build()?;
        let browser = Browser::launch(opts).await?;
        let outcome = async {
            let page = browser.new_page().await?;
            page.apply_stealth(&layer_a).await?;
            page.goto(BROWSERLEAKS_CANVAS_URL).await?;
            page.with_timeout(LIVE_TIMEOUT)
                .wait_for_function(CANVAS_SIG_READY_JS)
                .await?;
            let sig: String = page.evaluate_as(CANVAS_SIG_EXTRACT_JS).await?;
            require(
                sig.len() >= 6,
                format!("browserleaks/canvas did not render signature: `{sig}`"),
            )?;
            Ok::<String, SeleniumBaseError>(sig)
        }
        .await;
        let close_res = browser.close().await;
        let sig = outcome?;
        close_res?;
        sig
    };

    // Launch 2: reload Persona A from disk + same profile_dir, and compare with isolated Container B.
    let reloaded_a: Fingerprint = serde_json::from_str(&std::fs::read_to_string(&persona_path)?)?;
    let (sig_a2, sig_b) = {
        let layer_a = StealthLayer::new(reloaded_a);
        let layer_b = StealthLayer::new(persona_b);
        let opts = launch_options_builder_for(None)
            .user_data_dir(&profile_dir)
            .build()?;
        let browser = Browser::launch(opts).await?;
        let ctx_b = browser.new_context_with(ContextOptions::new()).await?;
        let outcome = async {
            let page_a = browser.new_page().await?;
            page_a.apply_stealth(&layer_a).await?;
            page_a.goto(BROWSERLEAKS_CANVAS_URL).await?;
            page_a
                .with_timeout(LIVE_TIMEOUT)
                .wait_for_function(CANVAS_SIG_READY_JS)
                .await?;
            let a2: String = page_a.evaluate_as(CANVAS_SIG_EXTRACT_JS).await?;

            let page_b = ctx_b.new_page().await?;
            page_b.apply_stealth(&layer_b).await?;
            page_b.goto(BROWSERLEAKS_CANVAS_URL).await?;
            page_b
                .with_timeout(LIVE_TIMEOUT)
                .wait_for_function(CANVAS_SIG_READY_JS)
                .await?;
            let b: String = page_b.evaluate_as(CANVAS_SIG_EXTRACT_JS).await?;
            Ok::<(String, String), SeleniumBaseError>((a2, b))
        }
        .await;
        if let Err(err) = ctx_b.dispose().await {
            tracing::debug!(%err, "dispose ctx_b");
        }
        let close_res = browser.close().await;
        let pair = outcome?;
        close_res?;
        pair
    };

    require(
        sig_a1 == sig_a2,
        format!(
            "persistent identity Canvas signature drifted on live browserleaks.com/canvas: launch1=`{sig_a1}`, launch2=`{sig_a2}`"
        ),
    )?;
    require(
        sig_a1 != sig_b && sig_b.len() >= 6,
        format!(
            "isolated Container B collided with Container A on live browserleaks.com/canvas: A=`{sig_a1}`, B=`{sig_b}`"
        ),
    )?;
    Ok(())
}

#[tokio::test]
async fn live_browserleaks_webrtc_with_shield_plugin_exposes_zero_private_ipv4s() -> Result<()> {
    let shield = Shield::new(
        ShieldConfig::new()
            .level(Level::Strict)
            .webrtc(WebRtcMode::RelayOnly)
            .block_third_party_cookies(Toggle::Enabled)
            .ephemeral_profile(Toggle::Enabled),
    )
    .map_err(plugin_err)?;
    let plugins = PluginSet::strict().with(shield).map_err(plugin_err)?;
    let browser =
        Browser::launch(launch_options_builder_for(None).plugins(plugins).build()?).await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.goto(BROWSERLEAKS_WEBRTC_URL).await?;
        page.with_timeout(LIVE_TIMEOUT)
            .wait_for_function(WEBRTC_READY_JS)
            .await?;

        let leaked_ips: Vec<String> = page
            .evaluate_as(
                r#"(() => {
                    const text = document.body ? document.body.innerText : "";
                    const re = /\b((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3})\b/g;
                    return Array.from(new Set(text.match(re) || []));
                })()"#,
            )
            .await?;
        require(
            leaked_ips.is_empty(),
            format!("Shield plugin leaked private RFC1918 IPv4s on browserleaks.com/webrtc: {leaked_ips:?}"),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

async fn verify_live_https_demo_storage_isolation(
    page_a: &seleniumbase_rs::sb_cdp::Page,
    page_b: &seleniumbase_rs::sb_cdp::Page,
) -> Result<()> {
    page_a.goto(DEMO_PAGE_URL).await?;
    page_a
        .evaluate(
            r#"(async () => {
                localStorage.setItem("live_sc_key", "ctx_a_demo_secret");
                await new Promise((resolve, reject) => {
                    const req = indexedDB.open("live_sc_db", 1);
                    req.onupgradeneeded = () => req.result.createObjectStore("kv");
                    req.onsuccess = () => {
                        const tx = req.result.transaction("kv", "readwrite");
                        tx.objectStore("kv").put("ctx_a_idb", "k");
                        tx.oncomplete = () => { req.result.close(); resolve(true); };
                        tx.onerror = () => reject(tx.error);
                    };
                    req.onerror = () => reject(req.error);
                });
                if (typeof caches !== "undefined") {
                    const c = await caches.open("live_sc_cache");
                    await c.put("/demo-token", new Response("ctx_a_cache"));
                }
            })()"#,
        )
        .await?;

    page_b.goto(DEMO_PAGE_URL).await?;
    let b_leak: Value = page_b
        .evaluate(
            r#"(async () => {
                const ls = localStorage.getItem("live_sc_key");
                const idb = await new Promise((resolve) => {
                    const req = indexedDB.open("live_sc_db", 1);
                    req.onupgradeneeded = () => req.result.createObjectStore("kv");
                    req.onsuccess = () => {
                        const tx = req.result.transaction("kv", "readonly");
                        const g = tx.objectStore("kv").get("k");
                        g.onsuccess = () => { req.result.close(); resolve(g.result ?? null); };
                        g.onerror = () => { req.result.close(); resolve(null); };
                    };
                    req.onerror = () => resolve(null);
                });
                let cacheVal = null;
                if (typeof caches !== "undefined") {
                    const c = await caches.open("live_sc_cache");
                    const m = await c.match("/demo-token");
                    if (m) cacheVal = await m.text();
                }
                return { ls, idb, cacheVal };
            })()"#,
        )
        .await?;
    require(
        b_leak["ls"].is_null() && b_leak["idb"].is_null() && b_leak["cacheVal"].is_null(),
        format!("Context B leaked live HTTPS storage from Context A on seleniumbase.io: {b_leak}"),
    )
}

#[tokio::test]
async fn live_https_supercookie_and_storage_isolation_between_contexts_on_real_sites() -> Result<()>
{
    let browser = Browser::launch(launch_options_for(None)?).await?;
    let ctx_a = browser.new_context_with(ContextOptions::new()).await?;
    let ctx_b = browser.new_context_with(ContextOptions::new()).await?;

    let outcome: Result<()> = async {
        let fp = Fingerprint::builder()
            .os_type(OsType::Windows)
            .seed(31_337)
            .build()?;
        let layer = StealthLayer::new(fp);

        let page_a = ctx_a.new_page().await?;
        page_a.apply_stealth(&layer).await?;
        let page_b = ctx_b.new_page().await?;

        // 1. Live HTTPS header parity on httpbin.org/headers.
        page_a.goto(HTTPBIN_HEADERS_URL).await?;
        let httpbin_body: String = page_a
            .evaluate_as("document.body ? document.body.innerText : ''")
            .await?;
        let parsed_headers: Value = serde_json::from_str(httpbin_body.trim()).map_err(|err| {
            SeleniumBaseError::assertion_failed(format!("httpbin/headers invalid JSON: {err}"))
        })?;
        let wire_ua = parsed_headers["headers"]["User-Agent"]
            .as_str()
            .unwrap_or("");
        let js_ua: String = page_a.evaluate_as("navigator.userAgent").await?;
        require(
            !wire_ua.is_empty() && wire_ua == js_ua,
            format!("live HTTPS header UA `{wire_ua}` != JS UA `{js_ua}`"),
        )?;
        require_not_contains_ci(wire_ua, "HeadlessChrome", "live httpbin User-Agent")?;

        // 2. Live HTTPS cookie isolation across contexts on httpbin.org.
        page_a.goto(HTTPBIN_COOKIES_SET_URL).await?;
        let a_cookies: String = page_a
            .evaluate_as("document.body ? document.body.innerText : ''")
            .await?;
        require_contains(&a_cookies, "ctx_a_only", "Context A live httpbin cookie")?;

        page_b.goto(HTTPBIN_COOKIES_URL).await?;
        let b_cookies: String = page_b
            .evaluate_as("document.body ? document.body.innerText : ''")
            .await?;
        require_not_contains_ci(
            &b_cookies,
            "ctx_a_only",
            "Context B live httpbin cookie isolation",
        )?;

        verify_live_https_demo_storage_isolation(&page_a, &page_b).await
    }
    .await;

    if let Err(err) = ctx_a.dispose().await {
        tracing::debug!(%err, "dispose ctx_a");
    }
    if let Err(err) = ctx_b.dispose().await {
        tracing::debug!(%err, "dispose ctx_b");
    }
    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn live_plugins_browser_session_block_resources_and_antibot_detector_on_real_sites()
-> Result<()> {
    let session_dir = TempDir::new()?;
    let make_session_plugins = || -> Result<PluginSet> {
        let mut cfg = SessionConfig::builder()
            .container("live-site-container")
            .save_on_close(SaveOnClose::Enabled)
            .restore_tabs(RestoreTabs::Disabled)
            .build()
            .map_err(plugin_err)?;
        cfg.session_dir = Some(session_dir.path().to_path_buf());
        let plugin = BrowserSession::new(cfg).map_err(plugin_err)?;
        PluginSet::strict().with(plugin).map_err(plugin_err)
    };

    // 1. BrowserSession plugin persists live HTTPS storage across browser restarts on seleniumbase.io.
    {
        let browser = Browser::launch(
            launch_options_builder_for(None)
                .plugins(make_session_plugins()?)
                .build()?,
        )
        .await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(DEMO_PAGE_URL).await?;
            page.evaluate(
                "localStorage.setItem('live_plugin_key', 'persisted_on_https'); \
                 document.cookie = 'live_plugin_cookie=https_box_7; max-age=3600; path=/';",
            )
            .await?;
            // Re-navigate so BrowserSession's `after_navigate` hook snapshots the updated localStorage.
            page.goto(DEMO_PAGE_URL).await?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    {
        let browser = Browser::launch(
            launch_options_builder_for(None)
                .plugins(make_session_plugins()?)
                .build()?,
        )
        .await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(DEMO_PAGE_URL).await?;
            let ls: Option<String> = page
                .evaluate_as("localStorage.getItem('live_plugin_key')")
                .await?;
            let cookies: String = page.evaluate_as("document.cookie").await?;
            require(
                ls.as_deref() == Some("persisted_on_https")
                    && cookies.contains("live_plugin_cookie=https_box_7"),
                format!(
                    "BrowserSession plugin failed live HTTPS restore: ls={ls:?}, cookies={cookies}"
                ),
            )?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    // 2. BlockResources plugin blocks images on live seleniumbase.io/demo_page while keeping DOM intact.
    {
        let plugins = PluginSet::new()
            .with(BlockResources::images_and_fonts())
            .map_err(plugin_err)?;
        let browser =
            Browser::launch(launch_options_builder_for(None).plugins(plugins).build()?).await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(DEMO_PAGE_URL).await?;
            let heading = page.locator("h1").text().await?;
            require_contains(&heading, "Demo Page", "demo_page heading under BlockResources")?;

            // 3. AntibotDetector classifies live Turnstile page as Cloudflare.
            page.goto(TURNSTILE_URL).await?;
            let html = page.content().await?;
            let raw_cookies = page.cookies().all().await?;
            let det_cookies: Vec<DetectorCookie> = raw_cookies
                .into_iter()
                .map(|c| DetectorCookie::new(c.name, c.value))
                .collect();
            let det_page = Page::new(&html).with_cookies(det_cookies);
            let detected = AntibotDetector::new().detect(&det_page).map_err(plugin_err)?;
            require(
                detected
                    .iter()
                    .any(|r| r.provider == BotProtectionKind::Cloudflare),
                format!("AntibotDetector did not classify live Turnstile page as Cloudflare: {detected:?}"),
            )?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    Ok(())
}
