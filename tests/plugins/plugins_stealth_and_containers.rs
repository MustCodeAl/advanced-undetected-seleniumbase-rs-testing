//! End-to-end verification of dedicated stealth, privacy, container, proxy, and detector plugins:
//! `Shield`, `BrowserSession` + `ProfileSet`, `ProxyHealth`, `BlockResources`, and `AntibotDetector`.

use std::collections::BTreeSet;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_builder_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::WEBRTC_LEAK_PROBE_JS;
use advanced_undetected_seleniumbase_rs_testing::{require, require_contains};
use antibot_detector::{AntibotDetector, BotProtectionKind, Cookie as DetectorCookie, Page};
use seleniumbase_rs::Result;
use seleniumbase_rs::plugin_api::PluginSet;
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs_plugin_block_resources::BlockResources;
use seleniumbase_rs_plugin_browser::{
    BrowserSession, ProfileSet, RestoreTabs, SaveOnClose, SessionConfig,
};
use seleniumbase_rs_plugin_proxy_health::{
    ProxyHealth, ProxyHealthConfig, ProxyHealthStatus, SignalKind,
};
use seleniumbase_rs_plugin_shield::{Level, Shield, ShieldConfig, Toggle, WebRtcMode};
use serde::Deserialize;
use tempfile::TempDir;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebRtcAudit {
    supported: bool,
    private_ipv4s: Vec<String>,
}

fn plugin_err(err: impl std::fmt::Display) -> seleniumbase_rs::SeleniumBaseError {
    seleniumbase_rs::SeleniumBaseError::invalid_config(format!("plugin error: {err}"))
}

#[test]
fn offline_profile_set_provisions_unique_encrypted_containers_and_plugins() -> Result<()> {
    let temp = TempDir::new()?;
    let session_dir = temp.path().join("sessions");
    let profiles_root = temp.path().join("profiles");
    let key = [0x42_u8; 32];

    let set = ProfileSet::provision("stealth-acct", 4, 2026)
        .map_err(plugin_err)?
        .with_proxies([
            "http://127.0.0.1:8001",
            "http://127.0.0.1:8002",
            "http://127.0.0.1:8003",
            "http://127.0.0.1:8004",
        ])
        .map_err(plugin_err)?
        .with_user_data_dirs(&profiles_root)
        .map_err(plugin_err)?
        .with_session_dir(&session_dir)
        .map_err(plugin_err)?
        .with_encryption_key(key)
        .with_referrer_policy("strict-origin-when-cross-origin")
        .map_err(plugin_err)?;

    let entries = set.entries();
    require(
        entries.len() == 4,
        format!("expected 4 provisioned containers, got {}", entries.len()),
    )?;

    let unique_buckets: BTreeSet<_> = entries.iter().map(|e| e.buckets.clone()).collect();
    require(
        unique_buckets.len() == 4,
        format!(
            "ProfileSet must prevent identity collisions across containers; unique buckets={}",
            unique_buckets.len()
        ),
    )?;

    let saved = set.save_all().map_err(plugin_err)?;
    require(
        saved.len() == 4,
        format!(
            "expected 4 encrypted container bundles saved, got {}",
            saved.len()
        ),
    )?;
    for path in &saved {
        let raw = std::fs::read(path)?;
        let leaked = raw
            .windows(b"127.0.0.1:8001".len())
            .any(|chunk| chunk == b"127.0.0.1:8001");
        require(
            !raw.is_empty() && !leaked,
            format!(
                "encrypted profile bundle leaked plaintext proxy or was empty in {}",
                path.display()
            ),
        )?;
    }

    let plugins = set.into_plugins().map_err(plugin_err)?;
    require(
        plugins.len() == 4,
        format!("expected 4 BrowserSession plugins, got {}", plugins.len()),
    )?;
    Ok(())
}

#[test]
fn offline_proxy_health_degrades_bans_rotates_and_swaps_saved_profile_proxy() -> Result<()> {
    let mut cfg = ProxyHealthConfig::default();
    cfg.proxies = vec![
        "http://proxy-1.local:8080".to_owned(),
        "http://proxy-2.local:8080".to_owned(),
    ];
    cfg.degrade_threshold = 1;
    cfg.ban_threshold = 2;
    cfg.base_backoff_ms = 1_000;

    let health = ProxyHealth::new(cfg);
    health.bind_profile("acct-a", "http://proxy-1.local:8080");
    require(
        health.proxy_for_profile("acct-a").as_deref() == Some("http://proxy-1.local:8080"),
        "profile should bind to initial proxy",
    )?;

    health.record_signal_at(
        "http://proxy-1.local:8080",
        SignalKind::HttpStatus(429),
        10_000,
    );
    require(
        matches!(
            health.status_at("http://proxy-1.local:8080", 10_500),
            ProxyHealthStatus::Degraded { failures: 1, .. }
        ),
        "first 429 should degrade proxy-1",
    )?;

    health.record_signal_at(
        "http://proxy-1.local:8080",
        SignalKind::ChallengePage,
        10_600,
    );
    require(
        matches!(
            health.status_at("http://proxy-1.local:8080", 10_700),
            ProxyHealthStatus::Banned { bans: 1, .. }
        ),
        "second challenge signal should ban proxy-1",
    )?;

    let picked = health.next_healthy_at(10_700);
    require(
        picked.as_deref() == Some("http://proxy-2.local:8080"),
        format!("expected healthy fallback proxy-2, got {picked:?}"),
    )?;

    let swapped = health.swap_proxy_for_profile("acct-a", 10_700);
    require(
        swapped.as_deref() == Some("http://proxy-2.local:8080"),
        format!("expected profile swap to proxy-2 without losing profile, got {swapped:?}"),
    )?;
    Ok(())
}

#[test]
fn offline_antibot_detector_classifies_major_anti_bot_vendors() -> Result<()> {
    let detector = AntibotDetector::new();

    let cf_page = Page::new(
        r#"<html><head><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></head><body><div class="cf-turnstile" data-sitekey="0x4AAAAAA"></div></body></html>"#,
    )
    .with_cookies(vec![DetectorCookie::new("cf_clearance", "tok")]);
    let cf = detector.detect(&cf_page).map_err(plugin_err)?;
    require(
        cf.iter()
            .any(|r| r.provider == BotProtectionKind::Cloudflare),
        format!("expected Cloudflare detection, got {cf:?}"),
    )?;

    let dd_page = Page::new(
        r#"<html><body><iframe src="https://geo.captcha-delivery.com/captcha/?initialCid=abc"></iframe></body></html>"#,
    )
    .with_cookies(vec![DetectorCookie::new("datadome", "dd_cookie")]);
    let dd = detector.detect(&dd_page).map_err(plugin_err)?;
    require(
        dd.iter().any(|r| r.provider == BotProtectionKind::DataDome),
        format!("expected DataDome detection, got {dd:?}"),
    )?;

    let px_page = Page::new(
        r#"<html><body><div id="px-captcha"></div><script src="/assets/client.js"></script></body></html>"#,
    )
    .with_cookies(vec![DetectorCookie::new("_px3", "px_token")]);
    let px = detector.detect(&px_page).map_err(plugin_err)?;
    require(
        px.iter()
            .any(|r| r.provider == BotProtectionKind::PerimeterX),
        format!("expected PerimeterX detection, got {px:?}"),
    )?;

    let fpjs_page = Page::new(
        r#"<html><head><script src="https://openfpcdn.io/fingerprintjs/v4"></script></head><body></body></html>"#,
    );
    let fpjs = detector.detect(&fpjs_page).map_err(plugin_err)?;
    require(
        fpjs.iter()
            .any(|r| r.provider == BotProtectionKind::FingerprintJs),
        format!("expected FingerprintJS detection, got {fpjs:?}"),
    )?;

    Ok(())
}

#[tokio::test]
async fn live_shield_plugin_blocks_webrtc_leaks_and_enforces_ephemeral_profiles() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let temp = TempDir::new()?;

    // Ephemeral profile guard: Shield must reject a persistent user_data_dir when ephemeral_profile is Enabled.
    let guard_shield = Shield::new(
        ShieldConfig::new()
            .level(Level::Strict)
            .webrtc(WebRtcMode::RelayOnly)
            .ephemeral_profile(Toggle::Enabled),
    )
    .map_err(plugin_err)?;
    let guard_plugins = PluginSet::strict().with(guard_shield).map_err(plugin_err)?;
    let rejected = Browser::launch(
        launch_options_builder_for(None)
            .user_data_dir(temp.path())
            .plugins(guard_plugins)
            .build()?,
    )
    .await;
    require(
        rejected.is_err(),
        "Shield with ephemeral_profile=Enabled must reject persistent user_data_dir launch",
    )?;

    // Ephemeral launch with Shield Strict + WebRtcMode::RelayOnly must block RFC1918 ICE leaks.
    let live_shield = Shield::new(
        ShieldConfig::new()
            .level(Level::Strict)
            .webrtc(WebRtcMode::RelayOnly)
            .block_third_party_cookies(Toggle::Enabled)
            .ephemeral_profile(Toggle::Enabled),
    )
    .map_err(plugin_err)?;
    let live_plugins = PluginSet::strict().with(live_shield).map_err(plugin_err)?;
    let browser = Browser::launch(
        launch_options_builder_for(None)
            .plugins(live_plugins)
            .build()?,
    )
    .await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.goto(server.base_url()).await?;
        let webrtc: WebRtcAudit = page.evaluate_as(WEBRTC_LEAK_PROBE_JS).await?;
        require(
            !webrtc.supported || webrtc.private_ipv4s.is_empty(),
            format!(
                "Shield RelayOnly WebRTC shim leaked private IPv4 addresses: {:?}",
                webrtc.private_ipv4s
            ),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn live_browser_session_plugin_persists_container_cookies_and_storage_across_restarts()
-> Result<()> {
    let server = LoopbackServer::start().await?;
    let url = server.base_url();
    let session_dir = TempDir::new()?;

    let build_container_plugins = || -> Result<PluginSet> {
        let mut cfg = SessionConfig::builder()
            .container("plugin-persist-box")
            .save_on_close(SaveOnClose::Enabled)
            .restore_tabs(RestoreTabs::Disabled)
            .build()
            .map_err(plugin_err)?;
        cfg.session_dir = Some(session_dir.path().to_path_buf());
        let plugin = BrowserSession::new(cfg).map_err(plugin_err)?;
        PluginSet::strict().with(plugin).map_err(plugin_err)
    };

    // Launch 1: populate cookies and localStorage; closing triggers plugin save_on_close.
    {
        let browser = Browser::launch(
            launch_options_builder_for(None)
                .plugins(build_container_plugins()?)
                .build()?,
        )
        .await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(&url).await?;
            page.evaluate(
                "localStorage.setItem('plugin_box_key', 'saved_by_browser_plugin'); \
                 document.cookie = 'plugin_box_sid=box_42; max-age=3600; path=/';",
            )
            .await?;
            // Re-navigate so BrowserSession's `after_navigate` hook snapshots localStorage before close.
            page.goto(&url).await?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    let bundle_path = session_dir.path().join("plugin-persist-box.json");
    require(
        bundle_path.is_file(),
        format!(
            "BrowserSession plugin did not write container bundle at {}",
            bundle_path.display()
        ),
    )?;

    // Launch 2: fresh ephemeral browser with same BrowserSession container restores state cleanly.
    {
        let browser = Browser::launch(
            launch_options_builder_for(None)
                .plugins(build_container_plugins()?)
                .build()?,
        )
        .await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(&url).await?;
            let cookies: String = page.evaluate_as("document.cookie").await?;
            require_contains(
                &cookies,
                "plugin_box_sid=box_42",
                "BrowserSession restored cookie",
            )?;
            let ls: Option<String> = page
                .evaluate_as("localStorage.getItem('plugin_box_key')")
                .await?;
            require(
                ls.as_deref() == Some("saved_by_browser_plugin"),
                format!("BrowserSession plugin failed to restore localStorage, got {ls:?}"),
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

#[tokio::test]
async fn live_block_resources_plugin_blocks_images_and_stylesheets() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let plugins = PluginSet::new()
        .with(BlockResources::all())
        .map_err(plugin_err)?;
    let browser =
        Browser::launch(launch_options_builder_for(None).plugins(plugins).build()?).await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.goto(server.url("/resources")).await?;

        let blocked_check: serde_json::Value = page
            .evaluate(
                "(() => { \
                    const img = document.getElementById('pixel'); \
                    const bg = getComputedStyle(document.body).backgroundColor; \
                    return { naturalWidth: img ? img.naturalWidth : -1, bg }; \
                 })()",
            )
            .await?;
        require(
            blocked_check["naturalWidth"].as_i64() == Some(0),
            format!("BlockResources::all() should block /pixel.png image: {blocked_check}"),
        )?;
        require(
            blocked_check["bg"].as_str() != Some("rgb(12, 34, 56)"),
            format!("BlockResources::all() should block /style.css stylesheet: {blocked_check}"),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
