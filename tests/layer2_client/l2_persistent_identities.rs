//! Layer 2 persistent identity tests: disk-saved personas surviving restarts with zero fingerprint drift,
//! and strict non-linkage across concurrent isolated browser containers.

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    launch_options_builder_for, launch_options_for,
};
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::{
    GEO_LOCALE_SCREEN_JS, MEDIA_FINGERPRINT_JS, NAVIGATOR_AUDIT_JS,
};
use advanced_undetected_seleniumbase_rs_testing::require;
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::{Browser, ContextOptions};
use seleniumbase_rs_stealth::client::{PageFingerprintExt, StealthLayer};
use seleniumbase_rs_stealth::identity::fingerprint::settings::MediaDevices;
use seleniumbase_rs_stealth::identity::fingerprint::{AudioNoise, CanvasNoise};
use seleniumbase_rs_stealth::identity::{Fingerprint, OsType};
use serde::Deserialize;
use tempfile::TempDir;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityNav {
    webdriver: bool,
    user_agent: String,
    platform: String,
    languages: Vec<String>,
    hardware_concurrency: u32,
    device_memory: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebGlInfo {
    unmasked_vendor: Option<String>,
    unmasked_renderer: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityMedia {
    canvas1: String,
    canvas_stable: bool,
    webgl: Option<WebGlInfo>,
    audio_sum: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityGeo {
    time_zone: String,
    language: String,
    screen_width: u32,
    screen_height: u32,
}

#[derive(Debug)]
struct CapturedIdentity {
    nav: IdentityNav,
    media: IdentityMedia,
    geo: IdentityGeo,
    device_count: usize,
}

async fn capture_identity(page: &seleniumbase_rs::sb_cdp::Page) -> Result<CapturedIdentity> {
    let nav: IdentityNav = page.evaluate_as(NAVIGATOR_AUDIT_JS).await?;
    let media: IdentityMedia = page.evaluate_as(MEDIA_FINGERPRINT_JS).await?;
    let geo: IdentityGeo = page.evaluate_as(GEO_LOCALE_SCREEN_JS).await?;
    let device_count: usize = page
        .evaluate_as(
            "(async () => navigator.mediaDevices ? (await navigator.mediaDevices.enumerateDevices()).length : 0)()",
        )
        .await?;
    Ok(CapturedIdentity {
        nav,
        media,
        geo,
        device_count,
    })
}

#[test]
fn offline_saved_fingerprint_json_roundtrip_is_bit_exact_and_valid() -> Result<()> {
    let original = Fingerprint::builder()
        .os_type(OsType::Windows)
        .timezone("America/Chicago")
        .locale("en-US")
        .languages("en-US,en")
        .seed(88_001)
        .media_devices(MediaDevices::counts(2, 2, 1))
        .build()?;

    let serialized = serde_json::to_string_pretty(&original)?;
    let restored: Fingerprint = serde_json::from_str(&serialized)?;

    require(
        original == restored,
        "Fingerprint JSON persistence round-trip must preserve every field and noise seed",
    )?;
    let report = restored.validate();
    require(
        report.errors.is_empty(),
        format!(
            "restored Fingerprint failed coherence validation: {:?}",
            report.errors
        ),
    )?;
    Ok(())
}

fn verify_persisted_identity(
    first: &CapturedIdentity,
    second: &CapturedIdentity,
    persisted_ls: Option<&str>,
    persisted_cookie: &str,
) -> Result<()> {
    require(
        !first.nav.webdriver && !second.nav.webdriver,
        "webdriver must remain hidden across identity restarts",
    )?;
    require(
        first.nav.user_agent == second.nav.user_agent
            && first.nav.platform == second.nav.platform
            && first.nav.languages == second.nav.languages
            && first.nav.hardware_concurrency == second.nav.hardware_concurrency
            && first.nav.device_memory == second.nav.device_memory,
        format!(
            "navigator identity drifted across restart: first={:?}, second={:?}",
            first.nav, second.nav
        ),
    )?;
    require(
        first.geo.time_zone == "America/Chicago"
            && first.geo.time_zone == second.geo.time_zone
            && first.geo.language == second.geo.language
            && first.geo.screen_width == second.geo.screen_width
            && first.geo.screen_height == second.geo.screen_height,
        format!(
            "geo/screen identity drifted across restart: first={:?}, second={:?}",
            first.geo, second.geo
        ),
    )?;
    require(
        first.media.canvas_stable
            && second.media.canvas_stable
            && first.media.canvas1 == second.media.canvas1,
        "Canvas 2D fingerprint drifted across restart for the same saved identity seed",
    )?;
    require(
        first.media.audio_sum == second.media.audio_sum,
        format!(
            "OfflineAudioContext drifted across restart: first={:?}, second={:?}",
            first.media.audio_sum, second.media.audio_sum
        ),
    )?;
    require(
        first
            .media
            .webgl
            .as_ref()
            .map(|w| (&w.unmasked_vendor, &w.unmasked_renderer))
            == second
                .media
                .webgl
                .as_ref()
                .map(|w| (&w.unmasked_vendor, &w.unmasked_renderer)),
        format!(
            "WebGL renderer drifted across restart: first={:?}, second={:?}",
            first.media.webgl, second.media.webgl
        ),
    )?;
    require(
        first.device_count == 5 && second.device_count == 5,
        format!(
            "media device count drifted across restart: first={}, second={}",
            first.device_count, second.device_count
        ),
    )?;
    require(
        persisted_ls == Some("persona_77421")
            && persisted_cookie.contains("id_cookie=persona_77421"),
        format!(
            "persistent identity lost linked profile storage: ls={persisted_ls:?}, cookie={persisted_cookie}"
        ),
    )
}

#[tokio::test]
async fn live_persistent_identity_and_profile_survive_full_browser_restart_without_drift()
-> Result<()> {
    let server = LoopbackServer::start().await?;
    let url = server.base_url();
    let container_root = TempDir::new()?;
    let profile_dir = container_root.path().join("chrome-profile");
    let persona_file = container_root.path().join("identity.json");

    let initial_fp = Fingerprint::windows_desktop()
        .to_builder()
        .timezone("America/Chicago")
        .locale("en-US")
        .languages("en-US,en")
        .canvas_noise(CanvasNoise::Persistent)
        .audio_noise(AudioNoise::Persistent)
        .seed(77_421)
        .media_devices(MediaDevices::counts(2, 2, 1))
        .build()?;
    std::fs::write(&persona_file, serde_json::to_string_pretty(&initial_fp)?)?;

    // Launch 1: apply persona, capture full identity, persist storage token.
    let first_snap = {
        let layer = StealthLayer::new(initial_fp);
        let opts = launch_options_builder_for(None)
            .user_data_dir(&profile_dir)
            .build()?;
        let browser = Browser::launch(opts).await?;
        let outcome = async {
            let page = browser.new_page().await?;
            page.apply_stealth(&layer).await?;
            page.goto(&url).await?;
            page.evaluate(
                "localStorage.setItem('identity_session', 'persona_77421'); \
                 document.cookie = 'id_cookie=persona_77421; max-age=3600; path=/';",
            )
            .await?;
            capture_identity(&page).await
        }
        .await;
        let close_res = browser.close().await;
        let snap = outcome?;
        close_res?;
        snap
    };

    // Launch 2: reload saved identity JSON from disk + reopen same profile directory.
    let reloaded_fp: Fingerprint = serde_json::from_str(&std::fs::read_to_string(&persona_file)?)?;
    let (second_snap, persisted_ls, persisted_cookie) = {
        let layer = StealthLayer::new(reloaded_fp);
        let opts = launch_options_builder_for(None)
            .user_data_dir(&profile_dir)
            .build()?;
        let browser = Browser::launch(opts).await?;
        let outcome = async {
            let page = browser.new_page().await?;
            page.apply_stealth(&layer).await?;
            page.goto(&url).await?;
            let snap = capture_identity(&page).await?;
            let ls: Option<String> = page
                .evaluate_as("localStorage.getItem('identity_session')")
                .await?;
            let cookie: String = page.evaluate_as("document.cookie").await?;
            Ok::<(CapturedIdentity, Option<String>, String), seleniumbase_rs::SeleniumBaseError>((
                snap, ls, cookie,
            ))
        }
        .await;
        let close_res = browser.close().await;
        let result = outcome?;
        close_res?;
        result
    };

    verify_persisted_identity(
        &first_snap,
        &second_snap,
        persisted_ls.as_deref(),
        &persisted_cookie,
    )
}

#[tokio::test]
async fn live_concurrent_container_identities_stay_consistent_within_tabs_and_unlinked_across_containers()
-> Result<()> {
    let server = LoopbackServer::start().await?;
    let url = server.base_url();

    let persona_a = Fingerprint::windows_desktop()
        .to_builder()
        .timezone("America/New_York")
        .locale("en-US")
        .languages("en-US,en")
        .canvas_noise(CanvasNoise::Persistent)
        .audio_noise(AudioNoise::Persistent)
        .seed(11_111)
        .build()?;
    let persona_b = Fingerprint::macos_desktop()
        .to_builder()
        .timezone("Europe/Berlin")
        .locale("de-DE")
        .languages("de-DE,de")
        .canvas_noise(CanvasNoise::Persistent)
        .audio_noise(AudioNoise::Persistent)
        .seed(22_222)
        .build()?;
    let layer_a = StealthLayer::new(persona_a);
    let layer_b = StealthLayer::new(persona_b);

    let browser = Browser::launch(launch_options_for(None)?).await?;
    let ctx_a = browser.new_context_with(ContextOptions::new()).await?;
    let ctx_b = browser.new_context_with(ContextOptions::new()).await?;

    let outcome: Result<()> = async {
        let primary_a = ctx_a.new_page().await?;
        primary_a.apply_stealth(&layer_a).await?;
        let sibling_a = ctx_a.new_page().await?;
        sibling_a.apply_stealth(&layer_a).await?;
        let isolated_b = ctx_b.new_page().await?;
        isolated_b.apply_stealth(&layer_b).await?;

        primary_a.goto(&url).await?;
        sibling_a.goto(&url).await?;
        isolated_b.goto(&url).await?;

        primary_a
            .evaluate("localStorage.setItem('owner', 'container_a');")
            .await?;

        let cap_primary = capture_identity(&primary_a).await?;
        let cap_sibling = capture_identity(&sibling_a).await?;
        let cap_isolated = capture_identity(&isolated_b).await?;

        // Two tabs in Container A share the exact same identity and origin storage.
        require(
            cap_primary.nav.platform == cap_sibling.nav.platform
                && cap_primary.geo.time_zone == cap_sibling.geo.time_zone
                && cap_primary.media.canvas1 == cap_sibling.media.canvas1,
            "tabs inside Container A diverged in identity",
        )?;
        let owner_sibling: Option<String> =
            sibling_a.evaluate_as("localStorage.getItem('owner')").await?;
        let owner_isolated: Option<String> = isolated_b
            .evaluate_as("localStorage.getItem('owner')")
            .await?;
        require(
            owner_sibling.as_deref() == Some("container_a") && owner_isolated.is_none(),
            format!(
                "storage isolation broke between containers: sibling={owner_sibling:?}, isolated={owner_isolated:?}"
            ),
        )?;

        // Container A vs Container B must be unlinked across platform, timezone, language, and canvas.
        require(
            cap_primary.nav.platform != cap_isolated.nav.platform
                && cap_primary.geo.time_zone == "America/New_York"
                && cap_isolated.geo.time_zone == "Europe/Berlin"
                && cap_primary.geo.language != cap_isolated.geo.language
                && cap_primary.media.canvas1 != cap_isolated.media.canvas1,
            format!(
                "Container A and Container B identities collided: a=({:?}, {:?}), b=({:?}, {:?})",
                cap_primary.nav.platform,
                cap_primary.geo,
                cap_isolated.nav.platform,
                cap_isolated.geo
            ),
        )?;
        Ok(())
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
