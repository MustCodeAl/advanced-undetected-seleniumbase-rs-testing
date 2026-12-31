//! Layer 2 live emulated hardware, OS, timezone, locale, screen, and mobile-vs-desktop matrix tests.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs_stealth::prelude::{
    Fingerprint, LaunchOptionsFingerprintExt, OsType, PageFingerprintExt, Spoof, StealthLayer,
};

struct PersonaExpectation {
    label: &'static str,
    os: OsType,
    seed: u64,
    platform: &'static str,
    ua_data_platform: &'static str,
    cores: u32,
    memory_gb: f64,
    max_touch_points: u32,
    timezone: &'static str,
    jan_offset_min: i64,
    locale: &'static str,
    languages: &'static str,
    screen: (u32, u32),
    ua_needle: &'static str,
}

const MATRIX_PROBE_JS: &str = r"(() => ({
    webdriver: navigator.webdriver === true,
    ua: navigator.userAgent,
    platform: navigator.platform,
    cores: navigator.hardwareConcurrency || 0,
    memory: navigator.deviceMemory || 0,
    touchPoints: navigator.maxTouchPoints || 0,
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    janOffset: new Date(Date.UTC(2026, 0, 15, 12, 0, 0)).getTimezoneOffset(),
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    screenWidth: window.screen.width,
    screenHeight: window.screen.height,
    innerWidth: window.innerWidth,
    innerHeight: window.innerHeight,
    uaDataMobile: navigator.userAgentData ? navigator.userAgentData.mobile : null,
    uaDataPlatform: navigator.userAgentData ? navigator.userAgentData.platform : null
}))()";

fn preset_for_os(os: OsType) -> Fingerprint {
    match os {
        OsType::Macos => Fingerprint::macos_desktop(),
        OsType::Linux => Fingerprint::linux_desktop(),
        OsType::Android => Fingerprint::android_mobile(),
        OsType::Ios => Fingerprint::ios_mobile_safari(),
        _ => Fingerprint::windows_desktop(),
    }
}

fn verify_persona_probe(probe: &serde_json::Value, spec: &PersonaExpectation) -> Result<()> {
    require(
        probe.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
        format!("{}: webdriver must be false ({probe})", spec.label),
    )?;
    let ua = require_non_empty_str(probe, "ua", spec.label)?;
    require_not_contains_ci(ua, "HeadlessChrome", spec.label)?;
    require_contains(ua, spec.ua_needle, spec.label)?;

    let platform = require_non_empty_str(probe, "platform", spec.label)?;
    require(
        platform == spec.platform,
        format!(
            "{}: expected platform `{}`, got `{platform}`",
            spec.label, spec.platform
        ),
    )?;
    let ua_data_platform = require_non_empty_str(probe, "uaDataPlatform", spec.label)?;
    require(
        ua_data_platform == spec.ua_data_platform,
        format!(
            "{}: expected userAgentData.platform `{}`, got `{ua_data_platform}` ({probe})",
            spec.label, spec.ua_data_platform
        ),
    )?;
    require(
        probe.get("cores").and_then(serde_json::Value::as_u64) == Some(u64::from(spec.cores)),
        format!("{}: expected {} cores, got {probe}", spec.label, spec.cores),
    )?;
    require(
        probe.get("touchPoints").and_then(serde_json::Value::as_u64)
            == Some(u64::from(spec.max_touch_points)),
        format!(
            "{}: expected {} touchPoints, got {probe}",
            spec.label, spec.max_touch_points
        ),
    )?;
    let tz = require_non_empty_str(probe, "timeZone", spec.label)?;
    require(
        tz == spec.timezone,
        format!(
            "{}: expected timezone `{}`, got `{tz}`",
            spec.label, spec.timezone
        ),
    )?;
    require(
        probe.get("janOffset").and_then(serde_json::Value::as_i64) == Some(spec.jan_offset_min),
        format!(
            "{}: expected Jan UTC offset {}, got {probe}",
            spec.label, spec.jan_offset_min
        ),
    )?;
    let lang = require_non_empty_str(probe, "language", spec.label)?;
    let lang_prefix = spec.locale.split('-').next().unwrap_or(spec.locale);
    require_contains(lang, lang_prefix, spec.label)?;
    require(
        probe.get("screenWidth").and_then(serde_json::Value::as_u64)
            == Some(u64::from(spec.screen.0))
            && probe
                .get("screenHeight")
                .and_then(serde_json::Value::as_u64)
                == Some(u64::from(spec.screen.1)),
        format!(
            "{}: expected screen {}x{}, got {probe}",
            spec.label, spec.screen.0, spec.screen.1
        ),
    )
}

async fn verify_persona(server: &LoopbackServer, spec: &PersonaExpectation) -> Result<()> {
    let fp = preset_for_os(spec.os)
        .to_builder()
        .seed(spec.seed)
        .user_agent(Spoof::Random)
        .platform(spec.platform)
        .hardware_concurrency(spec.cores)
        .device_memory(spec.memory_gb)
        .max_touch_points(spec.max_touch_points)
        .timezone(spec.timezone)
        .locale(spec.locale)
        .languages(spec.languages)
        .screen(spec.screen.0, spec.screen.1)
        .build()?;
    let layer = StealthLayer::new(fp);

    let opts = launch_options_for(None)?.with_stealth(&layer)?;
    let browser = Browser::launch(opts).await?;
    let page = browser.new_page().await?;
    page.apply_stealth(&layer).await?;

    let outcome: Result<()> = async {
        page.goto(&server.base_url()).await?;
        let probe = page.evaluate(MATRIX_PROBE_JS).await?;
        verify_persona_probe(&probe, spec)
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn emulated_windows_macos_linux_and_android_hardware_os_timezone_matrix() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let personas = [
        PersonaExpectation {
            label: "windows-11-ny",
            os: OsType::Windows,
            seed: 1001,
            platform: "Win32",
            ua_data_platform: "Windows",
            cores: 16,
            memory_gb: 8.0,
            max_touch_points: 0,
            timezone: "America/New_York",
            jan_offset_min: 300,
            locale: "en-US",
            languages: "en-US,en",
            screen: (1920, 1080),
            ua_needle: "Windows",
        },
        PersonaExpectation {
            label: "macos-london",
            os: OsType::Macos,
            seed: 1002,
            platform: "MacIntel",
            ua_data_platform: "macOS",
            cores: 8,
            memory_gb: 8.0,
            max_touch_points: 0,
            timezone: "Europe/London",
            jan_offset_min: 0,
            locale: "en-GB",
            languages: "en-GB,en",
            screen: (1440, 900),
            ua_needle: "Macintosh",
        },
        PersonaExpectation {
            label: "linux-tokyo",
            os: OsType::Linux,
            seed: 1003,
            platform: "Linux x86_64",
            ua_data_platform: "Linux",
            cores: 4,
            memory_gb: 8.0,
            max_touch_points: 0,
            timezone: "Asia/Tokyo",
            jan_offset_min: -540,
            locale: "ja-JP",
            languages: "ja-JP,ja,en",
            screen: (1366, 768),
            ua_needle: "Linux",
        },
        PersonaExpectation {
            label: "android-saopaulo",
            os: OsType::Android,
            seed: 1004,
            platform: "Linux armv8l",
            ua_data_platform: "Android",
            cores: 8,
            memory_gb: 4.0,
            max_touch_points: 5,
            timezone: "America/Sao_Paulo",
            jan_offset_min: 180,
            locale: "pt-BR",
            languages: "pt-BR,pt,en",
            screen: (390, 844),
            ua_needle: "Android",
        },
    ];

    for spec in &personas {
        Box::pin(verify_persona(&server, spec)).await?;
    }
    Ok(())
}
