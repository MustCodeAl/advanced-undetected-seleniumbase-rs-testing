//! Layer 2 live Chrome consistency tests verifying `StealthLayer` against closed contradiction rules.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{require, require_not_contains_ci};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs_stealth::client::{
    LaunchOptionsFingerprintExt, PageFingerprintExt, StealthLayer,
};
use seleniumbase_rs_stealth::identity::OsType;
use seleniumbase_rs_stealth::identity::fingerprint::Contradiction;

/// Contradiction rules that Layer 2 client evasions must keep clean.
const CLOSED_RULES: &[&str] = &[
    "platform_vs_user_agent",
    "client_hints_vs_user_agent",
    "brand_vs_client_hints",
    "vendor_vs_user_agent",
    "product_sub_vs_user_agent",
    "engine_vs_user_agent",
    "webdriver",
    "intl_vs_language",
    "language_vs_languages",
    "offset_vs_zone",
    "frame_vs_window",
    "codecs_disagree",
    "codecs_vs_browser",
    "webgl_vs_os",
    "webgpu_vs_webgl",
    "webgpu_vs_os",
    "forced_colors_vs_os",
    "pixel_ratio_vs_device",
    "headless_screen",
    "window_vs_screen",
    "voices_vs_os",
    "speech_voices_vs_os",
    "viewport_is_screen",
    "no_taskbar",
    "touch_vs_device",
    "media_query_lie",
    "color_gamut_vs_os",
    "api_present_vs_persona",
    "plugins_vs_device",
    "pdf_viewer_vs_plugins",
    "keyboard_vs_locale",
    "webgl_extensions_vs_renderer",
    "storage_quota_vs_device",
    "battery_shape",
];

/// Host-dependent gaps tracked as open by `seleniumbase-rs-stealth`.
const OPEN_RULES: &[&str] = &[
    "worker_vs_window",
    "media_pointer_vs_device",
    "fonts_vs_os",
    "api_missing_vs_persona",
];

fn verify_zero_closed_contradictions(label: &str, found: &[Contradiction]) -> Result<()> {
    let mut regressions = Vec::new();
    for item in found {
        if CLOSED_RULES.contains(&item.rule) {
            regressions.push(format!("closed rule `{}`: {item}", item.rule));
        } else if !OPEN_RULES.contains(&item.rule) {
            regressions.push(format!("unclassified rule `{}`: {item}", item.rule));
        }
    }
    require(
        regressions.is_empty(),
        format!(
            "{label}: unexpected fingerprint contradictions:\n  {}",
            regressions.join("\n  ")
        ),
    )
}

async fn run_layer_consistency(
    label: &str,
    layer: &StealthLayer,
    expected_os_token: &str,
) -> Result<()> {
    let server = LoopbackServer::start().await?;
    let options = launch_options_for(None)?.with_stealth(layer)?;
    let browser = Browser::launch(options).await?;

    let capture_result = async {
        let page = browser.default_page().await?;
        page.apply_stealth(layer).await?;
        page.goto(&server.base_url()).await?;
        page.capture_fingerprint().await
    }
    .await;

    browser.close().await?;
    let captured = capture_result?;

    let user_agent = captured.fingerprint.user_agent().as_str().unwrap_or("");
    require(
        !user_agent.trim().is_empty(),
        format!("{label}: captured navigator.userAgent must be non-empty"),
    )?;
    require_not_contains_ci(user_agent, "HeadlessChrome", label)?;
    require(
        user_agent.contains(expected_os_token),
        format!("{label}: expected `{expected_os_token}` in captured UA `{user_agent}`"),
    )?;

    let contradictions = captured.contradictions();
    verify_zero_closed_contradictions(label, &contradictions)
}

#[test]
fn closed_and_open_rules_partition_contradiction_rules() -> Result<()> {
    for rule in CLOSED_RULES {
        require(
            !OPEN_RULES.contains(rule),
            format!("rule `{rule}` listed in both CLOSED_RULES and OPEN_RULES"),
        )?;
    }

    let mut listed: Vec<&str> = CLOSED_RULES
        .iter()
        .copied()
        .chain(OPEN_RULES.iter().copied())
        .collect();
    listed.sort_unstable();

    let mut canonical = Contradiction::RULES.to_vec();
    canonical.sort_unstable();

    require(
        listed == canonical,
        format!("partition mismatch: listed={listed:?}, canonical={canonical:?}"),
    )
}

#[tokio::test]
async fn balanced_windows_stealth_layer_has_zero_closed_contradictions() -> Result<()> {
    let layer = StealthLayer::balanced(OsType::Windows, 42);
    run_layer_consistency("balanced_windows_42", &layer, "Windows NT").await
}

#[tokio::test]
async fn strict_macos_stealth_layer_has_zero_closed_contradictions() -> Result<()> {
    let layer = StealthLayer::strict(OsType::Macos, 99);
    run_layer_consistency("strict_macos_99", &layer, "Macintosh").await
}
