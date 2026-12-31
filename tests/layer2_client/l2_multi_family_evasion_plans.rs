//! Offline Layer 2 evasion plan and script-bundle tests across Chromium, Gecko, and WebKit families.

use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::advanced::{
    ClientHeaders, EvasionContext, StealthPlan, StealthScriptBundle, default_registry,
    session_registry,
};
use seleniumbase_rs_stealth::client::StealthLayer;
use seleniumbase_rs_stealth::identity::{Fingerprint, OsType};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BraveExpectation {
    Present,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonChromiumKind {
    GeckoDesktop,
    GeckoMobile,
    WebKitDesktop,
    WebKitMobile,
}

fn require_worker_script_safe(label: &str, worker: &str) -> Result<()> {
    require(
        !worker.trim().is_empty(),
        format!("{label}: worker script must be non-empty"),
    )?;
    require_contains(worker, "WorkerNavigator", label)?;
    require(
        !worker.contains("window."),
        format!("{label}: worker script must not access `window.`"),
    )?;
    require(
        !worker.contains("document."),
        format!("{label}: worker script must not access `document.`"),
    )
}

#[test]
fn chromium_family_plans_emit_client_hints_and_chrome_runtime() -> Result<()> {
    let personas = [
        (
            "chrome",
            Fingerprint::windows_desktop(),
            "Google Chrome",
            BraveExpectation::Absent,
        ),
        (
            "edge",
            Fingerprint::edge_desktop(),
            "Microsoft Edge",
            BraveExpectation::Absent,
        ),
        (
            "brave",
            Fingerprint::brave_desktop(),
            "Brave",
            BraveExpectation::Present,
        ),
    ];

    for (label, fp, brand_token, brave_expectation) in personas {
        let report = fp.validate();
        require(
            report.is_coherent(),
            format!(
                "{label}: expected coherent fingerprint, errors={:?}",
                report.errors
            ),
        )?;

        let headers = ClientHeaders::from_fingerprint(&fp).ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!("{label}: expected ClientHeaders"))
        })?;
        let sec_ch_ua = headers.sec_ch_ua.as_deref().ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!("{label}: missing sec_ch_ua"))
        })?;
        require_contains(sec_ch_ua, brand_token, label)?;
        require(
            headers.sec_ch_ua_platform.is_some() && headers.sec_ch_ua_mobile.is_some(),
            format!("{label}: expected sec_ch_ua_platform and sec_ch_ua_mobile"),
        )?;

        let plan = StealthPlan::new(&fp);
        let ua_override = plan
            .commands()
            .find(|(method, _)| *method == "Network.setUserAgentOverride")
            .map(|(_, params)| params)
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed(format!(
                    "{label}: plan missing Network.setUserAgentOverride"
                ))
            })?;
        require(
            ua_override.get("userAgentMetadata").is_some(),
            format!("{label}: Chromium plan must populate userAgentMetadata"),
        )?;

        let layer = StealthLayer::new(fp);
        require(
            layer.client_hints_strip_rules().is_empty(),
            format!("{label}: desktop Chromium should not strip Client Hints"),
        )?;
        let script = layer.bundle().script();
        require_contains(script, "window.chrome", label)?;
        require_contains(script, brand_token, label)?;
        match brave_expectation {
            BraveExpectation::Present => require_contains(script, "isBrave", label)?,
            BraveExpectation::Absent => require(
                !script.contains("isBrave"),
                format!("{label}: non-Brave persona should not inject `isBrave`"),
            )?,
        }
        require_worker_script_safe(label, layer.bundle().worker_script())?;
    }

    Ok(())
}

#[test]
fn firefox_and_safari_plans_strip_client_hints_and_avoid_chrome_globals() -> Result<()> {
    let personas = [
        (
            "firefox_desktop",
            Fingerprint::firefox_desktop(),
            NonChromiumKind::GeckoDesktop,
            "Firefox/",
        ),
        (
            "firefox_android",
            Fingerprint::firefox_android(),
            NonChromiumKind::GeckoMobile,
            "Firefox/",
        ),
        (
            "safari_macos",
            Fingerprint::safari_macos(),
            NonChromiumKind::WebKitDesktop,
            "Safari/",
        ),
        (
            "safari_ios",
            Fingerprint::ios_mobile_safari(),
            NonChromiumKind::WebKitMobile,
            "Safari/",
        ),
    ];

    for (label, fp, kind, ua_token) in personas {
        let report = fp.validate();
        require(
            report.is_coherent(),
            format!(
                "{label}: expected coherent fingerprint, errors={:?}",
                report.errors
            ),
        )?;

        let ua = fp.user_agent().as_str().unwrap_or("");
        require_contains(ua, ua_token, label)?;
        require_not_contains_ci(ua, "HeadlessChrome", label)?;

        let platform = fp.platform().as_str().unwrap_or("");
        require(
            !platform.trim().is_empty(),
            format!("{label}: platform must be populated"),
        )?;

        let headers = ClientHeaders::from_fingerprint(&fp).ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!("{label}: expected ClientHeaders"))
        })?;
        require(
            headers.sec_ch_ua.is_none()
                && headers.sec_ch_ua_mobile.is_none()
                && headers.sec_ch_ua_platform.is_none(),
            format!("{label}: non-Chromium headers must omit Sec-CH-UA fields"),
        )?;

        let bundle = StealthScriptBundle::new(&fp);
        let script = bundle.script();
        require_contains(script, "delete proto.userAgentData", label)?;
        require_contains(script, "delete window.chrome", label)?;

        match kind {
            NonChromiumKind::GeckoDesktop => {
                require_contains(script, "oscpu", label)?;
                require_contains(script, "buildID", label)?;
            }
            NonChromiumKind::GeckoMobile => {
                require_contains(script, "oscpu", label)?;
            }
            NonChromiumKind::WebKitDesktop | NonChromiumKind::WebKitMobile => {
                require_contains(script, "Apple Computer, Inc.", label)?;
                require_contains(script, "window.safari", label)?;
            }
        }

        let plan = StealthPlan::new(&fp);
        if let Some((_, params)) = plan
            .commands()
            .find(|(method, _)| *method == "Network.setUserAgentOverride")
        {
            require(
                params.get("userAgentMetadata").is_none(),
                format!("{label}: non-Chromium plan must omit userAgentMetadata"),
            )?;
        }

        require_worker_script_safe(label, bundle.worker_script())?;

        let layer = StealthLayer::new(fp);
        require(
            !layer.client_hints_strip_rules().is_empty(),
            format!("{label}: non-Chromium StealthLayer must provide Client Hints strip rules"),
        )?;
    }

    Ok(())
}

#[test]
fn minimal_balanced_and_strict_tiers_scale_surface_coverage() -> Result<()> {
    let minimal = StealthLayer::minimal(OsType::Windows, 7);
    let balanced = StealthLayer::balanced(OsType::Windows, 7);
    let strict = StealthLayer::strict(OsType::Windows, 7);

    let minimal_script = minimal.bundle().script();
    let balanced_script = balanced.bundle().script();
    let strict_script = strict.bundle().script();

    require(
        !minimal_script.is_empty(),
        "minimal tier must emit a non-empty script",
    )?;
    require(
        minimal_script.len() < balanced_script.len(),
        format!(
            "balanced script ({}) must exceed minimal script ({})",
            balanced_script.len(),
            minimal_script.len()
        ),
    )?;
    require(
        balanced_script.len() < strict_script.len(),
        format!(
            "strict script ({}) must exceed balanced script ({})",
            strict_script.len(),
            balanced_script.len()
        ),
    )?;

    require(
        !minimal_script.contains("noisyCopy") && !balanced_script.contains("noisyCopy"),
        "minimal and balanced tiers must omit pixel canvas noise",
    )?;
    require_contains(strict_script, "noisyCopy", "strict_script")?;
    require_worker_script_safe("balanced", balanced.bundle().worker_script())?;
    require_worker_script_safe("strict", strict.bundle().worker_script())?;

    let full_registry = default_registry();
    let slim_registry = session_registry();
    require(
        full_registry.provider_names().len() > slim_registry.provider_names().len(),
        "default_registry must include more providers than session_registry",
    )?;

    let fp = Fingerprint::windows_desktop();
    let ctx = EvasionContext::new(&fp);
    require(
        !full_registry.applicable_names(&fp).is_empty(),
        "default_registry must match providers for Windows desktop",
    )?;
    require(
        !full_registry.bootstrap(&ctx).is_empty(),
        "default_registry bootstrap must be non-empty",
    )
}
