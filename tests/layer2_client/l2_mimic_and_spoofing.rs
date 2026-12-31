//! Layer 2 fingerprint mimic (specimens + capture-and-replay) and `Spoof` mode verification.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::NAVIGATOR_AUDIT_JS;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs_stealth::identity::fingerprint::mimic::{Build, Machine, Place, Specimen};
use seleniumbase_rs_stealth::prelude::{
    Fingerprint, LaunchOptionsFingerprintExt, OsType, PageFingerprintExt, Spoof, StealthLayer,
    StealthPolicy,
};

#[test]
fn specimen_catalog_mimic_builds_validate_across_builds_machines_and_places() -> Result<()> {
    let builds: Vec<Build> = Build::all().collect();
    let machines: Vec<Machine> = Machine::all().collect();
    let places: Vec<Place> = Place::all().collect();

    require(
        !builds.is_empty(),
        "Build specimen catalog must not be empty",
    )?;
    require(
        !machines.is_empty(),
        "Machine specimen catalog must not be empty",
    )?;
    require(
        !places.is_empty(),
        "Place specimen catalog must not be empty",
    )?;

    for build in builds.iter().take(6) {
        let specimen = Specimen::Build(*build);
        let fp = Fingerprint::builder().mimic(specimen).build()?;
        let report = fp.validate();
        require(
            report.errors.is_empty(),
            format!(
                "build specimen {build:?} failed validation: {:?}",
                report.errors
            ),
        )?;
        require(
            fp.mimic_of("user_agent") == Some(specimen),
            format!("expected user_agent mimic to record {specimen:?}"),
        )?;
    }

    for machine in machines.iter().take(6) {
        let specimen = Specimen::Machine(*machine);
        let fp = Fingerprint::builder().mimic(specimen).build()?;
        let report = fp.validate();
        require(
            report.errors.is_empty(),
            format!(
                "machine specimen {machine:?} failed validation: {:?}",
                report.errors
            ),
        )?;
        require(
            fp.mimic_of("hardware_concurrency") == Some(specimen)
                || fp.mimic_of("screen") == Some(specimen)
                || fp.mimic_of("webgl") == Some(specimen),
            format!("expected machine mimic {specimen:?} to bind at least one hardware setting"),
        )?;
    }

    for place in places.iter().take(6) {
        let specimen = Specimen::Place(*place);
        let fp = Fingerprint::builder().mimic(specimen).build()?;
        let report = fp.validate();
        require(
            report.errors.is_empty(),
            format!(
                "place specimen {place:?} failed validation: {:?}",
                report.errors
            ),
        )?;
        require(
            fp.mimic_of("timezone") == Some(specimen),
            format!("expected place mimic {specimen:?} to bind timezone"),
        )?;
    }

    let lookup = Specimen::named(places[0].name())
        .map_err(|err| seleniumbase_rs::SeleniumBaseError::assertion_failed(err.to_string()))?;
    require(
        lookup == Specimen::Place(places[0]),
        "Specimen::named must resolve known catalog entries",
    )?;
    Ok(())
}

#[test]
fn spoof_five_states_and_stealth_policy_tiers_round_trip() -> Result<()> {
    let natural: Spoof<String> = Spoof::Natural;
    let random: Spoof<String> = Spoof::Random;
    let explicit: Spoof<String> = "Europe/Berlin".into();
    let off: Spoof<String> = Spoof::Off;
    let first_place = Place::all().next().ok_or_else(|| {
        seleniumbase_rs::SeleniumBaseError::assertion_failed("no Place specimens")
    })?;
    let mimic: Spoof<String> = Spoof::mimic(first_place);

    require(natural.is_natural() && !natural.is_set(), "Natural state")?;
    require(random.is_random() && random.is_set(), "Random state")?;
    require(
        explicit.is_value() && explicit.as_str() == Some("Europe/Berlin"),
        "Value state",
    )?;
    require(off.is_off() && off.is_set(), "Off state")?;
    require(
        mimic.is_mimic() && mimic.specimen() == Some(Specimen::Place(first_place)),
        "Mimic state",
    )?;

    let natural_json = serde_json::to_string(&natural).map_err(|err| {
        seleniumbase_rs::SeleniumBaseError::assertion_failed(format!("serialize Natural: {err}"))
    })?;
    let off_json = serde_json::to_string(&off).map_err(|err| {
        seleniumbase_rs::SeleniumBaseError::assertion_failed(format!("serialize Off: {err}"))
    })?;
    require(natural_json == "\"natural\"", "Natural JSON encoding")?;
    require(off_json == "\"off\"", "Off JSON encoding")?;

    let native_only = StealthPolicy::native_only();
    let balanced = StealthPolicy::balanced();
    let max = StealthPolicy::max();
    require(
        native_only != max && balanced != native_only,
        "StealthPolicy tiers must be distinct",
    )?;
    Ok(())
}

#[tokio::test]
async fn live_browser_applies_mimicked_machine_and_place_and_replays_capture() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let machine = Machine::all().next().ok_or_else(|| {
        seleniumbase_rs::SeleniumBaseError::assertion_failed("no Machine specimens available")
    })?;
    let place = Place::all()
        .find(|p| p.name().contains("berlin") || p.name().contains("london"))
        .or_else(|| Place::all().next())
        .ok_or_else(|| {
            seleniumbase_rs::SeleniumBaseError::assertion_failed("no Place specimens available")
        })?;

    let mimicked = Fingerprint::builder()
        .os_type(OsType::Windows)
        .seed(4242)
        .mimic(machine)
        .mimic(place)
        .build()?;
    let layer = StealthLayer::new(mimicked);

    let launch_opts = launch_options_for(None)?.with_stealth(&layer)?;
    let browser = Browser::launch(launch_opts).await?;
    let page = browser.new_page().await?;
    page.apply_stealth(&layer).await?;
    page.goto(&server.base_url()).await?;

    let audit = page.evaluate(NAVIGATOR_AUDIT_JS).await?;
    let ua = require_non_empty_str(&audit, "userAgent", "mimic audit")?;
    require_not_contains_ci(ua, "HeadlessChrome", "mimic UA")?;
    require(
        audit.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
        "mimicked session must not report navigator.webdriver == true",
    )?;

    let captured = page.capture_fingerprint().await?;
    let raw_capture = serde_json::to_value(&captured).map_err(|err| {
        seleniumbase_rs::SeleniumBaseError::assertion_failed(format!(
            "failed to serialize CapturedFingerprint: {err}"
        ))
    })?;
    browser.close().await?;

    let replayed = Fingerprint::from_capture(&raw_capture)?;
    let replay_layer = StealthLayer::new(replayed);
    let replay_opts = launch_options_for(None)?.with_stealth(&replay_layer)?;
    let browser2 = Browser::launch(replay_opts).await?;
    let page2 = browser2.new_page().await?;
    page2.apply_stealth(&replay_layer).await?;
    page2.goto(&server.base_url()).await?;

    let audit2 = page2.evaluate(NAVIGATOR_AUDIT_JS).await?;
    let ua2 = require_non_empty_str(&audit2, "userAgent", "replayed audit")?;
    let platform1 = require_non_empty_str(&audit, "platform", "mimic platform")?;
    let platform2 = require_non_empty_str(&audit2, "platform", "replayed platform")?;
    browser2.close().await?;

    require_not_contains_ci(ua2, "HeadlessChrome", "replayed UA")?;
    require(
        platform1 == platform2,
        format!("replayed capture platform drifted: `{platform1}` vs `{platform2}`"),
    )?;
    require(
        audit2.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
        "replayed session must keep navigator.webdriver false",
    )?;
    Ok(())
}

#[tokio::test]
async fn live_browser_spoofs_cross_os_windows_persona_and_custom_fields() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let spoofed = Fingerprint::builder()
        .os_type(OsType::Windows)
        .seed(777)
        .platform("Win32")
        .hardware_concurrency(12)
        .timezone("America/Chicago")
        .locale("en-US")
        .languages("en-US,en")
        .build()?;
    let layer = StealthLayer::new(spoofed);

    let launch_opts = launch_options_for(None)?.with_stealth(&layer)?;
    let browser = Browser::launch(launch_opts).await?;
    let page = browser.new_page().await?;
    page.apply_stealth(&layer).await?;
    page.goto(&server.base_url()).await?;

    let probe = page
        .evaluate(
            r"({
                webdriver: navigator.webdriver === true,
                platform: navigator.platform,
                cores: navigator.hardwareConcurrency,
                timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
                language: navigator.language,
                ua: navigator.userAgent
            })",
        )
        .await?;
    browser.close().await?;

    require(
        probe.get("webdriver").and_then(serde_json::Value::as_bool) == Some(false),
        "spoofed Windows session must hide webdriver",
    )?;
    require_contains(
        require_non_empty_str(&probe, "platform", "spoofed platform")?,
        "Win32",
        "spoofed platform",
    )?;
    require(
        probe.get("cores").and_then(serde_json::Value::as_u64) == Some(12),
        format!("expected spoofed hardwareConcurrency 12, got {probe}"),
    )?;
    require(
        require_non_empty_str(&probe, "timeZone", "spoofed tz")? == "America/Chicago",
        format!("expected spoofed timeZone America/Chicago, got {probe}"),
    )?;
    require_contains(
        require_non_empty_str(&probe, "language", "spoofed lang")?,
        "en",
        "spoofed language",
    )?;
    require_not_contains_ci(
        require_non_empty_str(&probe, "ua", "spoofed ua")?,
        "HeadlessChrome",
        "spoofed UA",
    )?;
    Ok(())
}
