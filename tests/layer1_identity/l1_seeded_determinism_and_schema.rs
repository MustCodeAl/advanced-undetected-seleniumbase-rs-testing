//! Layer 1 offline tests for seeded determinism, `fingerprint!()` presets, `StealthPolicy`, `Spoof`, and JSON round-trip.

use std::collections::BTreeSet;

use advanced_undetected_seleniumbase_rs_testing::require;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::fingerprint;
use seleniumbase_rs_stealth::identity::{
    BrowserBrand, BrowserType, Fingerprint, FingerprintConverter, FingerprintError,
    FingerprintGenerator, Http3Policy, OsType, ProfileFingerprint, Spoof, StealthPolicy,
    WebRtcPolicy, audit_coherence,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

fn to_json<T: Serialize>(value: &T, label: &str) -> Result<String> {
    serde_json::to_string(value)
        .map_err(|err| SeleniumBaseError::assertion_failed(format!("{label}: {err}")))
}

fn from_json<T: DeserializeOwned>(raw: &str, label: &str) -> Result<T> {
    serde_json::from_str(raw)
        .map_err(|err| SeleniumBaseError::assertion_failed(format!("{label}: {err}")))
}

fn check_preset(name: &str, fp: &Fingerprint, os: OsType, brand: BrowserBrand) -> Result<()> {
    require(
        fp.os_type() == os
            && fp.browser_brand() == brand
            && fp.browser_type() == brand.browser_type(os),
        format!("fingerprint!({name}) persona mismatch"),
    )?;
    let report = fp.validate();
    require(
        report.is_coherent(),
        format!(
            "fingerprint!({name}) failed validation: {:?}",
            report.errors
        ),
    )?;
    if matches!(
        fp.browser_type(),
        BrowserType::Safari | BrowserType::MobileSafari
    ) {
        require(
            fp.vendor().as_str() == Some("Apple Computer, Inc."),
            format!("fingerprint!({name}) expected Apple vendor"),
        )?;
    }
    Ok(())
}

#[test]
fn seeded_generation_is_deterministic_and_varies_across_seeds() -> Result<()> {
    let a = FingerprintGenerator::new(20_260_101)
        .os(OsType::Windows)
        .brand(BrowserBrand::Chrome)
        .generate();
    let b = FingerprintGenerator::new(20_260_101)
        .os(OsType::Windows)
        .brand(BrowserBrand::Chrome)
        .generate();

    require(
        a.fingerprint == b.fingerprint
            && a.profile == b.profile
            && a.headers == b.headers
            && a.gpu.vendor == b.gpu.vendor
            && a.gpu.renderer == b.gpu.renderer
            && a.display.width == b.display.width
            && a.display.height == b.display.height
            && a.fonts == b.fonts,
        "identical seed must produce identical generated fingerprint fields",
    )?;

    let mut signatures = BTreeSet::new();
    for seed in 1_u64..=24 {
        let g = FingerprintGenerator::new(seed)
            .os(OsType::Windows)
            .brand(BrowserBrand::Chrome)
            .generate();
        let ua = g.profile.user_agent.as_deref().unwrap_or_default();
        let cores = g.profile.hardware_concurrency.unwrap_or(0);
        signatures.insert(format!(
            "{ua}|{}|{}x{}|{cores}",
            g.gpu.renderer, g.display.width, g.display.height
        ));
    }
    require(
        signatures.len() >= 4,
        format!(
            "expected distinct outputs across 24 seeds, got {}",
            signatures.len()
        ),
    )?;

    let random_report = Fingerprint::random().validate();
    require(
        random_report.is_coherent(),
        format!("Fingerprint::random() failed: {:?}", random_report.errors),
    )
}

#[test]
fn fingerprint_macro_presets_match_expected_personas() -> Result<()> {
    use BrowserBrand::{Brave, Chrome, Edge, Firefox, Safari};
    use OsType::{Android, Ios, Linux, Macos, Windows};

    check_preset("windows", &fingerprint!(windows), Windows, Chrome)?;
    check_preset("macos", &fingerprint!(macos), Macos, Chrome)?;
    check_preset("linux", &fingerprint!(linux), Linux, Chrome)?;
    check_preset("android", &fingerprint!(android), Android, Chrome)?;
    check_preset("ios", &fingerprint!(ios), Ios, Safari)?;
    check_preset("safari", &fingerprint!(safari), Ios, Safari)?;
    check_preset("safari_macos", &fingerprint!(safari_macos), Macos, Safari)?;
    check_preset("edge", &fingerprint!(edge), Windows, Edge)?;
    check_preset("brave", &fingerprint!(brave), Windows, Brave)?;
    check_preset("firefox", &fingerprint!(firefox), Windows, Firefox)?;
    check_preset(
        "ff_android",
        &fingerprint!(firefox_android),
        Android,
        Firefox,
    )
}

#[test]
fn stealth_policy_presets_enforce_distinct_protection_tiers() -> Result<()> {
    let base = StealthPolicy::default();
    let native_only = StealthPolicy::native_only();
    let balanced = StealthPolicy::balanced();
    let max_policy = StealthPolicy::max();

    require(
        !base.canvas_noise.adds_noise() && !base.audio_noise.adds_noise(),
        "StealthPolicy::default should disable canvas and audio noise",
    )?;
    require(
        native_only.native_spoofing
            && native_only.webrtc_policy == Some(WebRtcPolicy::DisableNonProxiedUdp)
            && !native_only.canvas_noise.adds_noise()
            && !native_only.chrome_runtime,
        format!("unexpected native_only policy: {native_only:?}"),
    )?;
    require(
        balanced.webrtc_policy == Some(WebRtcPolicy::DisableNonProxiedUdp)
            && balanced.canvas_noise.adds_noise()
            && balanced.audio_noise.adds_noise()
            && balanced.chrome_runtime
            && balanced.headless_fixes
            && !balanced.block_trackers,
        format!("unexpected balanced policy: {balanced:?}"),
    )?;
    require(
        max_policy.block_trackers
            && max_policy.grant_permissions
            && max_policy.quic == Http3Policy::Disabled
            && max_policy.canvas_noise.adds_noise(),
        format!("unexpected max policy: {max_policy:?}"),
    )?;

    let custom = StealthPolicy::balanced()
        .quic(Http3Policy::Force)
        .block_trackers(true);
    require(
        custom.quic.is_forced() && custom.block_trackers,
        format!("custom StealthPolicy fluent overrides failed: {custom:?}"),
    )
}

#[test]
fn spoof_variants_and_builder_rejection_behave_as_specified() -> Result<()> {
    let natural: Spoof<String> = Spoof::default();
    require(
        natural.is_natural() && !natural.is_set() && natural.as_str().is_none(),
        "Spoof::default must be Natural and unset",
    )?;

    let random_val: Spoof<u32> = Spoof::Random;
    require(
        random_val.is_random() && random_val.is_set() && random_val.value().is_none(),
        "Spoof::Random must be set without a concrete value",
    )?;

    let explicit = Spoof::Value("en-US".to_owned());
    require(
        explicit.is_value() && explicit.as_str() == Some("en-US"),
        "Spoof::Value must expose its string value",
    )?;
    require(
        explicit.map(|val| val.len()).into_value() == Some(5),
        "Spoof::map must transform Spoof::Value",
    )?;

    let off: Spoof<String> = Spoof::Off;
    require(
        off.is_off() && off.is_set() && off.as_str().is_none(),
        "Spoof::Off must report is_off and is_set with no concrete value",
    )?;

    let err = Fingerprint::builder()
        .user_agent(Spoof::<String>::Off)
        .build();
    require(
        matches!(
            err,
            Err(FingerprintError::OffNotAvailable {
                setting: "user_agent"
            })
        ),
        format!("expected OffNotAvailable for user_agent, got {err:?}"),
    )
}

#[test]
fn fingerprint_and_profile_json_roundtrip_preserve_identity_and_reject_unknown_fields() -> Result<()>
{
    let generated = FingerprintGenerator::new(77_777)
        .os(OsType::Macos)
        .brand(BrowserBrand::Brave)
        .generate();
    require(
        audit_coherence(&generated).is_clean(),
        "baseline persona must be coherent before serialization",
    )?;

    let fp_json = to_json(&generated.fingerprint, "serialize Fingerprint")?;
    let decoded_fp: Fingerprint = from_json(&fp_json, "deserialize Fingerprint")?;
    require(
        decoded_fp.os_type() == generated.fingerprint.os_type()
            && decoded_fp.browser_brand() == generated.fingerprint.browser_brand()
            && decoded_fp.seed() == generated.fingerprint.seed()
            && decoded_fp.user_agent() == generated.fingerprint.user_agent()
            && decoded_fp.platform() == generated.fingerprint.platform()
            && decoded_fp.timezone() == generated.fingerprint.timezone()
            && decoded_fp.policy() == generated.fingerprint.policy()
            && decoded_fp.validate().is_coherent(),
        "deserialized Fingerprint diverged or failed validation",
    )?;

    let orig_val: Value = from_json(&fp_json, "parse orig Fingerprint JSON")?;
    let dec_json = to_json(&decoded_fp, "re-serialize Fingerprint")?;
    let dec_val: Value = from_json(&dec_json, "parse decoded Fingerprint JSON")?;
    require(
        orig_val == dec_val,
        "Fingerprint JSON changed on round-trip",
    )?;

    let prof_json = to_json(&generated.profile, "serialize ProfileFingerprint")?;
    let decoded_prof: ProfileFingerprint = from_json(&prof_json, "deserialize ProfileFingerprint")?;
    require(
        decoded_prof == generated.profile,
        "ProfileFingerprint JSON round-trip altered fields",
    )?;

    let pretty = FingerprintConverter::to_json_pretty(&generated)
        .map_err(|err| SeleniumBaseError::assertion_failed(format!("to_json_pretty: {err}")))?;
    let pretty_val: Value = from_json(&pretty, "parse to_json_pretty")?;
    require(
        pretty_val.is_object(),
        "to_json_pretty must emit JSON object",
    )?;

    let unknown = serde_json::from_str::<Fingerprint>(r#"{"nonexistent_field_xyz": true}"#);
    require(
        unknown.is_err(),
        "deserialization must reject unknown fields",
    )
}
