//! Layer 1 offline coherence tests covering all three browser families across all supported OS personas.

use std::collections::BTreeMap;

use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::identity::{
    BrowserBrand, BrowserType, Fingerprint, FingerprintGenerator, GeneratedFingerprint, OsType,
    audit_coherence,
};

const SEEDS: [u64; 3] = [7, 42, 9_001];
const DESKTOP_AND_ANDROID: &[OsType] = &[
    OsType::Windows,
    OsType::Macos,
    OsType::Linux,
    OsType::Android,
];
const SAFARI_OSES: &[OsType] = &[OsType::Macos, OsType::Ios];

const MATRIX: [(BrowserBrand, &[OsType]); 5] = [
    (BrowserBrand::Chrome, DESKTOP_AND_ANDROID),
    (BrowserBrand::Edge, DESKTOP_AND_ANDROID),
    (BrowserBrand::Brave, DESKTOP_AND_ANDROID),
    (BrowserBrand::Firefox, DESKTOP_AND_ANDROID),
    (BrowserBrand::Safari, SAFARI_OSES),
];

fn has_header_prefix_ci(headers: &BTreeMap<String, String>, prefix: &str) -> bool {
    let prefix_lower = prefix.to_ascii_lowercase();
    headers
        .keys()
        .any(|key| key.to_ascii_lowercase().starts_with(&prefix_lower))
}

fn verify_os_user_agent(os: OsType, ua: &str, label: &str) -> Result<()> {
    let lower = ua.to_ascii_lowercase();
    let matched = match os {
        OsType::Windows => lower.contains("windows"),
        OsType::Macos => lower.contains("mac os") || lower.contains("macintosh"),
        OsType::Linux => lower.contains("linux") || lower.contains("x11"),
        OsType::Android => lower.contains("android"),
        OsType::Ios => lower.contains("iphone") || lower.contains("ipad"),
        _ => false,
    };
    require(matched, format!("{label}: UA `{ua}` missing {os:?} token"))
}

fn verify_chromium(
    brand: BrowserBrand,
    generated: &GeneratedFingerprint,
    ua: &str,
    label: &str,
) -> Result<()> {
    require_contains(ua, "Chrome/", label)?;
    require(
        has_header_prefix_ci(&generated.headers, "sec-ch-ua"),
        format!("{label}: missing Sec-CH-UA headers"),
    )?;
    let hints = generated.profile.client_hints.as_ref().ok_or_else(|| {
        SeleniumBaseError::assertion_failed(format!("{label}: missing client_hints"))
    })?;
    require(!hints.brands.is_empty(), format!("{label}: empty brands"))?;

    let has = |name: &str| hints.brands.iter().any(|entry| entry.brand == name);
    match brand {
        BrowserBrand::Edge => require(
            has("Microsoft Edge"),
            format!("{label}: Edge hints missing `Microsoft Edge`"),
        )?,
        BrowserBrand::Brave => {
            require(
                has("Brave"),
                format!("{label}: Brave hints missing `Brave`"),
            )?;
            require(
                generated.headers.get("Sec-GPC").map(String::as_str) == Some("1"),
                format!("{label}: Brave missing `Sec-GPC: 1`"),
            )?;
        }
        BrowserBrand::Chrome => {
            require(
                has("Google Chrome") || has("Chromium"),
                format!("{label}: Chrome hints missing Chromium/Chrome brand"),
            )?;
            require(
                !has("Microsoft Edge") && !has("Brave"),
                format!("{label}: Chrome hints leaked another brand"),
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn verify_gecko(generated: &GeneratedFingerprint, ua: &str, label: &str) -> Result<()> {
    require_contains(ua, "Gecko", label)?;
    require_contains(ua, "Firefox/", label)?;
    require(
        !has_header_prefix_ci(&generated.headers, "sec-ch-ua"),
        format!("{label}: Firefox leaked Sec-CH-UA headers"),
    )?;
    require(
        generated.profile.client_hints.is_none(),
        format!("{label}: Firefox populated client_hints"),
    )?;
    let vendor = generated.fingerprint.vendor().as_str().unwrap_or_default();
    require(
        vendor.is_empty(),
        format!("{label}: expected empty Firefox vendor, got `{vendor}`"),
    )
}

fn verify_webkit(generated: &GeneratedFingerprint, ua: &str, label: &str) -> Result<()> {
    require_contains(ua, "AppleWebKit", label)?;
    require_contains(ua, "Safari/", label)?;
    require_not_contains_ci(ua, "Chrome/", label)?;
    require(
        !has_header_prefix_ci(&generated.headers, "sec-ch-ua"),
        format!("{label}: Safari leaked Sec-CH-UA headers"),
    )?;
    require(
        generated.profile.client_hints.is_none(),
        format!("{label}: Safari populated client_hints"),
    )?;
    let vendor = generated
        .fingerprint
        .vendor()
        .as_str()
        .or(generated.profile.vendor.as_deref())
        .unwrap_or_default();
    require(
        vendor == "Apple Computer, Inc.",
        format!("{label}: expected Apple vendor, got `{vendor}`"),
    )
}

fn verify_persona(brand: BrowserBrand, os: OsType, seed: u64) -> Result<()> {
    let label = format!("{brand:?}/{os:?}/seed={seed}");
    let engine = brand.browser_type(os);
    let generated = FingerprintGenerator::new(seed)
        .os(os)
        .browser(engine)
        .brand(brand)
        .generate();

    let audit = audit_coherence(&generated);
    require(
        audit.is_clean() && audit.score == 100,
        format!(
            "{label}: audit_coherence failed ({}): {:?}",
            audit.score, audit.issues
        ),
    )?;
    let report = generated.fingerprint.validate();
    require(
        report.is_coherent(),
        format!("{label}: validate failed: {:?}", report.errors),
    )?;
    require(
        generated.fingerprint.os_type() == os
            && generated.fingerprint.browser_brand() == brand
            && generated.fingerprint.browser_type() == engine,
        format!("{label}: identity metadata mismatch"),
    )?;

    let ua = generated.profile.user_agent.as_deref().unwrap_or_default();
    require(!ua.trim().is_empty(), format!("{label}: empty UA"))?;
    verify_os_user_agent(os, ua, &label)?;

    match engine {
        BrowserType::Chromium => verify_chromium(brand, &generated, ua, &label)?,
        BrowserType::Firefox => verify_gecko(&generated, ua, &label)?,
        BrowserType::Safari | BrowserType::MobileSafari => verify_webkit(&generated, ua, &label)?,
        _ => {
            return Err(SeleniumBaseError::assertion_failed(format!(
                "{label}: unexpected engine {engine:?}"
            )));
        }
    }

    let direct = Fingerprint::randomized_for_brand(brand, os, seed).validate();
    require(
        direct.is_coherent(),
        format!("{label}: randomized_for_brand failed: {:?}", direct.errors),
    )
}

#[test]
fn all_browser_families_and_os_pairs_pass_coherence_audit() -> Result<()> {
    let mut verified_pairs = 0_usize;
    for (brand, os_list) in MATRIX {
        for &os in os_list {
            for seed in SEEDS {
                verify_persona(brand, os, seed)?;
            }
            verified_pairs += 1;
        }
    }
    require(
        verified_pairs == 18,
        format!("expected 18 matrix pairs, verified {verified_pairs}"),
    )
}

#[test]
fn audit_coherence_flags_injected_os_and_gpu_contradictions() -> Result<()> {
    let mut generated = FingerprintGenerator::new(1337)
        .os(OsType::Windows)
        .brand(BrowserBrand::Chrome)
        .generate();

    let clean = audit_coherence(&generated);
    require(
        clean.is_clean() && clean.score == 100,
        format!("baseline Windows persona was not clean: {:?}", clean.issues),
    )?;

    generated.profile.platform = Some("MacIntel".to_owned());
    generated.gpu.renderer = "ANGLE (Apple, ANGLE Metal Renderer: Apple M2)".to_owned();

    let broken = audit_coherence(&generated);
    require(
        !broken.is_clean() && broken.score < 100 && broken.issues.len() >= 2,
        format!("audit_coherence missed injected contradictions: {broken:?}"),
    )
}
