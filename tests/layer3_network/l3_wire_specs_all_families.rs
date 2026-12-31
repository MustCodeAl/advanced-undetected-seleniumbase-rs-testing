//! Offline Layer 3a wire-spec validation across Chrome, Edge, Firefox, and Safari, plus `ProxyPool` geo-routing.

use std::fmt::Display;
use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::{require, require_not_contains_ci};
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::config::proxy_list::{ProxyOutcome, RotationStrategy};
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::identity::OsType;
use seleniumbase_rs_stealth::network::spec::measurement::{self, WireMeasurementError};
use seleniumbase_rs_stealth::network::{
    CountryCode, GeoResolver, ProxyPool, ProxyRoute, RedactedUrl, RequestShape, Secret,
    StaticGeoResolver, WireMeasurement,
};

fn fail(context: &str, err: &dyn Display) -> SeleniumBaseError {
    SeleniumBaseError::assertion_failed(format!("{context}: {err}"))
}

fn verify_measurement_entry(entry: &WireMeasurement) -> Result<()> {
    let stem = entry.file_stem();
    require(
        !entry.user_agent.trim().is_empty(),
        format!("{stem}: user_agent must be non-empty"),
    )?;
    require(
        !entry.tls.cipher_suites.is_empty()
            && !entry.tls.extensions.is_empty()
            && !entry.tls.supported_groups.is_empty()
            && !entry.tls.signature_algorithms.is_empty(),
        format!("{stem}: TlsSpec tables must be populated"),
    )?;

    let ja3_hash = entry.tls.ja3().hash();
    require(
        ja3_hash.len() == 32 && ja3_hash.as_bytes().iter().all(u8::is_ascii_hexdigit),
        format!("{stem}: invalid JA3 MD5 hash `{ja3_hash}`"),
    )?;

    let ja4 = entry.tls.ja4();
    require(
        !ja4.a.is_empty() && !ja4.b.is_empty() && !ja4.c.is_empty(),
        format!("{stem}: JA4 sections must be non-empty: {ja4:?}"),
    )?;

    entry
        .tls
        .without_known_gaps(&entry.provenance.known_gaps)
        .check_reproducible()
        .map_err(|err| fail(&format!("{stem} TlsSpec check_reproducible"), &err))?;

    let h2 = entry
        .http2
        .as_ref()
        .ok_or_else(|| SeleniumBaseError::assertion_failed(format!("{stem}: missing H2Spec")))?;
    require(
        !h2.settings.is_empty(),
        format!("{stem}: H2Spec settings must be non-empty"),
    )?;
    let akamai = h2.akamai().to_string();
    require(
        !akamai.is_empty() && akamai.contains('|'),
        format!("{stem}: expected structured Akamai H2 fingerprint, got `{akamai}`"),
    )?;
    let (reproducible_h2, _) = h2.without_unsupported_settings();
    reproducible_h2
        .check_reproducible()
        .map_err(|err| fail(&format!("{stem} H2Spec check_reproducible"), &err))?;

    entry
        .headers
        .validate()
        .map_err(|err| fail(&format!("{stem} HeaderSpec validate"), &err))?;
    require(
        !entry.headers.headers(RequestShape::Document).is_empty(),
        format!("{stem}: document HeaderSpec must be non-empty"),
    )
}

#[test]
fn embedded_wire_measurements_cover_all_families_with_valid_tls_h2_and_headers() -> Result<()> {
    let entries = measurement::try_all().map_err(|err| fail("parse embedded wire tables", err))?;
    require(
        entries.len() >= 10,
        format!(
            "expected at least 10 measured wire profiles, got {}",
            entries.len()
        ),
    )?;

    let required_pairs = [
        (Browser::Chrome, OsType::Windows),
        (Browser::Chrome, OsType::Macos),
        (Browser::Chrome, OsType::Linux),
        (Browser::Chrome, OsType::Android),
        (Browser::Edge, OsType::Windows),
        (Browser::Firefox, OsType::Windows),
        (Browser::Firefox, OsType::Android),
        (Browser::Safari, OsType::Macos),
        (Browser::Safari, OsType::Ios),
    ];
    for (browser, os) in required_pairs {
        let entry = measurement::get(browser, os)
            .map_err(|err| fail(&format!("lookup {browser:?} on {os:?}"), &err))?;
        require(
            entry.kind == browser && entry.os == os,
            format!("lookup mismatch for {browser:?} on {os:?}"),
        )?;
    }

    for (browser, os) in [
        (Browser::Chrome, OsType::Ios),
        (Browser::Safari, OsType::Windows),
    ] {
        let result = measurement::get(browser, os);
        require(
            matches!(result, Err(WireMeasurementError::NotMeasured { .. })),
            format!("unmeasured pair {browser:?} on {os:?} must return NotMeasured"),
        )?;
    }

    for entry in entries {
        verify_measurement_entry(entry)?;
    }

    let chrome = measurement::get(Browser::Chrome, OsType::Windows)
        .map_err(|err| fail("chrome windows", &err))?;
    let firefox = measurement::get(Browser::Firefox, OsType::Windows)
        .map_err(|err| fail("firefox windows", &err))?;
    let safari = measurement::get(Browser::Safari, OsType::Macos)
        .map_err(|err| fail("safari macos", &err))?;

    require(
        chrome.tls.ja4() != firefox.tls.ja4()
            && chrome.tls.ja4() != safari.tls.ja4()
            && firefox.tls.ja4() != safari.tls.ja4(),
        "Chrome, Firefox, and Safari must have distinct JA4 TLS specs",
    )?;
    let chrome_akamai = chrome.http2.as_ref().map(|h2| h2.akamai().to_string());
    let firefox_akamai = firefox.http2.as_ref().map(|h2| h2.akamai().to_string());
    let safari_akamai = safari.http2.as_ref().map(|h2| h2.akamai().to_string());
    require(
        chrome_akamai != firefox_akamai
            && chrome_akamai != safari_akamai
            && firefox_akamai != safari_akamai,
        "Chrome, Firefox, and Safari must have distinct HTTP/2 Akamai fingerprints",
    )
}

#[tokio::test]
async fn proxy_pool_geo_routing_quarantine_and_secret_redaction() -> Result<()> {
    let de = CountryCode::try_new("DE").map_err(|err| fail("country DE", &err))?;
    let us = CountryCode::try_new("US").map_err(|err| fail("country US", &err))?;
    let jp = CountryCode::try_new("JP").map_err(|err| fail("country JP", &err))?;
    let br = CountryCode::try_new("BR").map_err(|err| fail("country BR", &err))?;

    let de_pass = "de-super-secret-987";
    let us_pass = "us-another-secret-654";
    let jp_pass = "jp-third-secret-321";

    let de_raw = format!("http://alice:{de_pass}@de.proxy.example:8080");
    let us_raw = format!("http://bob:{us_pass}@us.proxy.example:8080");
    let jp_raw = format!("http://carol:{jp_pass}@jp.proxy.example:8080");

    let de_route =
        ProxyRoute::parse(&de_raw, Some(de)).map_err(|err| fail("parse DE route", &err))?;
    let us_route =
        ProxyRoute::parse(&us_raw, Some(us)).map_err(|err| fail("parse US route", &err))?;
    let jp_route =
        ProxyRoute::parse(&jp_raw, Some(jp)).map_err(|err| fail("parse JP route", &err))?;

    let pool = ProxyPool::from_routes(
        vec![de_route.clone(), us_route, jp_route],
        RotationStrategy::RoundRobin,
    )
    .map_err(|err| fail("build ProxyPool", &err))?
    .quarantine(2, Duration::from_secs(300));

    let picked_de = pool
        .pick_in(de, None, 1_000)
        .ok_or_else(|| SeleniumBaseError::assertion_failed("expected a DE proxy route"))?;
    require(
        picked_de.key().host == "de.proxy.example" && picked_de.key().country == Some(de),
        format!("unexpected DE pick: {:?}", picked_de.key()),
    )?;

    let picked_us = pool
        .pick_in(us, None, 1_000)
        .ok_or_else(|| SeleniumBaseError::assertion_failed("expected a US proxy route"))?;
    require(
        picked_us.key().host == "us.proxy.example" && picked_us.key().country == Some(us),
        format!("unexpected US pick: {:?}", picked_us.key()),
    )?;
    require(
        pool.pick_in(br, None, 1_000).is_none(),
        "pool without BR routes must return None for BR",
    )?;

    let geo = StaticGeoResolver
        .resolve(&picked_de)
        .await
        .map_err(|err| fail("StaticGeoResolver::resolve DE", &err))?;
    require(
        geo.country == de
            && geo.timezone.as_deref() == Some("Europe/Berlin")
            && geo.coordinates.is_some(),
        format!("unexpected DE geo info: {geo:?}"),
    )?;

    pool.report(picked_de.key(), ProxyOutcome::ConnectFailed, 1_000);
    pool.report(picked_de.key(), ProxyOutcome::ConnectFailed, 1_001);
    require(
        pool.pick_in(de, None, 1_050).is_none(),
        "DE route must be quarantined after two consecutive failures",
    )?;
    require(
        pool.pick_in(de, None, 1_400).is_some(),
        "DE route must recover after the 300s quarantine window",
    )?;

    let redacted_url = RedactedUrl::new(&de_raw);
    let secret = Secret::new(de_pass);
    for surface in [
        format!("{de_route:?}"),
        format!("{pool:?}"),
        redacted_url.as_str().to_owned(),
        format!("{redacted_url:?}"),
        format!("{secret:?}"),
    ] {
        require_not_contains_ci(&surface, de_pass, "redaction surface")?;
        require_not_contains_ci(&surface, us_pass, "redaction surface")?;
        require_not_contains_ci(&surface, jp_pass, "redaction surface")?;
    }

    Ok(())
}
