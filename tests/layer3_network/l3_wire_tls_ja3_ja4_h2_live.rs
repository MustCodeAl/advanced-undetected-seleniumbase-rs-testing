//! Layer 3b live BoringSSL TLS/JA3/JA4/HTTP2 wire impersonation tests across Chrome, Firefox, and Safari.

#![cfg(feature = "network")]

use std::fmt::Display;
use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::require;
use http::{Method, StatusCode, Version};
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::identity::{BrowserBrand, OsType};
use seleniumbase_rs_stealth::network::{
    Http3Policy, RequestShape, WireFormat, WireProtocol, WireRequest,
};
use serde_json::Value;

const ENDPOINTS: &[&str] = &[
    "https://tls.peet.ws/api/all",
    "https://tls.browserleaks.com/json",
];
const MAX_PROBE_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug)]
struct LiveTlsProbe {
    ja3_hash: String,
    ja4: String,
}

fn fail(context: &str, err: &dyn Display) -> SeleniumBaseError {
    SeleniumBaseError::assertion_failed(format!("{context}: {err}"))
}

fn extract_ja3_ja4(body: &Value) -> Option<LiveTlsProbe> {
    let tls_node = body.get("tls").unwrap_or(body);
    let ja3_hash = tls_node
        .get("ja3_hash")
        .or_else(|| body.get("ja3_hash"))
        .or_else(|| body.get("ja3n_hash"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())?;
    let ja4 = tls_node
        .get("ja4")
        .or_else(|| body.get("ja4"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())?;
    Some(LiveTlsProbe {
        ja3_hash: ja3_hash.to_owned(),
        ja4: ja4.to_owned(),
    })
}

async fn probe_wire_family(label: &str, brand: BrowserBrand, os: OsType) -> Result<LiveTlsProbe> {
    let wire = WireFormat::for_brand(brand, os)
        .map_err(|err| fail(&format!("{label} WireFormat"), &err))?;
    wire.validate()
        .map_err(|err| fail(&format!("{label} WireFormat::validate"), &err))?;

    let client = wire
        .client_builder()
        .map_err(|err| fail(&format!("{label} client_builder"), &err))?
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .http3(Http3Policy::Disabled)
        .build()
        .map_err(|err| fail(&format!("{label} WireClient::build"), &err))?;

    let mut errors = Vec::new();
    for endpoint in ENDPOINTS {
        let headers = wire
            .headers_for(RequestShape::Fetch, None, WireProtocol::Http2)
            .map_err(|err| fail(&format!("{label} headers_for"), &err))?;
        let request = WireRequest {
            method: Method::GET,
            url: (*endpoint).to_owned(),
            headers,
            body: None,
            protocol: Some(WireProtocol::Http2),
        };
        let response = match client.send(request, MAX_PROBE_BODY_BYTES, None).await {
            Ok(resp) => resp,
            Err(err) => {
                errors.push(format!("{endpoint}: transport error: {err}"));
                continue;
            }
        };
        if response.status != StatusCode::OK {
            errors.push(format!("{endpoint}: HTTP {}", response.status));
            continue;
        }
        require(
            response.version == Version::HTTP_2,
            format!(
                "{label} ({endpoint}): expected HTTP/2 negotiation, got {:?}",
                response.version
            ),
        )?;
        let parsed: Value = serde_json::from_slice(&response.body)
            .map_err(|err| fail(&format!("{label} ({endpoint}) JSON parse"), &err))?;
        if let Some(probe) = extract_ja3_ja4(&parsed) {
            return Ok(probe);
        }
        errors.push(format!("{endpoint}: JSON lacked ja3_hash/ja4 fields"));
    }

    Err(SeleniumBaseError::assertion_failed(format!(
        "{label}: all live TLS probe endpoints failed: {}",
        errors.join("; ")
    )))
}

#[tokio::test]
async fn live_wire_profiles_negotiate_h2_with_distinct_family_ja4() -> Result<()> {
    let chrome = probe_wire_family("chrome_windows", BrowserBrand::Chrome, OsType::Windows).await?;
    let firefox =
        probe_wire_family("firefox_windows", BrowserBrand::Firefox, OsType::Windows).await?;
    let safari = probe_wire_family("safari_macos", BrowserBrand::Safari, OsType::Macos).await?;

    for (label, probe) in [
        ("chrome_windows", &chrome),
        ("firefox_windows", &firefox),
        ("safari_macos", &safari),
    ] {
        require(
            probe.ja3_hash.len() == 32
                && probe.ja3_hash.as_bytes().iter().all(u8::is_ascii_hexdigit),
            format!(
                "{label}: expected 32-char hex ja3_hash, got `{}`",
                probe.ja3_hash
            ),
        )?;
        require(
            probe.ja4.contains('_') && probe.ja4.len() >= 20,
            format!(
                "{label}: expected structured JA4 string, got `{}`",
                probe.ja4
            ),
        )?;
    }

    require(
        chrome.ja4 != firefox.ja4,
        format!(
            "Chrome JA4 `{}` must differ from Firefox JA4 `{}`",
            chrome.ja4, firefox.ja4
        ),
    )?;
    require(
        chrome.ja4 != safari.ja4,
        format!(
            "Chrome JA4 `{}` must differ from Safari JA4 `{}`",
            chrome.ja4, safari.ja4
        ),
    )?;
    require(
        firefox.ja4 != safari.ja4,
        format!(
            "Firefox JA4 `{}` must differ from Safari JA4 `{}`",
            firefox.ja4, safari.ja4
        ),
    )
}
