//! Layer 3b `Http3Policy`, `QuicMitmPolicy`, `FirefoxMitmPolicy`, and WebSocket MITM configuration tests.

#![cfg(feature = "network")]

use std::fmt::Display;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::advanced::NoopEventSink;
use seleniumbase_rs_stealth::identity::{BrowserBrand, OsType};
use seleniumbase_rs_stealth::network::mitm::DISABLE_QUIC_ARG;
use seleniumbase_rs_stealth::network::spec::measurement;
use seleniumbase_rs_stealth::network::{
    EphemeralCa, FirefoxMitmFiles, FirefoxMitmPolicy, Http3Policy, MitmOptions, MitmProxy,
    NetworkAccess, QuicMitmPolicy, WireFormat,
};
use serde_json::Value;
use tempfile::tempdir;

fn fail(context: &str, err: &dyn Display) -> SeleniumBaseError {
    SeleniumBaseError::assertion_failed(format!("{context}: {err}"))
}

async fn start_mitm(http3: Http3Policy, quic: QuicMitmPolicy) -> Result<MitmProxy> {
    let profile = WireFormat::for_brand(BrowserBrand::Chrome, OsType::Windows)
        .map_err(|err| fail("Chrome WireFormat", &err))?;
    let options = MitmOptions::default()
        .network_access(NetworkAccess::AllowPrivate)
        .http3(http3)
        .quic_mitm(quic)
        .websocket_idle_timeout(Duration::from_secs(60))
        .max_websocket_bytes(8 * 1024 * 1024);
    MitmProxy::start(profile, None, options, Arc::new(NoopEventSink))
        .await
        .map_err(|err| fail(&format!("MitmProxy::start ({quic:?})"), &err))
}

#[test]
fn http3_policy_and_websocket_tls_specs_are_coherent() -> Result<()> {
    require(Http3Policy::Auto.allows_http3(), "Auto must allow HTTP/3")?;
    require(!Http3Policy::Auto.is_forced(), "Auto must not force HTTP/3")?;
    require(
        Http3Policy::Prefer.allows_http3() && !Http3Policy::Prefer.is_forced(),
        "Prefer must allow but not force HTTP/3",
    )?;
    require(
        Http3Policy::Force.allows_http3() && Http3Policy::Force.is_forced(),
        "Force must allow and force HTTP/3",
    )?;
    require(
        !Http3Policy::Disabled.allows_http3() && !Http3Policy::Disabled.is_forced(),
        "Disabled must disallow HTTP/3",
    )?;

    let wire = WireFormat::for_brand(BrowserBrand::Chrome, OsType::Windows)
        .map_err(|err| fail("Chrome WireFormat", &err))?;
    for policy in [
        Http3Policy::Auto,
        Http3Policy::Prefer,
        Http3Policy::Disabled,
    ] {
        let _client = wire
            .client_builder()
            .map_err(|err| fail("client_builder", &err))?
            .http3(policy)
            .build()
            .map_err(|err| fail(&format!("WireClient::build ({policy:?})"), &err))?;
    }

    let entry = measurement::get(Browser::Chrome, OsType::Windows)
        .map_err(|err| fail("Chrome Windows WireMeasurement", &err))?;
    let ws_tls = entry.tls_websocket.as_ref().ok_or_else(|| {
        SeleniumBaseError::assertion_failed("Chrome Windows measurement missing tls_websocket")
    })?;
    require(
        ws_tls.alpn == ["http/1.1".to_owned()],
        format!(
            "WebSocket ClientHello must advertise HTTP/1.1 ALPN only, got {:?}",
            ws_tls.alpn
        ),
    )?;
    require(
        ws_tls.ja4() != entry.tls.ja4(),
        "WebSocket ClientHello JA4 must differ from HTTP/2 ClientHello JA4",
    )
}

#[test]
fn firefox_mitm_policy_writes_ca_pem_and_enterprise_policies_json() -> Result<()> {
    let ca = EphemeralCa::generate().map_err(|err| fail("EphemeralCa::generate", &err))?;
    let pem = ca
        .certificate_pem()
        .map_err(|err| fail("EphemeralCa::certificate_pem", &err))?;
    let der = ca
        .certificate_der()
        .map_err(|err| fail("EphemeralCa::certificate_der", &err))?;

    require_contains(&pem, "-----BEGIN CERTIFICATE-----", "ephemeral CA PEM")?;
    require_contains(&pem, "-----END CERTIFICATE-----", "ephemeral CA PEM")?;
    require(!der.is_empty(), "ephemeral CA DER bytes must be non-empty")?;
    require(
        !ca.spki_pin().trim().is_empty(),
        "ephemeral CA SPKI pin must be non-empty",
    )?;
    require(
        ca.chrome_spki_switch()
            .starts_with("--ignore-certificate-errors-spki-list="),
        format!(
            "unexpected Chrome SPKI switch `{}`",
            ca.chrome_spki_switch()
        ),
    )?;

    let policy =
        FirefoxMitmPolicy::from_ca(&ca).map_err(|err| fail("FirefoxMitmPolicy::from_ca", &err))?;
    let dir = tempdir().map_err(|err| fail("create tempdir", &err))?;
    let files: FirefoxMitmFiles = policy
        .write_to_dir(dir.path())
        .map_err(|err| fail("FirefoxMitmPolicy::write_to_dir", &err))?;

    require(
        files.ca_cert_path.is_file(),
        format!("expected CA cert file at {}", files.ca_cert_path.display()),
    )?;
    require(
        files.policies_path.is_file(),
        format!(
            "expected policies.json at {}",
            files.policies_path.display()
        ),
    )?;

    let written_pem =
        fs::read_to_string(&files.ca_cert_path).map_err(|err| fail("read CA PEM", &err))?;
    require(
        written_pem == pem,
        "written CA PEM file must match EphemeralCa::certificate_pem",
    )?;

    let policies_raw =
        fs::read_to_string(&files.policies_path).map_err(|err| fail("read policies.json", &err))?;
    let policies_json: Value =
        serde_json::from_str(&policies_raw).map_err(|err| fail("parse policies.json", &err))?;
    let install = policies_json
        .get("policies")
        .and_then(|node| node.get("Certificates"))
        .and_then(|node| node.get("Install"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            SeleniumBaseError::assertion_failed(
                "policies.json missing policies.Certificates.Install array",
            )
        })?;
    let expected_path = files.ca_cert_path.to_string_lossy();
    let has_cert = install
        .iter()
        .filter_map(Value::as_str)
        .any(|entry| entry == expected_path.as_ref());
    require(
        has_cert,
        format!("policies.json Install list missing `{expected_path}`: {install:?}"),
    )
}

#[tokio::test]
async fn mitm_proxy_honors_quic_policy_ws_bounds_and_firefox_config() -> Result<()> {
    let mitm_quic = start_mitm(Http3Policy::Auto, QuicMitmPolicy::Required).await?;
    let quic_active = mitm_quic.is_quic_active();
    let quic_addr = mitm_quic.quic_addr();
    let quic_args = mitm_quic.launch_args();
    let quic_stats = mitm_quic.stats();
    let (_user, password) = mitm_quic.credentials();
    let password = password.to_owned();
    let redacted_proxy_debug = format!("{:?}", mitm_quic.proxy_url());
    let ff_policy = mitm_quic
        .firefox_mitm_policy()
        .map_err(|err| fail("MitmProxy::firefox_mitm_policy", &err))?;
    let ff_config = mitm_quic.configure_firefox_browser_config(BrowserConfig::firefox());
    let mitm_port = mitm_quic.port();
    mitm_quic.shutdown(Duration::from_secs(5)).await;

    require(
        quic_active && quic_addr.is_some(),
        "QuicMitmPolicy::Required must start the loopback QUIC listener",
    )?;
    require(
        !quic_args.iter().any(|arg| arg == DISABLE_QUIC_ARG),
        format!("active QUIC MITM must omit {DISABLE_QUIC_ARG}: {quic_args:?}"),
    )?;
    require(
        quic_stats.connections == 0 && quic_stats.forwarded == 0 && quic_stats.websockets == 0,
        format!("fresh MitmProxy must start with zero counters, got {quic_stats:?}"),
    )?;
    require_not_contains_ci(
        &redacted_proxy_debug,
        &password,
        "MitmProxy::proxy_url debug",
    )?;
    require_contains(
        ff_policy.ca_pem(),
        "-----BEGIN CERTIFICATE-----",
        "MitmProxy::firefox_mitm_policy PEM",
    )?;
    require(
        ff_config.session.bidi,
        "configure_firefox_browser_config must enable WebDriver BiDi",
    )?;
    let ff_server = ff_config.browser.proxy.server.as_deref().ok_or_else(|| {
        SeleniumBaseError::assertion_failed("configure_firefox_browser_config missing proxy server")
    })?;
    require_contains(
        ff_server,
        &format!(":{mitm_port}"),
        "Firefox MITM proxy server",
    )?;
    require_not_contains_ci(ff_server, &password, "Firefox MITM proxy server")?;

    let mitm_tcp = start_mitm(Http3Policy::Disabled, QuicMitmPolicy::Disabled).await?;
    let tcp_quic_active = mitm_tcp.is_quic_active();
    let tcp_quic_addr = mitm_tcp.quic_addr();
    let tcp_args = mitm_tcp.launch_args();
    mitm_tcp.shutdown(Duration::from_secs(5)).await;

    require(
        !tcp_quic_active && tcp_quic_addr.is_none(),
        "QuicMitmPolicy::Disabled must keep QUIC listener inactive",
    )?;
    require(
        tcp_args.iter().any(|arg| arg == DISABLE_QUIC_ARG),
        format!("disabled QUIC MITM must pass {DISABLE_QUIC_ARG}: {tcp_args:?}"),
    )
}
