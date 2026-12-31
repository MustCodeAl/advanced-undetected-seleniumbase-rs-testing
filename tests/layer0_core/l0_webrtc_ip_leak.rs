//! Layer 0 Pure CDP audit confirming `WebRtcPolicy::DisableNonProxiedUdp` prevents local `IPv4` leaks.

use advanced_undetected_seleniumbase_rs_testing::browsers::headless_from_env;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::WEBRTC_LEAK_PROBE_JS;
use advanced_undetected_seleniumbase_rs_testing::require;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs::{Result, SeleniumBaseError, WebRtcPolicy};
use serde_json::Value;

#[tokio::test]
async fn pure_cdp_webrtc_policy_blocks_rfc1918_ipv4_leaks() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let mut builder = LaunchOptions::builder().webrtc_policy(WebRtcPolicy::DisableNonProxiedUdp);
    if headless_from_env() {
        builder = builder.headless(true);
    }
    let options = builder.build()?;
    let browser = Browser::launch(options).await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.goto(server.base_url()).await?;
        let probe = page.evaluate(WEBRTC_LEAK_PROBE_JS).await?;

        let supported = probe.get("supported").and_then(Value::as_bool);
        let candidates = probe
            .get("candidates")
            .and_then(Value::as_array)
            .ok_or_else(|| SeleniumBaseError::assertion_failed("missing candidates array"))?;
        let private_ipv4s = probe
            .get("privateIpv4s")
            .and_then(Value::as_array)
            .ok_or_else(|| SeleniumBaseError::assertion_failed("missing privateIpv4s array"))?;

        tracing::info!(
            ?supported,
            candidate_count = candidates.len(),
            private_ipv4_count = private_ipv4s.len(),
            "WebRTC ICE leak probe completed"
        );

        require(
            private_ipv4s.is_empty(),
            format!("leaked RFC1918 private IPv4 addresses via WebRTC: {private_ipv4s:?}"),
        )
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
