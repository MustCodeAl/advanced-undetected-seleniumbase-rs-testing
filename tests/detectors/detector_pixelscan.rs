//! Live `PixelScan` fingerprint consistency and bot-detection check under Pure CDP Chrome.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::require_contains;
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::Browser;

const PIXELSCAN_URL: &str = "https://pixelscan.net/fingerprint-check";
const DETECTOR_TIMEOUT: Duration = Duration::from_secs(45);

const REMOVE_BANNERS_JS: &str = r#"(() => {
    const selectors = [
        "pxlscn-ad-banner",
        "pxlscn-banner",
        "[class*='ad-banner']",
        "[class*='promo-banner']",
        ".cookie-banner",
        '#onetrust-banner-sdk'
    ];
    for (const sel of selectors) {
        for (const el of document.querySelectorAll(sel)) {
            el.remove();
        }
    }
    return true;
})()"#;

const PIXELSCAN_READY_JS: &str = r#"(() => {
    const bot = document.querySelector("pxlscn-bot-detection");
    const mask = document.querySelector("pxlscn-fingerprint-masking");
    const status = document.querySelector("span.status-success, span.status-danger, span.status-warning");
    if (!bot || !mask || !status) return false;
    const botText = (bot.innerText || "").trim();
    const maskText = (mask.innerText || "").trim();
    const statusText = (status.innerText || "").trim();
    return botText.length > 0
        && maskText.length > 0
        && statusText.length > 0
        && !botText.toLowerCase().includes("checking")
        && !maskText.toLowerCase().includes("checking");
})()"#;

#[tokio::test]
async fn pixelscan_reports_consistent_unmasked_non_automated_session() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(PIXELSCAN_URL).await?;
        page.evaluate(REMOVE_BANNERS_JS).await?;

        page.with_timeout(DETECTOR_TIMEOUT)
            .wait_for_function(PIXELSCAN_READY_JS)
            .await?;
        page.evaluate(REMOVE_BANNERS_JS).await?;

        let bot_detection = page.locator("pxlscn-bot-detection").text().await?;
        let masking = page.locator("pxlscn-fingerprint-masking").text().await?;
        let status = page
            .locator("span.status-success")
            .with_timeout(Duration::from_secs(10))
            .text()
            .await?;

        require_contains(
            &bot_detection,
            "No automated behavior",
            "pixelscan pxlscn-bot-detection",
        )?;
        require_contains(
            &masking,
            "No masking detected",
            "pixelscan pxlscn-fingerprint-masking",
        )?;
        require_contains(
            &status.to_ascii_lowercase(),
            "consistent",
            "pixelscan span.status-success",
        )
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}
