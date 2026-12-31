//! Live `iphey.com` trustworthiness check under Pure CDP Chrome.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::{require, require_contains};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::{Browser, State};

const IPHEY_URL: &str = "https://iphey.com/";
const DETECTOR_TIMEOUT: Duration = Duration::from_secs(45);
const EXPECTED_PASSING_CHECKS: usize = 5;

const IPHEY_SETTLED_JS: &str = r#"(() => {
    const hero = document.querySelector('#hero-status');
    if (!hero) return false;
    const text = (hero.innerText || "").trim().toLowerCase();
    if (!text || text.includes("loading") || text.includes("checking")) {
        return false;
    }
    const icons = document.querySelectorAll('a[style*="check-circle"], a[style*="times-circle"], a[style*="exclamation"]');
    return icons.length >= 5;
})()"#;

#[tokio::test]
async fn iphey_reports_trustworthy_with_all_five_checks_passing() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(IPHEY_URL).await?;

        page.locator("#hero-status")
            .with_timeout(DETECTOR_TIMEOUT)
            .wait_for(State::Visible)
            .await?;
        page.with_timeout(DETECTOR_TIMEOUT)
            .wait_for_function(IPHEY_SETTLED_JS)
            .await?;

        let hero_status = page.locator("#hero-status").text().await?;
        let passing_checks = page.locator(r#"a[style*="check-circle"]"#).count().await?;

        require_contains(&hero_status, "Trustworthy", "iphey #hero-status")?;
        require(
            passing_checks == EXPECTED_PASSING_CHECKS,
            format!(
                "iphey expected {EXPECTED_PASSING_CHECKS} passing checks, got {passing_checks} (status: `{hero_status}`)"
            ),
        )
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}
