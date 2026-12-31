//! Live `bot.sannysoft.com` detector verification under Pure CDP with `StealthLayer::balanced`.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs_stealth::client::{LaunchOptionsFingerprintExt, StealthLayer};
use seleniumbase_rs_stealth::identity::OsType;

const SANNYSOFT_URL: &str = "https://bot.sannysoft.com/";
const DETECTOR_TIMEOUT: Duration = Duration::from_secs(30);

const SANNYSOFT_READY_JS: &str = r#"(() => {
    const ids = [
        '#webdriver-result',
        '#chrome-result',
        '#plugins-length-result',
        '#languages-result',
        '#user-agent-result'
    ];
    return ids.every((sel) => {
        const el = document.querySelector(sel);
        return el && (el.innerText || "").trim().length > 0;
    });
})()"#;

const fn host_os() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::Macos
    } else if cfg!(target_os = "windows") {
        OsType::Windows
    } else {
        OsType::Linux
    }
}

#[tokio::test]
async fn sannysoft_reports_clean_browser_signals() -> Result<()> {
    let layer = StealthLayer::balanced(host_os(), 7);
    let options = launch_options_for(None)?.with_stealth(layer)?;
    let browser = Browser::launch(options).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(SANNYSOFT_URL).await?;
        page.with_timeout(DETECTOR_TIMEOUT)
            .wait_for_function(SANNYSOFT_READY_JS)
            .await?;

        let webdriver = page.locator("#webdriver-result").text().await?;
        let chrome = page.locator("#chrome-result").text().await?;
        let plugins_len = page.locator("#plugins-length-result").text().await?;
        let languages = page.locator("#languages-result").text().await?;
        let user_agent = page.locator("#user-agent-result").text().await?;

        require_contains(
            &webdriver.to_ascii_lowercase(),
            "missing",
            "sannysoft #webdriver-result",
        )?;
        require_contains(
            &chrome.to_ascii_lowercase(),
            "present",
            "sannysoft #chrome-result",
        )?;
        require(
            !plugins_len.trim().is_empty() && plugins_len.trim() != "0",
            format!("sannysoft #plugins-length-result must be non-zero, got `{plugins_len}`"),
        )?;
        require(
            !languages.trim().is_empty(),
            format!("sannysoft #languages-result was empty: `{languages}`"),
        )?;
        require(
            !user_agent.trim().is_empty(),
            "sannysoft #user-agent-result was empty",
        )?;
        require_not_contains_ci(
            &user_agent,
            "HeadlessChrome",
            "sannysoft #user-agent-result",
        )
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}
