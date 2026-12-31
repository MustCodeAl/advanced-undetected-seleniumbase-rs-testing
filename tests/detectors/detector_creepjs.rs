//! Live `CreepJS` verification for spoof consistency, headless-lie checks, and fingerprint integrity.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs_stealth::client::{LaunchOptionsFingerprintExt, StealthLayer};
use seleniumbase_rs_stealth::identity::OsType;
use serde_json::Value;

const CREEPJS_URL: &str = "https://abrahamjuliot.github.io/creepjs/";
const CREEPJS_TIMEOUT: Duration = Duration::from_secs(60);

const CREEPJS_READY_JS: &str = r#"(() => {
    const body = document.body ? document.body.innerText : "";
    return body.includes("FP ID") && body.includes("Headless") && body.includes("Canvas 2d");
})()"#;

const CREEPJS_EXTRACT_JS: &str = r#"(() => {
    const body = document.body ? document.body.innerText : "";
    const fpEl = document.querySelector(".fingerprint-header .ellipsis-all, .fp-id, #fingerprint-data");
    const lines = body.split("\n").map((l) => l.trim()).filter(Boolean);
    const headlessLine = lines.find((l) => l.toLowerCase().includes("like headless") || l.toLowerCase().startsWith("headless:")) || "";
    const stealthLine = lines.find((l) => l.toLowerCase().startsWith("stealth:")) || "";
    const liesLine = lines.find((l) => l.toLowerCase().includes("lies (")) || "";
    return {
        webdriver: navigator.webdriver === true,
        userAgent: navigator.userAgent,
        hasFpContainer: Boolean(fpEl),
        bodyLen: body.length,
        headlessLine,
        stealthLine,
        liesLine,
        hasCanvas: body.includes("Canvas 2d"),
        hasWebgl: body.includes("WebGL"),
        hasWorker: body.includes("Worker")
    };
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
async fn creepjs_renders_fingerprint_with_clean_navigator_and_low_headless_score() -> Result<()> {
    let layer = StealthLayer::balanced(host_os(), 4242);
    let options = launch_options_for(None)?.with_stealth(layer)?;
    let browser = Browser::launch(options).await?;

    let outcome: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(CREEPJS_URL).await?;
        page.with_timeout(CREEPJS_TIMEOUT)
            .wait_for_function(CREEPJS_READY_JS)
            .await?;

        let snap: Value = page.evaluate(CREEPJS_EXTRACT_JS).await?;
        let webdriver = snap
            .get("webdriver")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        require(!webdriver, "navigator.webdriver was true on CreepJS")?;
        let ua = require_non_empty_str(&snap, "userAgent", "CreepJS probe")?;
        require_not_contains_ci(ua, "HeadlessChrome", "CreepJS userAgent")?;

        require(
            snap["hasCanvas"].as_bool() == Some(true)
                && snap["hasWebgl"].as_bool() == Some(true)
                && snap["hasWorker"].as_bool() == Some(true),
            format!("CreepJS failed to render full fingerprint sections: {snap}"),
        )?;

        let headless_line = snap["headlessLine"].as_str().unwrap_or("");
        require_not_contains_ci(
            headless_line,
            "100% headless",
            "CreepJS headless detection line",
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
