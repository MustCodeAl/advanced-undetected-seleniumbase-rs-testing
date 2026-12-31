//! Layer 0 UC mode test verifying URL, cookie, DOM, and stealth persistence across `reconnect`.

use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use seleniumbase_rs::testing::Sb;
use seleniumbase_rs::{DriverMode, Result};

const EXPECTED_STATUS_TEXT: &str = "UC Reconnected";

#[tokio::test]
async fn uc_reconnect_preserves_page_state_cookie_and_stealth() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let url = server.base_url();

    Sb::from_env()
        .configure(|settings| {
            settings.session.mode = Some(DriverMode::Uc);
        })
        .run(async |sb| {
            sb.open(&url).await?;
            sb.execute_script(&format!(
                "document.cookie = 'uc_persist=alive; path=/'; \
                 const el = document.getElementById('status'); \
                 if (el) el.textContent = '{EXPECTED_STATUS_TEXT}';"
            ))
            .await?;

            sb.reconnect().await?;

            let current_url = sb.current_url().await?;
            require_not_contains_ci(&current_url, "data:,", "UC URL after reconnect")?;
            require_contains(&current_url, &url, "UC URL after reconnect")?;

            let cookie_val = sb.execute_script("return document.cookie;").await?;
            let cookies = cookie_val.as_str().unwrap_or_default();
            require_contains(
                cookies,
                "uc_persist=alive",
                "document.cookie after reconnect",
            )?;

            let status = sb.text("#status").await?;
            require(
                status.trim() == EXPECTED_STATUS_TEXT,
                format!(
                    "expected #status `{EXPECTED_STATUS_TEXT}` after reconnect, got `{status}`"
                ),
            )?;

            let webdriver = sb
                .execute_script("return navigator.webdriver === true;")
                .await?;
            require(
                webdriver.as_bool() == Some(false),
                format!("expected navigator.webdriver != true after reconnect, got {webdriver}"),
            )?;

            Ok(())
        })
        .await
}
