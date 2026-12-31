//! Live `Turnstile`, `antibot/login` UC mode, and opt-in `nowsecure.nl` integration checks.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    headless_from_env, launch_options_for, run_nowsecure_enabled,
};
use advanced_undetected_seleniumbase_rs_testing::{require, require_contains};
use seleniumbase_rs::sb_cdp::{Browser, Captcha, SolveOptions, State};
use seleniumbase_rs::testing::Sb;
use seleniumbase_rs::{DriverMode, Result};
use seleniumbase_rs_playwright::PlaywrightPage;

const TURNSTILE_URL: &str = "https://seleniumbase.io/apps/turnstile";
const ANTIBOT_LOGIN_URL: &str = "https://seleniumbase.io/antibot/login";
const RECAPTCHA_DEMO_URL: &str = "https://www.google.com/recaptcha/api2/demo";
const NOWSECURE_URL: &str = "https://nowsecure.nl";
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(30);
const LOGIN_WAIT_TIMEOUT: Duration = Duration::from_secs(20);

const NOWSECURE_MARKER_JS: &str = r#"(() => {
    const h1 = document.querySelector("h1");
    return Boolean(h1 && (h1.innerText || "").includes("OH YEAH"));
})()"#;

#[tokio::test]
async fn turnstile_cdp_solve_verifies_success() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(TURNSTILE_URL).await?;
        let _solved = page.solve_captcha().await?;

        let success = page
            .locator("img#captcha-success")
            .with_timeout(CHALLENGE_TIMEOUT);
        success.wait_for(State::Visible).await?;
        let count = success.count().await?;
        require(
            count >= 1,
            format!("expected visible img#captcha-success after solve_captcha, got count {count}"),
        )
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}

#[tokio::test]
async fn antibot_login_uc_mode_verifies_welcome() -> Result<()> {
    Sb::from_env()
        .configure(|settings| {
            settings.session.mode = Some(DriverMode::Uc);
            // seleniumbase.io/antibot/login intentionally flags headless browsers and removes #myButton.
            settings.browser.headless = false;
        })
        .run(async |sb| {
            Box::pin(sb.uc_open_with_reconnect(ANTIBOT_LOGIN_URL)).await?;
            sb.sleep(Duration::from_millis(800)).await;
            sb.type_text("#username", "demo_user").await?;
            sb.type_text("#password", "secret_pass").await?;
            sb.click("#myButton").await?;
            sb.sleep(Duration::from_millis(600)).await;
            sb.click("#log-in").await?;
            sb.assert_text_with_timeout("Welcome!", "h1", LOGIN_WAIT_TIMEOUT)
                .await?;
            let heading = sb.text("h1").await?;
            require_contains(&heading, "Welcome!", "antibot login h1")
        })
        .await
}

#[tokio::test]
#[ignore = "skipped by default on shared runner IPs; run with --run-ignored ignored-only or RUN_NOWSECURE=1"]
async fn nowsecure_opt_in() -> Result<()> {
    tracing::info!(
        run_nowsecure_env = run_nowsecure_enabled(),
        "running opt-in nowsecure.nl check"
    );
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(NOWSECURE_URL).await?;
        let _solved = page
            .solve_captcha_with(&SolveOptions::default().success_marker(NOWSECURE_MARKER_JS))
            .await?;

        page.with_timeout(CHALLENGE_TIMEOUT)
            .wait_for_function(NOWSECURE_MARKER_JS)
            .await?;
        let heading = page.locator("h1").text().await?;
        require_contains(
            &heading,
            "OH YEAH, you're pretty undetected",
            "nowsecure.nl h1",
        )
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}

#[tokio::test]
async fn turnstile_uc_mode_solve_verifies_success() -> Result<()> {
    Sb::from_env()
        .configure(|settings| {
            settings.session.mode = Some(DriverMode::Uc);
            settings.browser.headless = headless_from_env();
        })
        .run(async |sb| {
            sb.uc_open_with_reconnect(TURNSTILE_URL).await?;
            let _solved = sb.solve_captcha().await?;
            sb.assert_element_with_timeout("img#captcha-success", CHALLENGE_TIMEOUT)
                .await
        })
        .await
}

#[tokio::test]
async fn turnstile_playwright_mode_solve_verifies_success() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        let pw = PlaywrightPage::new(page.clone());
        page.goto(TURNSTILE_URL).await?;
        let _solved = page.solve_captcha().await?;

        let success = page
            .locator("img#captcha-success")
            .with_timeout(CHALLENGE_TIMEOUT);
        success.wait_for(State::Visible).await?;
        let title = pw.title().await?;
        require(
            !title.trim().is_empty(),
            "PlaywrightPage title should be non-empty on Turnstile page",
        )
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res
}

#[tokio::test]
async fn recaptcha_demo_live_detects_widget_without_webdriver_leak() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(RECAPTCHA_DEMO_URL).await?;
        page.locator(r#"iframe[src*="recaptcha/api2/anchor"]"#)
            .with_timeout(CHALLENGE_TIMEOUT)
            .wait_for(State::Visible)
            .await?;

        let solved = page
            .solve_captcha_with(&SolveOptions::default().verify_timeout(Duration::from_secs(10)))
            .await;
        match solved {
            Ok(Some(info)) => {
                require(
                    info.captcha == Captcha::Recaptcha && info.attempts >= 1,
                    format!("expected Recaptcha solve attempt, got {info:?}"),
                )?;
            }
            Ok(None) => {
                return Err(seleniumbase_rs::SeleniumBaseError::assertion_failed(
                    "solve_captcha_with failed to detect visible reCAPTCHA anchor iframe",
                ));
            }
            Err(err) => {
                // Image-grid challenge after pressing the checkbox is expected on some IPs;
                // verify the widget was still detected and navigator.webdriver stayed hidden.
                tracing::info!(%err, "reCAPTCHA triggered secondary challenge after human press");
            }
        }
        let webdriver: bool = page.evaluate_as("navigator.webdriver === true").await?;
        require(!webdriver, "navigator.webdriver leaked on reCAPTCHA demo")
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res
}
