//! Layer 0 & Layer 4 CAPTCHA solving verification: deterministic Shadow DOM Turnstile,
//! `FriendlyCaptcha`, DataDome slider drag, UC Mode `BaseCase::solve_captcha_with`, and
//! challenge-response classification.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    base_case_config_builder_for, launch_options_for,
};
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::require;
use seleniumbase_rs::sb_cdp::{Browser, Captcha, SolveOptions};
use seleniumbase_rs::{BaseCase, DriverMode, Result, SeleniumBaseError};
use seleniumbase_rs_stealth::session::challenge::detect::{
    ChallengeKind, ProtectionVendor, ResponseView, detect,
};

#[test]
fn offline_challenge_detector_classifies_vendors_widgets_and_clean_responses() -> Result<()> {
    let cf_headers = vec![
        ("cf-ray".to_owned(), "8abc123-ORD".to_owned()),
        ("server".to_owned(), "cloudflare".to_owned()),
    ];
    let cf_body = r#"<html><head><title>Just a moment...</title></head><body><div id="challenge-running"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></body></html>"#;
    let cf_view = ResponseView {
        status: 403,
        headers: &cf_headers,
        body: cf_body,
        url: "https://target.example/",
    };
    let cf = detect(&cf_view);
    require(
        cf.kind != ChallengeKind::Clear
            && cf.evidence.vendor == Some(ProtectionVendor::Cloudflare)
            && cf.evidence.widget == Some(Captcha::Turnstile),
        format!("expected Cloudflare Turnstile challenge detection, got {cf:?}"),
    )?;

    let dd_headers = vec![("x-datadome".to_owned(), "protected".to_owned())];
    let dd_body = r#"<html><body><iframe src="https://geo.captcha-delivery.com/captcha/?initialCid=123"></iframe></body></html>"#;
    let dd_view = ResponseView {
        status: 403,
        headers: &dd_headers,
        body: dd_body,
        url: "https://shop.example/",
    };
    let dd = detect(&dd_view);
    require(
        dd.kind != ChallengeKind::Clear
            && dd.evidence.vendor == Some(ProtectionVendor::DataDome)
            && dd.evidence.widget == Some(Captcha::DataDome),
        format!("expected DataDome challenge detection, got {dd:?}"),
    )?;

    let rate_view = ResponseView {
        status: 429,
        headers: &[],
        body: "Too Many Requests",
        url: "https://api.example/",
    };
    let rate = detect(&rate_view);
    require(
        matches!(rate.kind, ChallengeKind::RateLimited { .. }),
        format!("expected RateLimited for bare 429, got {rate:?}"),
    )?;

    let clean_headers = vec![("cf-ray".to_owned(), "8abc123-ORD".to_owned())];
    let clean_view = ResponseView {
        status: 200,
        headers: &clean_headers,
        body: "<html><body><h1>Welcome</h1></body></html>",
        url: "https://target.example/",
    };
    let clean = detect(&clean_view);
    require(
        clean.kind == ChallengeKind::Clear,
        format!("normal 200 page behind Cloudflare CDN must be Clear, got {clean:?}"),
    )?;
    Ok(())
}

#[tokio::test]
async fn live_cdp_solve_captcha_clears_shadow_dom_turnstile_with_human_pointer() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.goto(server.url("/captcha-turnstile")).await?;

        let solved = page
            .solve_captcha_with(&SolveOptions::default().verify_timeout(Duration::from_secs(5)))
            .await?
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed(
                    "solve_captcha_with did not detect shadow-DOM Turnstile widget",
                )
            })?;

        require(
            solved.captcha == Captcha::Turnstile
                && solved.attempts >= 1
                && solved.evidence.is_some(),
            format!("expected verified Turnstile solve with evidence, got {solved:?}"),
        )?;

        let token: String = page
            .evaluate_as("document.getElementById('cf-token')?.value ?? ''")
            .await?;
        require(
            token == "turnstile-cleared-token",
            format!("expected cf-turnstile-response token to be populated, got `{token}`"),
        )?;

        let moves: u64 = page.evaluate_as("window.__captchaMoves ?? 0").await?;
        require(
            moves >= 3,
            format!(
                "CAPTCHA solver should move pointer smoothly before clicking, got {moves} moves"
            ),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn live_cdp_solve_captcha_clears_friendly_captcha_and_datadome_slider() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let outcome: Result<()> = async {
        // 1. FriendlyCaptcha widget.
        let frc_page = browser.new_page().await?;
        frc_page.goto(server.url("/captcha-friendly")).await?;
        let frc_solved = frc_page
            .solve_captcha_with(&SolveOptions::default().verify_timeout(Duration::from_secs(5)))
            .await?
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed(
                    "solve_captcha_with did not detect FriendlyCaptcha widget",
                )
            })?;
        require(
            frc_solved.captcha == Captcha::FriendlyCaptcha && frc_solved.evidence.is_some(),
            format!("expected verified FriendlyCaptcha solve, got {frc_solved:?}"),
        )?;
        let frc_token: String = frc_page
            .evaluate_as("document.getElementById('frc-token')?.value ?? ''")
            .await?;
        require(
            frc_token == "frc-cleared-token",
            format!("expected frc-captcha-solution token, got `{frc_token}`"),
        )?;
        frc_page.close().await?;

        // 2. DataDome slider widget (drag-to-solve with human pointer motion).
        let slider_page = browser.new_page().await?;
        slider_page.goto(server.url("/captcha-slider")).await?;
        let slider_solved = slider_page
            .solve_captcha_with(
                &SolveOptions::default()
                    .verify_timeout(Duration::from_secs(5))
                    .success_marker("Boolean(window.__sliderCleared)"),
            )
            .await?
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed(
                    "solve_captcha_with did not detect DataDome slider iframe",
                )
            })?;
        require(
            slider_solved.captcha == Captcha::DataDome && slider_solved.evidence.is_some(),
            format!("expected verified DataDome slider drag solve, got {slider_solved:?}"),
        )?;
        let cleared: bool = slider_page
            .evaluate_as("Boolean(window.__sliderCleared)")
            .await?;
        let drag_moves: u64 = slider_page
            .evaluate_as("window.__sliderDragMoves ?? 0")
            .await?;
        require(
            cleared && drag_moves >= 3,
            format!("slider drag must complete smoothly: cleared={cleared}, moves={drag_moves}"),
        )?;
        slider_page.close().await?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn live_uc_base_case_solve_captcha_clears_turnstile_widget() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let cfg = base_case_config_builder_for(DriverMode::Uc).build()?;
    let mut sb = Box::pin(BaseCase::new(cfg)).await?;

    let outcome: Result<()> = async {
        sb.open(&server.url("/captcha-turnstile")).await?;
        let solved = sb
            .solve_captcha_with(&SolveOptions::default().verify_timeout(Duration::from_secs(5)))
            .await?
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed(
                    "BaseCase::solve_captcha_with did not detect Turnstile widget",
                )
            })?;
        require(
            solved.captcha == Captcha::Turnstile && solved.evidence.is_some(),
            format!("expected UC BaseCase Turnstile solve with evidence, got {solved:?}"),
        )?;
        let token: String = serde_json::from_value(
            sb.execute_script("return document.getElementById('cf-token')?.value ?? '';")
                .await?,
        )?;
        require(
            token == "turnstile-cleared-token",
            format!("UC BaseCase solve_captcha did not populate token: `{token}`"),
        )?;
        Ok(())
    }
    .await;

    let quit_res = sb.quit().await;
    outcome?;
    quit_res
}
