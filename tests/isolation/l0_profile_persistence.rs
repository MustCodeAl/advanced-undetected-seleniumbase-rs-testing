//! Layer 0 persistence tests for `user_data_dir`, cookie files, `SessionStore`, and UC restarts.

use std::collections::BTreeMap;

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    base_case_config_builder_for, launch_options_builder_for, launch_options_for,
};
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::probes::NAVIGATOR_AUDIT_JS;
use advanced_undetected_seleniumbase_rs_testing::{require, require_contains};
use seleniumbase_rs::sb_cdp::{Browser, Cookie, Session, SessionStore};
use seleniumbase_rs::{BaseCase, DriverMode, Result, SeleniumBaseError};
use serde::Deserialize;
use tempfile::TempDir;

/// Year 2100 UTC epoch timestamp used for persistent cookies without querying wall-clock time.
const PERSISTENT_COOKIE_EXPIRES: f64 = 4_102_444_800.0;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestartStealthAudit {
    webdriver: bool,
    window_leaks: Vec<String>,
    document_leaks: Vec<String>,
}

fn persistent_loopback_cookie(name: &str, value: &str) -> Cookie {
    let mut cookie = Cookie::new(name, value).domain("127.0.0.1");
    cookie.expires = Some(PERSISTENT_COOKIE_EXPIRES);
    cookie
}

#[tokio::test]
async fn cdp_user_data_dir_persists_cookies_and_local_storage_across_relaunch() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let profile_dir = TempDir::new()?;
    let url = server.base_url();

    {
        let opts = launch_options_builder_for(None)
            .user_data_dir(profile_dir.path())
            .build()?;
        let browser = Browser::launch(opts).await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(&url).await?;

            let cookie = persistent_loopback_cookie("persist_sid", "token_relaunch_42");
            page.cookies().set(&[cookie]).await?;
            page.evaluate("localStorage.setItem('persist_key', 'survives_restart_99')")
                .await?;

            let written_cookie = page.cookies().header().await?;
            require_contains(
                &written_cookie,
                "persist_sid=token_relaunch_42",
                "initial session cookie before close",
            )?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    {
        let opts = launch_options_builder_for(None)
            .user_data_dir(profile_dir.path())
            .build()?;
        let browser = Browser::launch(opts).await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(&url).await?;

            let cookie_header = page.cookies().header().await?;
            require_contains(
                &cookie_header,
                "persist_sid=token_relaunch_42",
                "persisted cookie after browser relaunch",
            )?;
            let stored: Option<String> = page
                .evaluate_as("localStorage.getItem('persist_key')")
                .await?;
            require(
                stored.as_deref() == Some("survives_restart_99"),
                format!("expected persisted localStorage value after relaunch, got {stored:?}"),
            )?;

            let audit: RestartStealthAudit = page.evaluate_as(NAVIGATOR_AUDIT_JS).await?;
            require(
                !audit.webdriver
                    && audit.window_leaks.is_empty()
                    && audit.document_leaks.is_empty(),
                format!("stealth regressed after persistent profile relaunch: {audit:?}"),
            )?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    Ok(())
}

#[tokio::test]
async fn cookie_file_and_session_store_transfer_state_between_fresh_browsers() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let temp = TempDir::new()?;
    let cookie_file = temp.path().join("cookies.json");
    let url = server.base_url();
    let store = SessionStore::new();

    {
        let browser_a = Browser::launch(launch_options_for(None)?).await?;
        let outcome: Result<()> = async {
            let page = browser_a.new_page().await?;
            page.goto(&url).await?;

            let cookie = persistent_loopback_cookie("transfer_token", "secret_val_777");
            page.cookies().set(&[cookie]).await?;
            page.evaluate("localStorage.setItem('theme', 'dark-stealth')")
                .await?;

            let saved_count = page.cookies().save(&cookie_file, None).await?;
            require(
                saved_count >= 1,
                format!("expected at least 1 saved cookie, got {saved_count}"),
            )?;

            let all_cookies = page.cookies().all().await?;
            let theme: String = page
                .evaluate_as("localStorage.getItem('theme') ?? ''")
                .await?;
            let snapshot = Session::builder()
                .cookies(all_cookies)
                .local_storage(url.clone(), BTreeMap::from([("theme".to_owned(), theme)]))
                .build();
            store.save("worker-alpha", snapshot);

            let redacted = format!("{store:?}");
            require(
                !redacted.contains("secret_val_777"),
                format!("SessionStore Debug leaked secret cookie value: {redacted}"),
            )?;
            Ok(())
        }
        .await;
        let close_res = browser_a.close().await;
        outcome?;
        close_res?;
    }

    {
        let browser_b = Browser::launch(launch_options_for(None)?).await?;
        let outcome: Result<()> = async {
            let page = browser_b.new_page().await?;
            page.goto(&url).await?;

            let before_cookie = page.cookies().header().await?;
            require(
                !before_cookie.contains("transfer_token"),
                format!("fresh browser unexpectedly had pre-existing cookie: {before_cookie}"),
            )?;

            let loaded_count = page.cookies().load(&cookie_file, None).await?;
            require(
                loaded_count >= 1,
                format!("expected at least 1 cookie loaded from file, got {loaded_count}"),
            )?;

            let restored = store.load("worker-alpha").ok_or_else(|| {
                SeleniumBaseError::assertion_failed("missing worker-alpha in SessionStore")
            })?;
            require(
                restored.local_storage().get("theme").map(String::as_str) == Some("dark-stealth"),
                format!(
                    "expected SessionStore localStorage theme=dark-stealth, got {:?}",
                    restored.local_storage()
                ),
            )?;

            for (key, val) in restored.local_storage() {
                let script = format!(
                    "localStorage.setItem({}, {})",
                    serde_json::to_string(key)?,
                    serde_json::to_string(val)?
                );
                page.evaluate(&script).await?;
            }
            page.reload().await?;

            let after_cookie = page.cookies().header().await?;
            require_contains(
                &after_cookie,
                "transfer_token=secret_val_777",
                "cookie restored into Browser B",
            )?;
            let after_theme: Option<String> =
                page.evaluate_as("localStorage.getItem('theme')").await?;
            require(
                after_theme.as_deref() == Some("dark-stealth"),
                format!("expected restored localStorage theme in Browser B, got {after_theme:?}"),
            )?;
            Ok(())
        }
        .await;
        let close_res = browser_b.close().await;
        outcome?;
        close_res?;
    }

    Ok(())
}

#[tokio::test]
async fn uc_mode_user_data_dir_persists_storage_and_clean_stealth_across_restart() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let profile_dir = TempDir::new()?;
    let url = server.base_url();

    {
        let cfg = base_case_config_builder_for(DriverMode::Uc)
            .user_data_dir(profile_dir.path())
            .build()?;
        let mut sb = Box::pin(BaseCase::new(cfg)).await?;
        let outcome: Result<()> = async {
            sb.open(&url).await?;
            sb.execute_script(
                "localStorage.setItem('uc_persist', 'uc_value_101'); document.cookie = 'uc_cookie=keep_me; max-age=3600; path=/';",
            )
            .await?;
            Ok(())
        }
        .await;
        let quit_res = sb.quit().await;
        outcome?;
        quit_res?;
    }

    {
        let cfg = base_case_config_builder_for(DriverMode::Uc)
            .user_data_dir(profile_dir.path())
            .build()?;
        let mut sb = Box::pin(BaseCase::new(cfg)).await?;
        let outcome: Result<()> = async {
            sb.open(&url).await?;
            let val: Option<String> = serde_json::from_value(
                sb.execute_script("return localStorage.getItem('uc_persist');")
                    .await?,
            )?;
            require(
                val.as_deref() == Some("uc_value_101"),
                format!("expected UC localStorage persistence after restart, got {val:?}"),
            )?;
            let cookies: String =
                serde_json::from_value(sb.execute_script("return document.cookie;").await?)?;
            require_contains(
                &cookies,
                "uc_cookie=keep_me",
                "UC persisted cookie after restart",
            )?;
            let audit: RestartStealthAudit = serde_json::from_value(
                sb.execute_script(&format!("return {NAVIGATOR_AUDIT_JS};"))
                    .await?,
            )?;
            require(
                !audit.webdriver
                    && audit.window_leaks.is_empty()
                    && audit.document_leaks.is_empty(),
                format!("UC stealth regressed after profile restart: {audit:?}"),
            )?;
            Ok(())
        }
        .await;
        let quit_res = sb.quit().await;
        outcome?;
        quit_res?;
    }

    Ok(())
}
