//! Live `rebrowser` bot-detector verification under Pure CDP Chrome.

use std::collections::BTreeMap;
use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_non_empty_str, require_not_contains_ci,
};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::{Result, SeleniumBaseError};
use serde_json::Value;

const REBROWSER_URL: &str = "https://bot-detector.rebrowser.net/";
const DETECTOR_TIMEOUT: Duration = Duration::from_secs(35);

const REQUIRED_CHECKS: [&str; 6] = [
    "navigatorWebdriver",
    "sourceurlLeak",
    "dummyFn",
    "exposeFunctionLeak",
    "platformMismatch",
    "workerConsistency",
];

const REBROWSER_READY_JS: &str = r#"(() => {
    const required = [
        "navigatorwebdriver",
        "sourceurlleak",
        "dummyfn",
        "exposefunctionleak",
        "platformmismatch",
        "workerconsistency"
    ];
    const hasAllKeys = (payload) => {
        const seen = new Set();
        if (Array.isArray(payload)) {
            for (const item of payload) {
                if (item && typeof item === "object") {
                    const raw = item.type || item.name || item.id || "";
                    const key = String(raw).toLowerCase().replace(/[^a-z0-9]/g, "");
                    if (key) seen.add(key);
                }
            }
        } else if (payload && typeof payload === "object") {
            for (const k of Object.keys(payload)) {
                const key = String(k).toLowerCase().replace(/[^a-z0-9]/g, "");
                if (key) seen.add(key);
            }
        }
        return required.every((k) => seen.has(k));
    };
    if (window.__rebrowser_results && hasAllKeys(window.__rebrowser_results)) {
        return true;
    }
    const area = document.querySelector('#detections-json');
    if (area) {
        const text = (area.value || area.textContent || "").trim();
        if (text.length > 20 && (text.startsWith("[") || text.startsWith("{"))) {
            try {
                if (hasAllKeys(JSON.parse(text))) {
                    return true;
                }
            } catch (_err) {}
        }
    }
    const rows = Array.from(document.querySelectorAll("table tr"));
    const seenRows = new Set();
    for (const row of rows) {
        const text = (row.innerText || "").toLowerCase().replace(/[^a-z0-9]/g, "");
        for (const key of required) {
            if (text.includes(key)) seenRows.add(key);
        }
    }
    return seenRows.size === required.length;
})()"#;

const REBROWSER_EXTRACT_JS: &str = r#"(() => {
    const checks = {};
    const record = (name, rating, text, isRed) => {
        if (!name) return;
        const key = String(name).trim().toLowerCase().replace(/[^a-z0-9]/g, "");
        if (!key) return;
        checks[key] = {
            name: String(name).trim(),
            rating: typeof rating === "number" ? rating : null,
            text: String(text || "").trim(),
            isRed: Boolean(isRed)
        };
    };

    const ingestPayload = (payload) => {
        if (Array.isArray(payload)) {
            for (const item of payload) {
                if (item && typeof item === "object") {
                    const name = item.type || item.name || item.id || "";
                    const rating = typeof item.rating === "number" ? item.rating : null;
                    const note = item.note || item.message || item.status || "";
                    record(name, rating, note, rating !== null && rating > 0);
                }
            }
        } else if (payload && typeof payload === "object") {
            for (const [key, item] of Object.entries(payload)) {
                if (item && typeof item === "object") {
                    const rating = typeof item.rating === "number" ? item.rating : null;
                    const note = item.note || item.message || item.status || "";
                    record(key, rating, note, rating !== null && rating > 0);
                } else {
                    record(key, null, String(item), item === true);
                }
            }
        }
    };

    if (window.__rebrowser_results) {
        ingestPayload(window.__rebrowser_results);
    }
    const area = document.querySelector('#detections-json');
    if (area) {
        const raw = (area.value || area.textContent || "").trim();
        if (raw) {
            try { ingestPayload(JSON.parse(raw)); } catch (_err) {}
        }
    }
    for (const row of document.querySelectorAll("table tr")) {
        const cells = Array.from(row.querySelectorAll("th, td"));
        if (cells.length < 2) continue;
        const name = (cells[0].innerText || "").trim();
        const statusText = cells.slice(1).map((c) => (c.innerText || "").trim()).join(" ");
        const cls = `${row.className || ""} ${cells.map((c) => c.className || "").join(" ")}`.toLowerCase();
        const isRed = statusText.includes("\u{1F534}")
            || cls.includes("danger")
            || cls.includes("fail")
            || cls.includes("red");
        const norm = name.toLowerCase().replace(/[^a-z0-9]/g, "");
        if (norm && !(norm in checks)) {
            record(name, null, statusText, isRed);
        }
    }
    return {
        checks,
        webdriver: navigator.webdriver === true,
        userAgent: navigator.userAgent
    };
})()"#;

fn normalize_key(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

fn check_entry_clean(label: &str, entry: &Value) -> Result<()> {
    let rating = entry.get("rating").and_then(Value::as_i64);
    let is_red = entry.get("isRed").and_then(Value::as_bool).unwrap_or(false);
    let text = entry
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let lower = text.to_ascii_lowercase();

    if let Some(score) = rating {
        require(
            score <= 0,
            format!("rebrowser `{label}` flagged detected with rating {score}: {text}"),
        )?;
    }
    require(
        !is_red && !text.contains('\u{1F534}'),
        format!("rebrowser `{label}` rendered red/failed: {text}"),
    )?;
    let flagged_text =
        (lower.contains("detected") && !lower.contains("not detected")) || lower.contains("failed");
    require(
        !flagged_text,
        format!("rebrowser `{label}` reported detection text: {text}"),
    )
}

#[tokio::test]
async fn rebrowser_detector_core_checks_are_not_flagged() -> Result<()> {
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let check: Result<()> = async {
        let page = browser.default_page().await?;
        page.goto(REBROWSER_URL).await?;
        page.with_timeout(DETECTOR_TIMEOUT)
            .wait_for_function(REBROWSER_READY_JS)
            .await?;

        let report: Value = page.evaluate(REBROWSER_EXTRACT_JS).await?;
        let checks_obj = report
            .get("checks")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                SeleniumBaseError::assertion_failed("rebrowser probe did not return `checks` map")
            })?;
        let lookup: BTreeMap<String, &Value> = checks_obj
            .iter()
            .map(|(k, v)| (normalize_key(k), v))
            .collect();

        for check_name in REQUIRED_CHECKS {
            let key = normalize_key(check_name);
            let entry = lookup.get(&key).ok_or_else(|| {
                SeleniumBaseError::assertion_failed(format!(
                    "rebrowser result missing `{check_name}` (available keys: {:?})",
                    lookup.keys().collect::<Vec<_>>()
                ))
            })?;
            check_entry_clean(check_name, entry)?;
        }

        let webdriver = report
            .get("webdriver")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        require(!webdriver, "navigator.webdriver was true on rebrowser")?;

        let user_agent = require_non_empty_str(&report, "userAgent", "rebrowser probe")?;
        require_not_contains_ci(user_agent, "HeadlessChrome", "rebrowser userAgent")
    }
    .await;

    let close_res = browser.close().await;
    check?;
    close_res?;
    Ok(())
}
