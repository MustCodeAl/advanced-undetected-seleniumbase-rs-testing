//! Shared harness for `advanced-undetected-seleniumbase-rs-testing`.

pub mod browsers;
pub mod harness;
pub mod probes;

use seleniumbase_rs::{Result, SeleniumBaseError};
use seleniumbase_rs_stealth::client::StealthLayer;

/// Returns a default [`StealthLayer`] for integration tests.
#[must_use]
pub fn default_stealth_layer() -> StealthLayer {
    StealthLayer::default()
}

/// Outcome of an invariant check passed to [`require`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The invariant held.
    Pass,
    /// The invariant failed.
    Fail,
}

impl From<bool> for Check {
    fn from(passed: bool) -> Self {
        if passed { Self::Pass } else { Self::Fail }
    }
}

/// Returns `Err(SeleniumBaseError::assertion_failed(msg))` when `condition` evaluates to [`Check::Fail`].
///
/// # Errors
///
/// Returns an assertion error describing the violated invariant.
pub fn require(condition: impl Into<Check>, message: impl Into<String>) -> Result<()> {
    match condition.into() {
        Check::Pass => Ok(()),
        Check::Fail => Err(SeleniumBaseError::assertion_failed(message.into())),
    }
}

/// Checks that `haystack` contains `needle` (case-sensitive).
///
/// # Errors
///
/// Returns an assertion error when `needle` is missing from `haystack`.
pub fn require_contains(haystack: &str, needle: &str, context: &str) -> Result<()> {
    require(
        haystack.contains(needle),
        format!("{context}: expected `{needle}` in `{haystack}`"),
    )
}

/// Checks that `haystack` does not contain `forbidden` (case-insensitive).
///
/// # Errors
///
/// Returns an assertion error when `forbidden` appears in `haystack`.
pub fn require_not_contains_ci(haystack: &str, forbidden: &str, context: &str) -> Result<()> {
    require(
        !haystack
            .to_ascii_lowercase()
            .contains(&forbidden.to_ascii_lowercase()),
        format!("{context}: unexpected `{forbidden}` in `{haystack}`"),
    )
}

/// Checks that a JSON object has a non-empty string field at `key`.
///
/// # Errors
///
/// Returns an assertion error when the field is missing or empty.
pub fn require_non_empty_str<'a>(
    value: &'a serde_json::Value,
    key: &str,
    context: &str,
) -> Result<&'a str> {
    let text = value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            SeleniumBaseError::assertion_failed(format!("{context}: missing string field `{key}`"))
        })?;
    require(
        !text.trim().is_empty(),
        format!("{context}: string field `{key}` was empty"),
    )?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::{require, require_contains, require_non_empty_str, require_not_contains_ci};

    #[test]
    fn assertion_helpers_validate_and_reject() {
        assert!(require(true, "ok").is_ok(), "true condition must pass");
        assert!(require(false, "boom").is_err(), "false condition must fail");
        assert!(
            require_contains("Mozilla/5.0 Chrome", "Chrome", "ua").is_ok(),
            "substring match must pass"
        );
        assert!(
            require_not_contains_ci("Mozilla/5.0 Chrome", "HeadlessChrome", "ua").is_ok(),
            "absent forbidden substring must pass"
        );
        assert!(
            require_not_contains_ci("HeadlessChrome/140", "headlesschrome", "ua").is_err(),
            "case-insensitive forbidden substring must fail"
        );
        let obj = serde_json::json!({ "ua": "Chrome/140", "empty": "  " });
        assert_eq!(
            require_non_empty_str(&obj, "ua", "probe").expect("ua field"),
            "Chrome/140",
            "non-empty string field should be returned"
        );
        assert!(
            require_non_empty_str(&obj, "empty", "probe").is_err(),
            "blank string field must fail"
        );
    }
}
