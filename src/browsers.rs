//! Cross-family browser discovery (Chromium, Gecko/Firefox, WebKit/Safari) and launch helpers.

use std::path::{Path, PathBuf};

use seleniumbase_rs::Result;
use seleniumbase_rs::browser::config::{Browser as WdBrowser, BrowserConfigBuilder, DriverMode};
use seleniumbase_rs::sb_cdp::{LaunchOptions, LaunchOptionsBuilder};

/// Top-level rendering/engine family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserFamily {
    /// Blink / V8 engines (Chrome, Brave, Edge, Chromium).
    Chromium,
    /// Gecko / `SpiderMonkey` (Firefox).
    Gecko,
    /// WebKit / `JavaScriptCore` (Safari).
    WebKit,
}

/// Specific Chromium-based browser binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChromiumBrowser {
    /// Google Chrome.
    Chrome,
    /// Brave Browser.
    Brave,
    /// Microsoft Edge.
    Edge,
    /// Open-source Chromium.
    Chromium,
}

impl ChromiumBrowser {
    /// Short display label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Brave => "brave",
            Self::Edge => "edge",
            Self::Chromium => "chromium",
        }
    }

    /// Candidate binary paths on the current operating system.
    fn candidates(self) -> &'static [&'static str] {
        #[cfg(target_os = "macos")]
        {
            match self {
                Self::Chrome => &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
                Self::Brave => &["/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"],
                Self::Edge => &["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"],
                Self::Chromium => &["/Applications/Chromium.app/Contents/MacOS/Chromium"],
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            match self {
                Self::Chrome => &[
                    "/usr/bin/google-chrome-stable",
                    "/usr/bin/google-chrome",
                    "/usr/local/bin/google-chrome",
                ],
                Self::Brave => &["/usr/bin/brave-browser", "/usr/bin/brave"],
                Self::Edge => &["/usr/bin/microsoft-edge-stable", "/usr/bin/microsoft-edge"],
                Self::Chromium => &["/usr/bin/chromium", "/usr/bin/chromium-browser"],
            }
        }
    }
}

/// Returns every installed Chromium-family browser binary found on this machine.
#[must_use]
pub fn installed_chromium_browsers() -> Vec<(ChromiumBrowser, PathBuf)> {
    let all = [
        ChromiumBrowser::Chrome,
        ChromiumBrowser::Brave,
        ChromiumBrowser::Edge,
        ChromiumBrowser::Chromium,
    ];
    let mut found = Vec::new();
    for browser in all {
        for path in browser.candidates() {
            let candidate = PathBuf::from(path);
            if candidate.is_file() {
                found.push((browser, candidate));
                break;
            }
        }
    }
    found
}

/// Finds an installed Firefox binary when present on macOS or Linux.
#[must_use]
pub fn installed_firefox() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let candidates = [
        "/Applications/Firefox.app/Contents/MacOS/firefox",
        "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
        "/Applications/Firefox Nightly.app/Contents/MacOS/firefox",
    ];
    #[cfg(not(target_os = "macos"))]
    let candidates = [
        "/usr/bin/firefox",
        "/usr/bin/firefox-esr",
        "/usr/local/bin/firefox",
    ];
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

/// Reports whether `safaridriver` exists on macOS.
#[must_use]
pub fn safari_driver_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let candidates = [
            "/usr/bin/safaridriver",
            "/System/Cryptexes/App/usr/bin/safaridriver",
        ];
        candidates
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Reads `SB_HEADLESS` from the environment (truthy when `1`/`true`/`yes`/`on`).
#[must_use]
pub fn headless_from_env() -> bool {
    std::env::var("SB_HEADLESS").is_ok_and(|val| {
        matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Reads `RUN_NOWSECURE=1` for opt-in live `nowsecure.nl` execution.
#[must_use]
pub fn run_nowsecure_enabled() -> bool {
    std::env::var("RUN_NOWSECURE").is_ok_and(|val| val.trim() == "1")
}

/// Builds a `LaunchOptionsBuilder` honoring `SB_HEADLESS` and an optional executable path.
#[must_use]
pub fn launch_options_builder_for(executable: Option<&Path>) -> LaunchOptionsBuilder {
    let mut builder = LaunchOptions::builder();
    if headless_from_env() {
        builder = builder.headless(true);
    }
    if let Some(path) = executable {
        builder = builder.executable_path(path.to_path_buf());
    }
    builder
}

/// Builds a `BrowserConfigBuilder` for Chrome in `mode` honoring `SB_HEADLESS`.
pub fn base_case_config_builder_for(mode: DriverMode) -> BrowserConfigBuilder {
    seleniumbase_rs::browser::config::BrowserConfig::builder()
        .browser(WdBrowser::Chrome)
        .mode(mode)
        .headless(headless_from_env())
}

/// Builds `LaunchOptions` honoring `SB_HEADLESS` and an optional explicit browser executable path.
///
/// # Errors
///
/// Returns [`seleniumbase_rs::SeleniumBaseError`] if `LaunchOptionsBuilder::build` rejects the config.
pub fn launch_options_for(executable: Option<&Path>) -> Result<LaunchOptions> {
    launch_options_builder_for(executable).build()
}

#[cfg(test)]
mod tests {
    use super::{ChromiumBrowser, launch_options_for};

    #[test]
    fn browser_labels_and_default_launch_options_work() {
        assert_eq!(ChromiumBrowser::Chrome.label(), "chrome", "chrome label");
        assert_eq!(ChromiumBrowser::Brave.label(), "brave", "brave label");
        assert_eq!(ChromiumBrowser::Edge.label(), "edge", "edge label");
        assert_eq!(
            ChromiumBrowser::Chromium.label(),
            "chromium",
            "chromium label"
        );
        assert!(
            launch_options_for(None).is_ok(),
            "default launch options should build cleanly"
        );
    }
}
