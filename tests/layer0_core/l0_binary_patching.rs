//! Layer 0 binary-level anti-detection patching tests for `ChromedriverPatcher` and `ChromeBinaryPatcher`.

use std::fs;
use std::str::FromStr;

use advanced_undetected_seleniumbase_rs_testing::require;
use seleniumbase_rs::Result;
use seleniumbase_rs::undetected::patcher::{
    BinaryFormat, BinaryMarkerReport, ChromeBinaryPatcher, ChromedriverPatcher, EnginePatch,
    PatchPreset, engine_spoofing_args, find_system_chrome, patch_bytes,
};

fn synthetic_driver_fixture() -> Vec<u8> {
    let mut bytes = Vec::from(b"\xcf\xfa\xed\xfe\x00\x00\x00\x00".as_slice());
    bytes.extend_from_slice(
        b"var key = '$cdc_asdjflasutopfhvcZLmcfl_';\
          window.cdc_asdjflasutopfhvcZLmcfl_Array = window.Array;\
          {window.cdc_abcdef1234567890abcdef_Symbol;}\
          window.__webdriver_evaluate = 1;\
          window.__selenium_unwrapped = 1;\
          window.domAutomation = true;\
          const ua = 'HeadlessChrome/140.0.0.0';\
          navigator.webdriver = true;\
          const drv = 'ChromeDriver/140.0.7339.0';\
          //# sourceURL=__puppeteer_evaluation_script__\n",
    );
    bytes
}

#[test]
fn detects_elf_macho_pe_and_unknown_container_headers() -> Result<()> {
    require(
        BinaryFormat::detect(b"\x7fELF\x02\x01\x01\x00") == BinaryFormat::Elf,
        "ELF magic should detect as Elf",
    )?;
    require(
        BinaryFormat::detect(b"\xcf\xfa\xed\xfe\x00\x00\x00\x00") == BinaryFormat::MachO,
        "Mach-O 64-bit magic should detect as MachO",
    )?;
    require(
        BinaryFormat::detect(b"\xca\xfe\xba\xbe\x00\x00\x00\x02") == BinaryFormat::MachO,
        "Mach-O fat magic should detect as MachO",
    )?;
    require(
        BinaryFormat::detect(b"MZ\x90\x00\x03\x00\x00\x00") == BinaryFormat::Pe,
        "PE/MZ magic should detect as Pe",
    )?;
    require(
        BinaryFormat::detect(b"plain text fixture") == BinaryFormat::Unknown,
        "non-binary text should detect as Unknown",
    )?;
    Ok(())
}

#[test]
fn patch_presets_preserve_length_and_scrub_automation_markers() -> Result<()> {
    let original = synthetic_driver_fixture();
    let before = BinaryMarkerReport::from_bytes("fixture.bin", &original);
    require(
        before.format == BinaryFormat::MachO,
        format!("expected MachO fixture format, got {:?}", before.format),
    )?;
    require(
        before.needs_patch(),
        format!(
            "unpatched fixture must report needs_patch: {}",
            before.summary()
        ),
    )?;
    require(
        before.counts.cdc_prefixes > 0
            && before.counts.webdriver_markers > 0
            && before.counts.headless_user_agent > 0,
        format!("expected cdc/webdriver/headless markers before patch: {before}"),
    )?;

    for preset_name in ["balanced", "all", "aggressive", "chrome-binary"] {
        let preset = PatchPreset::from_str(preset_name)?;
        let (patched, replaced) = patch_bytes(&original, &preset.to_patch());
        require(
            patched.len() == original.len() && replaced > 0,
            format!(
                "preset {preset_name} changed binary length ({} != {}) or replaced 0 markers ({replaced})",
                patched.len(),
                original.len()
            ),
        )?;
        let after = BinaryMarkerReport::from_bytes("patched.bin", &patched);
        require(
            after.counts.total() < before.counts.total(),
            format!(
                "preset {preset_name} did not reduce markers: before={} after={}",
                before.counts.total(),
                after.counts.total()
            ),
        )?;
    }

    let (aggressive, aggressive_replaced) = patch_bytes(&original, &EnginePatch::aggressive());
    let aggressive_report = BinaryMarkerReport::from_bytes("aggressive.bin", &aggressive);
    require(
        aggressive_replaced > 0 && !aggressive_report.needs_patch(),
        format!(
            "aggressive patch left core markers behind (replaced={aggressive_replaced}): {}",
            aggressive_report.summary()
        ),
    )?;
    require(
        aggressive_report.counts.headless_user_agent == 0
            && aggressive_report.counts.source_urls == 0
            && aggressive_report.counts.dom_automation == 0,
        format!("aggressive patch left extended markers: {aggressive_report}"),
    )?;

    let (repatched, repatched_count) = patch_bytes(&aggressive, &EnginePatch::aggressive());
    require(
        repatched == aggressive && repatched_count == 0,
        format!(
            "re-patching an already aggressively patched buffer must be idempotent (repatched_count={repatched_count})"
        ),
    )?;
    Ok(())
}

#[test]
fn chromedriver_patcher_creates_backup_and_scrubs_on_disk() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let driver_path = dir.path().join("chromedriver");
    let original = synthetic_driver_fixture();
    fs::write(&driver_path, &original)?;

    let before = BinaryMarkerReport::inspect(&driver_path)?;
    require(before.needs_patch(), "fixture driver must need patching")?;

    ChromedriverPatcher::new(&driver_path).patch(EnginePatch::all())?;

    let backup_path = dir.path().join("chromedriver.orig");
    require(
        backup_path.is_file(),
        "ChromedriverPatcher with EnginePatch::all() must write .orig backup",
    )?;
    require(
        fs::read(&backup_path)? == original,
        "backup must preserve exact original bytes",
    )?;

    let patched_bytes = fs::read(&driver_path)?;
    require(
        patched_bytes.len() == original.len(),
        "on-disk patched driver must preserve exact byte length",
    )?;
    let after = BinaryMarkerReport::inspect(&driver_path)?;
    require(
        !after.needs_patch(),
        format!(
            "on-disk patched driver still needs patch: {}",
            after.summary()
        ),
    )?;
    Ok(())
}

#[test]
fn chrome_binary_patcher_caches_patched_copy_without_mutating_source() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("chrome_bin");
    let cache_dir = dir.path().join("patch_cache");
    let original = synthetic_driver_fixture();
    fs::write(&source, &original)?;

    let patcher = ChromeBinaryPatcher::new(&source).cache_dir(&cache_dir);
    let first = patcher.patch(EnginePatch::stealth_browser())?;
    let second = patcher.patch(EnginePatch::stealth_browser())?;

    require(
        first == second,
        format!(
            "ChromeBinaryPatcher cache path must be deterministic: {} vs {}",
            first.display(),
            second.display()
        ),
    )?;
    require(
        fs::read(&source)? == original,
        "ChromeBinaryPatcher must never mutate the original browser binary",
    )?;

    let patched_bytes = fs::read(&first)?;
    require(
        patched_bytes.len() == original.len(),
        "cached browser copy must preserve exact byte length",
    )?;
    let report = BinaryMarkerReport::inspect(&first)?;
    require(
        report.counts.headless_user_agent == 0
            && report.counts.navigator_webdriver == 0
            && report.counts.dom_automation == 0
            && report.counts.source_urls == 0,
        format!("stealth_browser preset left markers in cached copy: {report}"),
    )?;
    Ok(())
}

#[test]
fn engine_spoofing_args_and_system_chrome_discovery_are_coherent() -> Result<()> {
    let args = engine_spoofing_args();
    require(
        args.iter()
            .any(|arg| arg == "--disable-blink-features=AutomationControlled"),
        "engine_spoofing_args must disable AutomationControlled",
    )?;
    require(
        args.iter()
            .any(|arg| arg.starts_with("--force-webrtc-ip-handling-policy=")),
        "engine_spoofing_args must enforce WebRTC IP handling policy",
    )?;
    if let Some(chrome) = find_system_chrome() {
        require(
            chrome.exists(),
            format!(
                "discovered system chrome path does not exist: {}",
                chrome.display()
            ),
        )?;
    }
    Ok(())
}
