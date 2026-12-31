//! Layer 2 verification of media device, Bluetooth, battery, and network-connection spoofing.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{require, require_contains};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs_stealth::client::{PageFingerprintExt, StealthLayer};
use seleniumbase_rs_stealth::identity::fingerprint::settings::{MediaDeviceSpec, MediaDevices};
use seleniumbase_rs_stealth::identity::{Fingerprint, OsType, Spoof};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnumeratedDevice {
    device_id: String,
    group_id: String,
    kind: String,
    label: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DevicesAudit {
    devices: Vec<EnumeratedDevice>,
    enum_to_string: String,
    bluetooth_available: Option<bool>,
    to_json_ok: bool,
}

const DEVICES_AUDIT_JS: &str = r#"(async () => {
    const raw = navigator.mediaDevices && navigator.mediaDevices.enumerateDevices
        ? await navigator.mediaDevices.enumerateDevices()
        : [];
    const devices = raw.map((d) => ({
        deviceId: String(d.deviceId || ""),
        groupId: String(d.groupId || ""),
        kind: String(d.kind || ""),
        label: String(d.label || "")
    }));
    const toJsonOk = raw.every((d) => typeof d.toJSON === "function" && d.toJSON().kind === d.kind);
    const enumToString = typeof MediaDevices !== "undefined" && MediaDevices.prototype.enumerateDevices
        ? Function.prototype.toString.call(MediaDevices.prototype.enumerateDevices)
        : "";
    let bluetoothAvailable = null;
    if (navigator.bluetooth && typeof navigator.bluetooth.getAvailability === "function") {
        try {
            bluetoothAvailable = await navigator.bluetooth.getAvailability();
        } catch (_err) {
            bluetoothAvailable = null;
        }
    }
    return { devices, enumToString, bluetoothAvailable, toJsonOk };
})()"#;

#[test]
fn offline_media_devices_counts_labelled_and_off_variants_build_clean_plans() -> Result<()> {
    let counts_fp = Fingerprint::builder()
        .os_type(OsType::Windows)
        .seed(5150)
        .media_devices(MediaDevices::counts(2, 3, 1))
        .bluetooth(false)
        .build()?;
    let counts_layer = StealthLayer::new(counts_fp);
    let counts_script = counts_layer.bundle().script();
    require(
        counts_script.contains("audioinput-") && counts_script.contains("videoinput-"),
        "MediaDevices::counts plan should synthesize audioinput and videoinput entries",
    )?;

    let custom_devices = vec![
        MediaDeviceSpec {
            kind: "audioinput".to_owned(),
            device_id: "mic-studio-01".to_owned(),
            group_id: "grp-usb-01".to_owned(),
            label: "USB Studio Mic".to_owned(),
        },
        MediaDeviceSpec {
            kind: "videoinput".to_owned(),
            device_id: "cam-hd-01".to_owned(),
            group_id: "grp-usb-02".to_owned(),
            label: "HD Pro Webcam".to_owned(),
        },
    ];
    let labelled_fp = Fingerprint::builder()
        .os_type(OsType::Windows)
        .seed(5150)
        .media_devices(MediaDevices::labelled(custom_devices))
        .bluetooth(true)
        .build()?;
    let labelled_layer = StealthLayer::new(labelled_fp);
    let labelled_script = labelled_layer.bundle().script();
    require_contains(
        labelled_script,
        "mic-studio-01",
        "labelled deviceId in script",
    )?;
    require_contains(
        labelled_script,
        "HD Pro Webcam",
        "labelled camera label in script",
    )?;

    let off_fp = Fingerprint::builder()
        .os_type(OsType::Windows)
        .seed(5150)
        .media_devices(Spoof::Off)
        .build()?;
    let off_layer = StealthLayer::new(off_fp);
    let off_script = off_layer.bundle().script();
    require_contains(
        off_script,
        "const devices = [];",
        "Spoof::Off media devices empty array",
    )?;
    Ok(())
}

#[tokio::test]
async fn live_media_devices_counts_and_bluetooth_spoof_in_chrome() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let fp = Fingerprint::builder()
        .os_type(OsType::Windows)
        .seed(5150)
        .media_devices(MediaDevices::counts(2, 3, 1))
        .bluetooth(false)
        .build()?;
    let layer = StealthLayer::new(fp);

    let browser = Browser::launch(launch_options_for(None)?).await?;
    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.apply_stealth(&layer).await?;
        page.goto(server.base_url()).await?;

        let audit: DevicesAudit = page.evaluate_as(DEVICES_AUDIT_JS).await?;
        let audio_in = audit
            .devices
            .iter()
            .filter(|d| d.kind == "audioinput")
            .count();
        let audio_out = audit
            .devices
            .iter()
            .filter(|d| d.kind == "audiooutput")
            .count();
        let video_in = audit
            .devices
            .iter()
            .filter(|d| d.kind == "videoinput")
            .count();

        require(
            audio_in == 2 && audio_out == 3 && video_in == 1,
            format!(
                "expected (2 audioinput, 3 audiooutput, 1 videoinput), got ({audio_in}, {audio_out}, {video_in}): {:?}",
                audit.devices
            ),
        )?;
        require(
            audit.to_json_ok,
            "spoofed MediaDeviceInfo entries must expose working toJSON()",
        )?;
        require_contains(
            &audit.enum_to_string,
            "[native code]",
            "enumerateDevices toString native mask",
        )?;
        for dev in &audit.devices {
            require(
                !dev.device_id.is_empty() && !dev.group_id.is_empty(),
                format!("spoofed device must have non-empty ids: {dev:?}"),
            )?;
            let lower = dev.label.to_ascii_lowercase();
            require(
                !lower.contains("macbook")
                    && !lower.contains("facetime")
                    && !lower.contains("coreaudio"),
                format!("host macOS hardware label leaked into Windows persona: {dev:?}"),
            )?;
        }
        if let Some(bt) = audit.bluetooth_available {
            require(
                !bt,
                "expected navigator.bluetooth.getAvailability() to resolve false when spoofed off",
            )?;
        }
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn live_media_devices_labelled_and_off_override_enumeration() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let expected = vec![
        MediaDeviceSpec {
            kind: "audioinput".to_owned(),
            device_id: "custom-mic-77".to_owned(),
            group_id: "custom-grp-1".to_owned(),
            label: "Studio Condenser 77".to_owned(),
        },
        MediaDeviceSpec {
            kind: "audiooutput".to_owned(),
            device_id: "custom-spk-88".to_owned(),
            group_id: "custom-grp-1".to_owned(),
            label: "Desktop Monitor Speakers".to_owned(),
        },
        MediaDeviceSpec {
            kind: "videoinput".to_owned(),
            device_id: "custom-cam-99".to_owned(),
            group_id: "custom-grp-2".to_owned(),
            label: "Logi StreamCam 1080p".to_owned(),
        },
    ];
    let labelled_fp = Fingerprint::builder()
        .os_type(OsType::Windows)
        .seed(5150)
        .media_devices(MediaDevices::labelled(expected.clone()))
        .build()?;
    let off_fp = Fingerprint::builder()
        .os_type(OsType::Windows)
        .seed(5150)
        .media_devices(Spoof::Off)
        .build()?;
    let labelled_layer = StealthLayer::new(labelled_fp);
    let off_layer = StealthLayer::new(off_fp);

    let browser = Browser::launch(launch_options_for(None)?).await?;
    let outcome: Result<()> = async {
        let labelled_page = browser.new_page().await?;
        labelled_page.apply_stealth(&labelled_layer).await?;
        labelled_page.goto(server.base_url()).await?;
        let labelled_audit: DevicesAudit = labelled_page.evaluate_as(DEVICES_AUDIT_JS).await?;

        require(
            labelled_audit.devices.len() == expected.len(),
            format!(
                "expected {} labelled devices, got {}: {:?}",
                expected.len(),
                labelled_audit.devices.len(),
                labelled_audit.devices
            ),
        )?;
        for (got, want) in labelled_audit.devices.iter().zip(&expected) {
            require(
                got.kind == want.kind
                    && got.device_id == want.device_id
                    && got.group_id == want.group_id
                    && got.label == want.label,
                format!("labelled device mismatch: got {got:?}, want {want:?}"),
            )?;
        }

        let off_page = browser.new_page().await?;
        off_page.apply_stealth(&off_layer).await?;
        off_page.goto(server.base_url()).await?;
        let off_audit: DevicesAudit = off_page.evaluate_as(DEVICES_AUDIT_JS).await?;
        require(
            off_audit.devices.is_empty(),
            format!(
                "expected empty device list under Spoof::Off, got {:?}",
                off_audit.devices
            ),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
