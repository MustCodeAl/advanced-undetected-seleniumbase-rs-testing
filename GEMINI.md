# GEMINI.md

Repository instructions for Antigravity working in `advanced-undetected-seleniumbase-rs-testing` (Rust `1.101`, `edition = "2024"`, MIT / Apache-2.0).

## Architecture

Shared test harness in `src/` (loopback secure-context server, multi-family browser discovery for Chromium/Gecko/WebKit, JS probes, strict assertion helpers) plus 28 integration test binaries under `tests/` organized by stealth layer:
- `tests/layer0_core/` (Core `seleniumbase-rs` Pure CDP, UC Mode, WebRTC, Human kinematics, Firefox BiDi, Safari WebKit)
- `tests/layer1_identity/` (Pure offline `seleniumbase-rs-stealth::identity` persona coherence across all OS x browser families)
- `tests/layer2_client/` (`StealthLayer` live browser masking, contradictions audit, Worker/iframe parity, Canvas/WebGL/Audio, geo/locale/timezone/screen, multi-family evasion plans)
- `tests/layer3_network/` (Always-on `network-spec` + `--features network` live TLS/JA3/JA4/H2/H3, `MitmProxy`, `FirefoxMitmPolicy`, WebSocket relay)
- `tests/layer4_session/` (`CdpSession` + `--features network` `StealthSession` / `HybridSession` escalation)
- `tests/detectors/` (Live anti-bot and fingerprint detectors: BotD, Rebrowser, Sannysoft, BrowserLeaks, PixelScan, Iphey, Incolumitas, Turnstile/Antibot/opt-in NowSecure)

## Workflow

- Check `mise tasks ls` and run `rtk mise run <task>` (`mise run gate`, `mise run test-offline`, `mise run lint-network`, `mise run unsloppy-changed`).
- Always use `rtk cargo nextest run` (reserve `cargo test --doc` strictly for doctests).
- Zero bare `.unwrap()`, zero `#[allow]` or shortcut `#[expect]`, zero load-only tests without assertions, and never stage `.unsloppy/` or `latest_logs/`.
