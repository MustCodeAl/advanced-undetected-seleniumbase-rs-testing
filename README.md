# advanced-undetected-seleniumbase-rs-testing

End-to-end stealth and anti-detection verification suite covering all five layers of `seleniumbase-rs` and `seleniumbase-rs-stealth` across Chromium (Chrome, Brave, Edge, Chromium), Gecko (Firefox BiDi), and WebKit (Safari) browser families.

Every test validates explicit invariants (zero load-only tests and zero empty-loop passes).

## Coverage Matrix

| Layer | Directory | What is verified |
| --- | --- | --- |
| **Layer 0: Core Engine** | `tests/layer0_core/` | All engine modes (`DriverMode::WebDriver`, `DriverMode::Cdp` + `activate_cdp_mode`, `DriverMode::Uc`, Pure CDP, Stealthy Playwright Mode via `PlaywrightPage` and `PlaywrightSidecar` over CDP and UC `BaseCase`), `navigator.webdriver` absence, zero `cdc_`/`__webdriver`/`__selenium`/`domAutomation` leaks, `Function.prototype.toString` `[native code]` checks, `Runtime.enable` `console.debug` leak traps, `WebRtcPolicy` RFC1918 ICE IP blocking, human-likeness kinematics (bell-curve pointer velocity, click landing scatter, dwell variance, keystroke CV, self-corrected typos), persistent `user_data_dir` + `SessionStore` + cookie-file state across restarts, supercookie and storage containerization (HTTP ETag/`If-None-Match` cache, `IndexedDB`, Cache API, OPFS, `BroadcastChannel`, `window.name`, cookies, `localStorage`/`sessionStorage` across tabs, windows, contexts, sites, and separate disk profiles), CAPTCHA detection and solving (Shadow DOM Turnstile, FriendlyCaptcha, DataDome slider drag, UC Mode `BaseCase::solve_captcha_with`, and challenge-response classification), UC Mode `reconnect()` DOM/cookie persistence, binary patching (`ChromedriverPatcher` and `ChromeBinaryPatcher` across `PatchPreset`s and real `chromedriver` copies), driver-level tests (`chromedriver`, `geckodriver`, `FirefoxBidiBrowser`), headed vs headless stealth parity, and multi-family browser checks (Chromium, Gecko, WebKit). |
| **Layer 1: Identity** | `tests/layer1_identity/` | Offline cross-OS x cross-browser persona coherence (`audit_coherence`) across Chrome, Edge, Brave, Firefox, and Safari on Windows, macOS, Linux, Android, and iOS; seeded determinism; `Spoof` and `StealthPolicy` tiers; JSON round-trips. |
| **Layer 2: Client Masking** | `tests/layer2_client/` | Real-browser `StealthLayer` (`balanced` and `strict`) consistency against all 34 closed contradiction rules (`CapturedFingerprint::contradictions`), low-level vs high-level spoofing leak checks across CDP/JS/HTTP/Worker/iframe boundaries, emulated hardware/OS/timezone/locale/mobile matrix, media device (`MediaDevices::counts`, `MediaDevices::labelled`, `Spoof::Off`) and Bluetooth spoofing, persistent identities (disk-saved persona + noise seeds with zero UA/WebGL/Canvas/Audio/device drift across restarts and strict non-linkage across concurrent containers), fingerprint mimic (`Specimen` builds/machines/places + capture-and-replay) and cross-OS `Spoof` validation, main `window` vs `Worker` and `iframe.contentWindow` parity, Canvas 2D / `OffscreenCanvas` / WebGL / `OfflineAudioContext` stability and cross-seed divergence, timezone / locale / viewport / screen / media-query coherence, and Chromium / Gecko / WebKit evasion plan verification. |
| **Dedicated Plugins** | `tests/plugins/` | End-to-end verification of `seleniumbase-rs-plugin-shield` (Strict telemetry/WebRTC relay-only shim and ephemeral profile guard), `seleniumbase-rs-plugin-browser` (`BrowserSession` container persistence across restarts and `ProfileSet` collision-free encrypted provisioning), `seleniumbase-rs-plugin-proxy-health` (degradation, ban backoff, rotation, per-profile proxy swap), `seleniumbase-rs-plugin-block-resources` (live image/stylesheet blocking), and `antibot-detector` (Cloudflare, DataDome, PerimeterX, FingerprintJS). |
| **Layer 3: Network & Wire** | `tests/layer3_network/` | Always-on `network-spec` validation across Chrome, Edge, Firefox, and Safari TLS/JA3/JA4/HTTP2/HTTP3/header tables and `ProxyPool` geo-routing. With `--features network`: live TLS/JA3/JA4/HTTP2 checks across Chrome, Firefox, and Safari wire profiles, live `MitmProxy` + `EphemeralCa` Chrome header-to-JS parity, `FirefoxMitmPolicy`, and HTTP/3 + WebSocket MITM relay checks. |
| **Layer 4: Session** | `tests/layer4_session/` | Live `CdpSession` with `CookieJar`, `InMemoryLedger`, and `CollectingEventSink`. With `--features network`: `StealthSession::fast()` / `balanced()` / `strict()` and `HybridSession` HTTP-to-browser escalation with cookie handoff. |
| **Live Detectors** | `tests/detectors/` | FingerprintJS BotD, Rebrowser CDP Bot Detector, Sannysoft, CreepJS, BrowserLeaks (JS, WebRTC with `Shield` plugin, Canvas persistent identity and cross-container divergence), live HTTPS supercookies and plugins (`httpbin.org`, `seleniumbase.io`), PixelScan, Iphey, Incolumitas (including live humanized form interaction), Cloudflare Turnstile across Pure CDP, UC Mode, and Stealthy Playwright Mode, Google reCAPTCHA demo, Antibot Login (UC Mode), and opt-in `nowsecure.nl` (`#[ignore]`, enabled with `--run-ignored ignored-only` or `RUN_NOWSECURE=1`). |

## Running Locally

Run offline Layer 1, Layer 2 plan, and Layer 3a wire-spec tests without launching a browser:

```bash
mise run test-offline
```

Run live browser suites (Chromium, plus Firefox/Brave/Edge/Safari when installed):

```bash
cargo nextest run --no-fail-fast
```

Run Layer 3b wire/MITM and Layer 4 hybrid tests (requires `cmake` and a C/C++ toolchain):

```bash
cargo nextest run --features network --test l3_wire_tls_ja3_ja4_h2_live --test l3_mitm_chrome_header_parity --test l3_http3_quic_and_ws_mitm --test l4_stealth_session_tiers
```

Run the full offline gate (`fmt`, `check`, `lint`, `test-offline`, `unsloppy`, `deny`):

```bash
mise run gate
```

## License

Licensed under either [LICENSE-MIT](LICENSE-MIT) or [LICENSE-APACHE](LICENSE-APACHE), at your option.
