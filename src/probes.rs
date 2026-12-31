//! Browser-side JavaScript probes and instrumentation pages used across stealth layers.

/// Audits navigator, automation globals, chrome object, plugins, permissions, and `toString` integrity.
pub const NAVIGATOR_AUDIT_JS: &str = r#"(() => {
    const winKeys = Object.getOwnPropertyNames(window);
    const docKeys = Object.getOwnPropertyNames(document);
    const leakPattern = /^(cdc_|__webdriver|__selenium|__driver|__fxdriver|__lastWatir|_Selenium_IDE|callSelenium|domAutomation)/i;
    const windowLeaks = winKeys.filter((k) => leakPattern.test(k));
    const documentLeaks = docKeys.filter((k) => leakPattern.test(k));
    const permsToString = navigator.permissions && navigator.permissions.query
        ? Function.prototype.toString.call(navigator.permissions.query)
        : "";
    const hasChrome = typeof window.chrome === "object" && window.chrome !== null;
    const uaData = navigator.userAgentData ? {
        mobile: navigator.userAgentData.mobile,
        platform: navigator.userAgentData.platform,
        brands: (navigator.userAgentData.brands || []).map((b) => b.brand)
    } : null;
    return {
        webdriver: navigator.webdriver === true,
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        vendor: navigator.vendor,
        languages: Array.from(navigator.languages || []),
        hardwareConcurrency: navigator.hardwareConcurrency || 0,
        deviceMemory: navigator.deviceMemory || 0,
        pluginsLength: navigator.plugins ? navigator.plugins.length : 0,
        mimeTypesLength: navigator.mimeTypes ? navigator.mimeTypes.length : 0,
        hasChrome,
        hasChromeRuntime: hasChrome && typeof window.chrome.runtime === "object",
        windowLeaks,
        documentLeaks,
        permsToString,
        notificationPermission: typeof Notification !== "undefined" ? Notification.permission : "unsupported",
        uaData
    };
})()"#;

/// Probes for CDP `Runtime.enable` console getter traps, `Error().stack` leaks, and `domAutomation`.
pub const CDP_RUNTIME_LEAK_JS: &str = r#"(() => {
    let getterTriggered = false;
    const err = new Error();
    Object.defineProperty(err, "stack", {
        get() {
            getterTriggered = true;
            return "";
        }
    });
    console.debug(err);
    const plainStack = String(new Error("probe").stack || "");
    return {
        consoleGetterTriggered: getterTriggered,
        docWebdriverAttr: document.documentElement ? document.documentElement.getAttribute("webdriver") : null,
        hasDomAutomation: "domAutomation" in window || "domAutomationController" in window,
        stackHasCdpSourceUrl: plainStack.includes("pptr:") || plainStack.includes("__puppeteer_evaluation_script__")
    };
})()"#;

/// Collects WebRTC ICE candidates briefly to check whether private RFC1918 `IPv4` addresses leak.
pub const WEBRTC_LEAK_PROBE_JS: &str = r#"(async () => {
    if (typeof RTCPeerConnection === "undefined") {
        return { supported: false, candidates: [], privateIpv4s: [] };
    }
    const candidates = [];
    const pc = new RTCPeerConnection({ iceServers: [] });
    pc.createDataChannel("probe");
    pc.onicecandidate = (ev) => {
        if (ev.candidate && ev.candidate.candidate) {
            candidates.push(ev.candidate.candidate);
        }
    };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await new Promise((resolve) => setTimeout(resolve, 750));
    pc.close();
    const ipv4Re = /\b((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3})\b/g;
    const privateIpv4s = [];
    for (const c of candidates) {
        const matches = c.match(ipv4Re);
        if (matches) {
            for (const ip of matches) {
                if (!privateIpv4s.includes(ip)) privateIpv4s.push(ip);
            }
        }
    }
    return { supported: true, candidates, privateIpv4s };
})()"#;

/// Dedicated Web Worker script served from `/worker.js`.
pub const WORKER_PROBE_JS: &str = r"self.onmessage = () => {
    self.postMessage({
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        languages: Array.from(navigator.languages || []),
        hardwareConcurrency: navigator.hardwareConcurrency || 0,
        timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        timezoneOffset: new Date().getTimezoneOffset(),
        janOffset: new Date(Date.UTC(2026, 0, 15, 12, 0, 0)).getTimezoneOffset(),
        julOffset: new Date(Date.UTC(2026, 6, 15, 12, 0, 0)).getTimezoneOffset(),
        uaDataPlatform: navigator.userAgentData ? navigator.userAgentData.platform : null
    });
};";

/// Child iframe HTML served from `/iframe-child`.
pub const IFRAME_CHILD_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Child Frame</title></head><body>child</body></html>";

/// Collects main-window, dedicated Worker, `srcdoc` iframe, and same-origin iframe snapshots.
pub const WORKER_AND_IFRAME_JS: &str = r#"(async () => {
    const main = {
        webdriver: navigator.webdriver === true,
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        languages: Array.from(navigator.languages || []),
        hardwareConcurrency: navigator.hardwareConcurrency || 0,
        timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        uaDataPlatform: navigator.userAgentData ? navigator.userAgentData.platform : null
    };
    const worker = await new Promise((resolve, reject) => {
        const w = new Worker("/worker.js");
        const timer = setTimeout(() => { w.terminate(); reject(new Error("worker timeout")); }, 5000);
        w.onmessage = (ev) => { clearTimeout(timer); w.terminate(); resolve(ev.data); };
        w.onerror = (err) => { clearTimeout(timer); w.terminate(); reject(err); };
        w.postMessage("go");
    });
    const probeFrame = (frame) => ({
        webdriver: frame.contentWindow.navigator.webdriver === true,
        userAgent: frame.contentWindow.navigator.userAgent,
        platform: frame.contentWindow.navigator.platform,
        languages: Array.from(frame.contentWindow.navigator.languages || [])
    });
    const srcdocFrame = document.createElement("iframe");
    srcdocFrame.srcdoc = "<!doctype html><p>srcdoc</p>";
    document.body.appendChild(srcdocFrame);
    await new Promise((resolve) => setTimeout(resolve, 150));
    const srcdoc = probeFrame(srcdocFrame);

    const sameOriginFrame = document.createElement("iframe");
    const loaded = new Promise((resolve) => { sameOriginFrame.onload = () => resolve(); });
    sameOriginFrame.src = "/iframe-child";
    document.body.appendChild(sameOriginFrame);
    await loaded;
    const sameOrigin = probeFrame(sameOriginFrame);

    return { main, worker, srcdoc, sameOrigin };
})()"#;

/// Collects Canvas 2D, WebGL, and OfflineAudioContext signals twice to check within-session determinism.
pub const MEDIA_FINGERPRINT_JS: &str = r##"(async () => {
    const drawCanvas = () => {
        const c = document.createElement("canvas");
        c.width = 240;
        c.height = 60;
        const ctx = c.getContext("2d");
        ctx.fillStyle = "#f0f4f8";
        ctx.fillRect(0, 0, 240, 60);
        ctx.fillStyle = "#1d4ed8";
        ctx.font = "16px sans-serif";
        ctx.fillText("StealthProbe 2026!", 12, 34);
        return c.toDataURL("image/png");
    };
    const canvas1 = drawCanvas();
    const canvas2 = drawCanvas();

    const glCanvas = document.createElement("canvas");
    const gl = glCanvas.getContext("webgl") || glCanvas.getContext("experimental-webgl");
    let webgl = null;
    if (gl) {
        const ext = gl.getExtension("WEBGL_debug_renderer_info");
        webgl = {
            vendor: gl.getParameter(gl.VENDOR),
            renderer: gl.getParameter(gl.RENDERER),
            unmaskedVendor: ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : null,
            unmaskedRenderer: ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : null,
            extensionCount: (gl.getSupportedExtensions() || []).length
        };
    }

    let audioSum = null;
    const AudioCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (AudioCtx) {
        const ctx = new AudioCtx(1, 4410, 44100);
        const osc = ctx.createOscillator();
        osc.type = "triangle";
        osc.frequency.setValueAtTime(1000, 0);
        osc.connect(ctx.destination);
        osc.start(0);
        const rendered = await ctx.startRendering();
        const data = rendered.getChannelData(0);
        let sum = 0;
        for (let i = 0; i < data.length; i++) {
            sum += Math.abs(data[i]);
        }
        audioSum = Number(sum.toFixed(6));
    }

    return {
        canvas1,
        canvasStable: canvas1 === canvas2,
        canvasLen: canvas1.length,
        offscreenSupported: typeof OffscreenCanvas !== "undefined",
        webgl,
        audioSum
    };
})()"##;

/// Collects timezone, locale, screen, viewport, and media query coherence fields.
pub const GEO_LOCALE_SCREEN_JS: &str = r#"(() => ({
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    timezoneOffset: new Date().getTimezoneOffset(),
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    innerWidth: window.innerWidth,
    innerHeight: window.innerHeight,
    outerWidth: window.outerWidth,
    outerHeight: window.outerHeight,
    screenWidth: window.screen.width,
    screenHeight: window.screen.height,
    availHeight: window.screen.availHeight,
    devicePixelRatio: window.devicePixelRatio,
    hoverHover: window.matchMedia("(hover: hover)").matches,
    anyHoverHover: window.matchMedia("(any-hover: hover)").matches,
    hoverNone: window.matchMedia("(hover: none)").matches,
    pointerFine: window.matchMedia("(pointer: fine)").matches,
    anyPointerFine: window.matchMedia("(any-pointer: fine)").matches,
    pointerCoarse: window.matchMedia("(pointer: coarse)").matches
}))()"#;

/// Instrumentation page recording `mousemove`, `click`, `keydown`, and `wheel` kinematics.
pub const KINEMATICS_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Human Kinematics</title>
<style>
  body { margin: 0; min-height: 2400px; font-family: sans-serif; }
  #target { position: absolute; left: 420px; top: 260px; width: 140px; height: 48px; }
  #input { position: absolute; left: 80px; top: 420px; width: 260px; height: 34px; }
</style>
</head>
<body>
  <button id="target" type="button">Target</button>
  <input id="input" type="text" aria-label="Kinematics input">
  <script>
    window.__kinematics = { moves: [], clicks: 0, mouseDowns: [], mouseUps: [], keys: [], scrollEvents: 0 };
    window.addEventListener("mousemove", (e) => {
      window.__kinematics.moves.push({ x: e.clientX, y: e.clientY, t: e.timeStamp });
    });
    const targetBtn = document.getElementById("target");
    targetBtn.addEventListener("mousedown", (e) => {
      window.__kinematics.mouseDowns.push({ x: e.clientX, y: e.clientY, t: e.timeStamp });
    });
    targetBtn.addEventListener("mouseup", (e) => {
      window.__kinematics.mouseUps.push({ x: e.clientX, y: e.clientY, t: e.timeStamp });
    });
    targetBtn.addEventListener("click", () => {
      window.__kinematics.clicks += 1;
    });
    document.getElementById("input").addEventListener("keydown", (e) => {
      window.__kinematics.keys.push({ key: e.key, t: e.timeStamp });
    });
    window.addEventListener("scroll", () => {
      window.__kinematics.scrollEvents += 1;
    });
  </script>
</body>
</html>"#;
