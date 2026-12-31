//! Loopback secure-context (`127.0.0.1`) HTTP test server for deterministic stealth probes.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use seleniumbase_rs::{Result, SeleniumBaseError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::probes::{IFRAME_CHILD_HTML, KINEMATICS_PAGE_HTML, WORKER_PROBE_JS};

const ROOT_PAGE_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Stealth Probe</title></head><body><h1 id=\"status\">Ready</h1><button id=\"action\" type=\"button\">Click</button></body></html>";
const RESOURCE_PAGE_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Resources</title><link rel=\"stylesheet\" href=\"/style.css\"></head><body><h1 id=\"res-status\">Resources</h1><img id=\"pixel\" src=\"/pixel.png\" width=\"1\" height=\"1\" alt=\"pixel\"></body></html>";
const CAPTCHA_TURNSTILE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Turnstile Fixture</title></head>
<body style="margin:40px;font-family:sans-serif">
  <form id="f">
    <div id="host"></div>
    <input type="hidden" name="cf-turnstile-response" id="cf-token" value="">
  </form>
  <script>
    window.__captchaMoves = 0;
    window.addEventListener("mousemove", () => { window.__captchaMoves += 1; });
    const host = document.getElementById("host");
    const shadow = host.attachShadow({ mode: "open" });
    shadow.innerHTML = '<div class="cf-turnstile" style="width:300px;height:65px;background:#eee;border:1px solid #999;position:relative;cursor:pointer">Verify you are human</div>';
    const box = shadow.querySelector(".cf-turnstile");
    box.addEventListener("click", (e) => {
      const r = box.getBoundingClientRect();
      if (e.isTrusted && e.clientX >= r.left && e.clientX <= r.left + 80) {
        document.getElementById("cf-token").value = "turnstile-cleared-token";
        box.setAttribute("data-solved", "true");
      }
    });
  </script>
</body>
</html>"#;
const CAPTCHA_FRIENDLY_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>FriendlyCaptcha Fixture</title></head>
<body style="margin:40px;font-family:sans-serif">
  <div class="frc-captcha" style="width:300px;height:65px;background:#eee;border:1px solid #999;cursor:pointer">Anti-Robot Verification</div>
  <input type="hidden" name="frc-captcha-solution" id="frc-token" value="">
  <script>
    document.querySelector(".frc-captcha").addEventListener("click", (e) => {
      if (e.isTrusted) {
        document.getElementById("frc-token").value = "frc-cleared-token";
      }
    });
  </script>
</body>
</html>"#;
const CAPTCHA_SLIDER_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>DataDome Slider Fixture</title></head>
<body style="margin:40px;font-family:sans-serif">
  <iframe src="/captcha-slider-frame?vendor=captcha-delivery.com" style="width:320px;height:180px;border:1px solid #999"></iframe>
  <script>window.__sliderCleared = false; window.__sliderDragMoves = 0;</script>
</body>
</html>"#;
const CAPTCHA_SLIDER_FRAME_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Slider Frame</title></head>
<body style="margin:0;width:320px;height:180px;background:#f5f5f5">
  <div id="track" style="width:320px;height:180px">Slide right</div>
  <script>
    let startX = null;
    let moves = 0;
    document.addEventListener("mousedown", (e) => {
      if (e.isTrusted && e.clientX <= 90) { startX = e.clientX; moves = 0; }
    });
    document.addEventListener("mousemove", () => {
      if (startX !== null) { moves += 1; }
    });
    document.addEventListener("mouseup", (e) => {
      if (startX !== null && e.clientX - startX >= 150 && moves >= 3) {
        window.top.__sliderDragMoves = moves;
        window.top.__sliderCleared = true;
      }
      startX = null;
    });
  </script>
</body>
</html>"#;
const PIXEL_PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

/// Loopback HTTP server bound on `127.0.0.1:0`.
#[derive(Debug)]
pub struct LoopbackServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl LoopbackServer {
    /// Starts a loopback HTTP server serving probe HTML, worker scripts, `ETag` tracker, and header echo.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if binding `127.0.0.1:0` fails.
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
            SeleniumBaseError::invalid_config(format!("failed to bind loopback server: {err}"))
        })?;
        let addr = listener.local_addr().map_err(|err| {
            SeleniumBaseError::invalid_config(format!("failed to inspect loopback addr: {err}"))
        })?;
        let etag_counter = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counter = Arc::clone(&etag_counter);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 8192];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let response = build_response(&request, &counter);
                    if let Err(err) = stream.write_all(&response).await {
                        tracing::debug!(%err, "loopback response write closed");
                    }
                });
            }
        });
        Ok(Self { addr, task })
    }

    /// Base URL (`http://127.0.0.1:<port>`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Full URL for a route path (leading `/` optional).
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        let trimmed = path.trim_start_matches('/');
        format!("http://{}/{trimmed}", self.addr)
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_owned());
        }
    }
    headers
}

fn build_response(request: &str, etag_counter: &AtomicU64) -> Vec<u8> {
    let mut lines = request.lines();
    let request_line = lines.next().unwrap_or("");
    let raw_path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let headers = parse_headers(lines);

    if path == "/pixel.png" {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            PIXEL_PNG.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(PIXEL_PNG);
        return out;
    }

    if path == "/etag-tracker" {
        let received = headers.get("if-none-match").cloned();
        let issued = received.clone().unwrap_or_else(|| {
            let id = etag_counter.fetch_add(1, Ordering::Relaxed) + 1;
            format!("\"sc-{id}\"")
        });
        let body = serde_json::json!({
            "issued": issued,
            "receivedIfNoneMatch": received,
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nETag: {issued}\r\nCache-Control: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        return response.into_bytes();
    }

    let (content_type, body) = match path {
        "/kinematics" => ("text/html; charset=utf-8", KINEMATICS_PAGE_HTML.to_owned()),
        "/iframe-child" => ("text/html; charset=utf-8", IFRAME_CHILD_HTML.to_owned()),
        "/resources" => ("text/html; charset=utf-8", RESOURCE_PAGE_HTML.to_owned()),
        "/captcha-turnstile" => (
            "text/html; charset=utf-8",
            CAPTCHA_TURNSTILE_HTML.to_owned(),
        ),
        "/captcha-friendly" => ("text/html; charset=utf-8", CAPTCHA_FRIENDLY_HTML.to_owned()),
        "/captcha-slider" => ("text/html; charset=utf-8", CAPTCHA_SLIDER_HTML.to_owned()),
        "/captcha-slider-frame" => (
            "text/html; charset=utf-8",
            CAPTCHA_SLIDER_FRAME_HTML.to_owned(),
        ),
        "/style.css" => (
            "text/css; charset=utf-8",
            "body { background-color: rgb(12, 34, 56); }".to_owned(),
        ),
        "/worker.js" => (
            "application/javascript; charset=utf-8",
            WORKER_PROBE_JS.to_owned(),
        ),
        "/echo-headers" => {
            let body = serde_json::to_string(&headers).unwrap_or_else(|_| "{}".to_owned());
            ("application/json; charset=utf-8", body)
        }
        _ => ("text/html; charset=utf-8", ROOT_PAGE_HTML.to_owned()),
    };

    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nAccept-CH: Sec-CH-UA, Sec-CH-UA-Mobile, Sec-CH-UA-Platform, Sec-CH-UA-Platform-Version, Sec-CH-UA-Full-Version-List, Sec-CH-UA-Arch, Sec-CH-UA-Model\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    response.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::LoopbackServer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn loopback_server_echoes_headers_as_json() {
        let server = LoopbackServer::start()
            .await
            .expect("loopback server should start");
        let mut stream = TcpStream::connect(server.addr)
            .await
            .expect("connect to loopback server");
        stream
            .write_all(b"GET /echo-headers HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: ProbeTest/1.0\r\n\r\n")
            .await
            .expect("write request");
        let mut raw = String::new();
        stream
            .read_to_string(&mut raw)
            .await
            .expect("read response");
        assert!(
            raw.contains("\"user-agent\":\"ProbeTest/1.0\""),
            "echo endpoint should return request headers: {raw}"
        );
    }
}
