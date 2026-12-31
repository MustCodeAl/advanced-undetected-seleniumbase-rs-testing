//! Layer 0 supercookie, storage, cache, channel, tab/window, cross-site, and profile container isolation.

use std::fmt;

use advanced_undetected_seleniumbase_rs_testing::browsers::{
    launch_options_builder_for, launch_options_for,
};
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::{
    require, require_contains, require_not_contains_ci,
};
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::{Browser, ContextOptions};
use serde::Deserialize;
use tempfile::TempDir;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SupercookieAudit {
    cookie: String,
    local_storage: Option<String>,
    session_storage: Option<String>,
    indexed_db: Option<String>,
    cache_api: Option<String>,
    opfs: Option<String>,
    window_name: String,
    etag_issued: String,
    etag_received: Option<String>,
}

impl fmt::Debug for SupercookieAudit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupercookieAudit")
            .field("cookie", &"<redacted>")
            .field("local_storage", &self.local_storage)
            .field("session_storage", &self.session_storage)
            .field("indexed_db", &self.indexed_db)
            .field("cache_api", &self.cache_api)
            .field("opfs", &self.opfs)
            .field("window_name", &self.window_name)
            .field("etag_issued", &self.etag_issued)
            .field("etag_received", &self.etag_received)
            .finish()
    }
}

const WRITE_SUPERCOOKIES_JS: &str = r#"(async (tag) => {
    document.cookie = `sc_cookie=${tag}; max-age=3600; path=/`;
    localStorage.setItem("sc_local", tag);
    sessionStorage.setItem("sc_session", tag);
    window.name = `win_${tag}`;

    await new Promise((resolve, reject) => {
        const req = indexedDB.open("sc_idb", 1);
        req.onupgradeneeded = () => { req.result.createObjectStore("kv"); };
        req.onsuccess = () => {
            const tx = req.result.transaction("kv", "readwrite");
            tx.objectStore("kv").put(tag, "token");
            tx.oncomplete = () => { req.result.close(); resolve(true); };
            tx.onerror = () => reject(tx.error);
        };
        req.onerror = () => reject(req.error);
    });

    if (typeof caches !== "undefined") {
        const cache = await caches.open("sc_cache");
        await cache.put("/sc-token", new Response(tag));
    }

    if (navigator.storage && typeof navigator.storage.getDirectory === "function") {
        try {
            const root = await navigator.storage.getDirectory();
            const handle = await root.getFileHandle("sc_opfs.txt", { create: true });
            const writable = await handle.createWritable();
            await writable.write(tag);
            await writable.close();
        } catch (_err) {
            // OPFS may be unavailable on restricted profiles.
        }
    }

    const r1 = await fetch("/etag-tracker", { cache: "no-cache" }).then((r) => r.json());
    const r2 = await fetch("/etag-tracker", { cache: "no-cache" }).then((r) => r.json());
    return { first: r1, second: r2 };
})"#;

const READ_SUPERCOOKIES_JS: &str = r#"(async () => {
    let indexedDb = null;
    try {
        indexedDb = await new Promise((resolve) => {
            const req = indexedDB.open("sc_idb", 1);
            req.onupgradeneeded = () => { req.result.createObjectStore("kv"); };
            req.onsuccess = () => {
                const tx = req.result.transaction("kv", "readonly");
                const get = tx.objectStore("kv").get("token");
                get.onsuccess = () => { req.result.close(); resolve(get.result ?? null); };
                get.onerror = () => { req.result.close(); resolve(null); };
            };
            req.onerror = () => resolve(null);
        });
    } catch (_err) {
        indexedDb = null;
    }

    let cacheApi = null;
    if (typeof caches !== "undefined") {
        try {
            const cache = await caches.open("sc_cache");
            const matched = await cache.match("/sc-token");
            if (matched) {
                cacheApi = await matched.text();
            }
        } catch (_err) {
            cacheApi = null;
        }
    }

    let opfs = null;
    if (navigator.storage && typeof navigator.storage.getDirectory === "function") {
        try {
            const root = await navigator.storage.getDirectory();
            const handle = await root.getFileHandle("sc_opfs.txt");
            const file = await handle.getFile();
            opfs = await file.text();
        } catch (_err) {
            opfs = null;
        }
    }

    const etag = await fetch("/etag-tracker", { cache: "no-cache" }).then((r) => r.json());
    return {
        cookie: document.cookie,
        localStorage: localStorage.getItem("sc_local"),
        sessionStorage: sessionStorage.getItem("sc_session"),
        indexedDb,
        cacheApi,
        opfs,
        windowName: window.name || "",
        etagIssued: String(etag.issued || ""),
        etagReceived: etag.receivedIfNoneMatch ?? null
    };
})()"#;

fn verify_context_supercookie_isolation(
    primary: &SupercookieAudit,
    sibling: &SupercookieAudit,
    isolated: &SupercookieAudit,
    first_etag: &str,
    sibling_msgs: &[String],
    isolated_msgs: &[String],
) -> Result<()> {
    require_contains(
        &primary.cookie,
        "sc_cookie=container_a_token",
        "primary cookie",
    )?;
    require(
        primary.local_storage.as_deref() == Some("container_a_token")
            && primary.session_storage.as_deref() == Some("container_a_token")
            && primary.indexed_db.as_deref() == Some("container_a_token")
            && primary.cache_api.as_deref() == Some("container_a_token")
            && primary.window_name == "win_container_a_token",
        format!("primary tab missing expected storage entries: {primary:?}"),
    )?;

    require_contains(
        &sibling.cookie,
        "sc_cookie=container_a_token",
        "sibling shared cookie",
    )?;
    require(
        sibling.local_storage.as_deref() == Some("container_a_token")
            && sibling.indexed_db.as_deref() == Some("container_a_token")
            && sibling.cache_api.as_deref() == Some("container_a_token"),
        format!("sibling tab should share Context A origin storage: {sibling:?}"),
    )?;
    require(
        sibling.session_storage.is_none() && sibling.window_name.is_empty(),
        format!("sibling tab leaked per-tab sessionStorage or window.name: {sibling:?}"),
    )?;

    require_not_contains_ci(
        &isolated.cookie,
        "container_a_token",
        "Context B cookie leak",
    )?;
    require(
        isolated.local_storage.is_none()
            && isolated.session_storage.is_none()
            && isolated.indexed_db.is_none()
            && isolated.cache_api.is_none()
            && isolated.opfs.is_none()
            && isolated.window_name.is_empty(),
        format!("Context B leaked supercookie/storage from Context A: {isolated:?}"),
    )?;
    require(
        isolated.etag_received.is_none() && isolated.etag_issued != first_etag,
        format!(
            "Context B leaked HTTP ETag supercookie from Context A (ctx_a={first_etag}, ctx_b={isolated:?})"
        ),
    )?;
    require(
        sibling_msgs.iter().any(|m| m == "from_ctx_a"),
        format!(
            "same-context sibling tab should receive BroadcastChannel message, got {sibling_msgs:?}"
        ),
    )?;
    require(
        isolated_msgs.is_empty(),
        format!("isolated Context B leaked BroadcastChannel message: {isolated_msgs:?}"),
    )
}

#[tokio::test]
async fn context_containerization_isolates_supercookies_tabs_and_broadcast_channels() -> Result<()>
{
    let server = LoopbackServer::start().await?;
    let url = server.base_url();
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let ctx_a = browser.new_context_with(ContextOptions::new()).await?;
    let ctx_b = browser.new_context_with(ContextOptions::new()).await?;

    let outcome: Result<()> = async {
        let primary_tab = ctx_a.new_page().await?;
        let sibling_tab = ctx_a.new_page().await?;
        let isolated_tab = ctx_b.new_page().await?;

        primary_tab.goto(&url).await?;
        sibling_tab.goto(&url).await?;
        isolated_tab.goto(&url).await?;

        sibling_tab
            .evaluate(
                "window.__bcMsgs = []; window.__bc = new BroadcastChannel('sc_chan'); \
                 window.__bc.onmessage = (e) => window.__bcMsgs.push(String(e.data));",
            )
            .await?;
        isolated_tab
            .evaluate(
                "window.__bcMsgs = []; window.__bc = new BroadcastChannel('sc_chan'); \
                 window.__bc.onmessage = (e) => window.__bcMsgs.push(String(e.data));",
            )
            .await?;

        let write_res: serde_json::Value = primary_tab
            .evaluate(&format!("({WRITE_SUPERCOOKIES_JS})('container_a_token')"))
            .await?;
        let first_etag = write_res["first"]["issued"].as_str().unwrap_or("");
        let second_received = write_res["second"]["receivedIfNoneMatch"]
            .as_str()
            .unwrap_or("");
        require(
            !first_etag.is_empty() && second_received == first_etag,
            format!("expected ETag cache revalidation within Context A: write_res={write_res}"),
        )?;

        primary_tab
            .evaluate(
                "const ch = new BroadcastChannel('sc_chan'); ch.postMessage('from_ctx_a'); ch.close();",
            )
            .await?;

        let primary_audit: SupercookieAudit = primary_tab.evaluate_as(READ_SUPERCOOKIES_JS).await?;
        let sibling_audit: SupercookieAudit = sibling_tab.evaluate_as(READ_SUPERCOOKIES_JS).await?;
        let isolated_audit: SupercookieAudit =
            isolated_tab.evaluate_as(READ_SUPERCOOKIES_JS).await?;
        let sibling_msgs: Vec<String> = sibling_tab.evaluate_as("window.__bcMsgs").await?;
        let isolated_msgs: Vec<String> = isolated_tab.evaluate_as("window.__bcMsgs").await?;

        verify_context_supercookie_isolation(
            &primary_audit,
            &sibling_audit,
            &isolated_audit,
            first_etag,
            &sibling_msgs,
            &isolated_msgs,
        )
    }
    .await;

    if let Err(err) = ctx_a.dispose().await {
        tracing::debug!(%err, "dispose ctx_a");
    }
    if let Err(err) = ctx_b.dispose().await {
        tracing::debug!(%err, "dispose ctx_b");
    }
    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn cross_site_origins_isolate_storage_indexeddb_cache_and_channels() -> Result<()> {
    let site_a = LoopbackServer::start().await?;
    let site_b = LoopbackServer::start().await?;
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let outcome: Result<()> = async {
        let page_a = browser.new_page().await?;
        let page_b = browser.new_page().await?;
        page_a.goto(site_a.base_url()).await?;
        page_b.goto(site_b.base_url()).await?;

        page_b
            .evaluate(
                "window.__crossBc = []; new BroadcastChannel('sc_chan').onmessage = (e) => window.__crossBc.push(String(e.data));",
            )
            .await?;

        page_a
            .evaluate(&format!("({WRITE_SUPERCOOKIES_JS})('site_a_secret')"))
            .await?;
        page_a
            .evaluate("new BroadcastChannel('sc_chan').postMessage('from_site_a');")
            .await?;

        let read_b: SupercookieAudit = page_b.evaluate_as(READ_SUPERCOOKIES_JS).await?;
        let bc_b: Vec<String> = page_b.evaluate_as("window.__crossBc").await?;
        require(
            read_b.local_storage.is_none()
                && read_b.session_storage.is_none()
                && read_b.indexed_db.is_none()
                && read_b.cache_api.is_none()
                && read_b.opfs.is_none()
                && read_b.etag_received.is_none()
                && bc_b.is_empty(),
            format!("Site B leaked origin-scoped storage or channel data from Site A: {read_b:?}, bc={bc_b:?}"),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn separate_user_data_dir_containers_isolate_disk_storage_across_restarts() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let url = server.base_url();
    let profile_a = TempDir::new()?;
    let profile_b = TempDir::new()?;

    // Session 1: write Profile A supercookies & storage to disk.
    {
        let opts = launch_options_builder_for(None)
            .user_data_dir(profile_a.path())
            .build()?;
        let browser = Browser::launch(opts).await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(&url).await?;
            page.evaluate(&format!("({WRITE_SUPERCOOKIES_JS})('profile_a_only')"))
                .await?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    // Session 2: Profile B must be completely unlinked from Profile A, then writes its own token.
    {
        let opts = launch_options_builder_for(None)
            .user_data_dir(profile_b.path())
            .build()?;
        let browser = Browser::launch(opts).await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(&url).await?;
            let before_b: SupercookieAudit = page.evaluate_as(READ_SUPERCOOKIES_JS).await?;
            require_not_contains_ci(&before_b.cookie, "profile_a_only", "Profile B cookie leak")?;
            require(
                before_b.local_storage.is_none()
                    && before_b.indexed_db.is_none()
                    && before_b.cache_api.is_none()
                    && before_b.etag_received.is_none(),
                format!("Profile B saw disk data from Profile A: {before_b:?}"),
            )?;
            page.evaluate(&format!("({WRITE_SUPERCOOKIES_JS})('profile_b_only')"))
                .await?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    // Session 3: Re-opening Profile A sees ONLY Profile A's persistent state, never Profile B's.
    {
        let opts = launch_options_builder_for(None)
            .user_data_dir(profile_a.path())
            .build()?;
        let browser = Browser::launch(opts).await?;
        let outcome: Result<()> = async {
            let page = browser.new_page().await?;
            page.goto(&url).await?;
            let after_a: SupercookieAudit = page.evaluate_as(READ_SUPERCOOKIES_JS).await?;
            require_contains(
                &after_a.cookie,
                "sc_cookie=profile_a_only",
                "Profile A cookie",
            )?;
            require(
                after_a.local_storage.as_deref() == Some("profile_a_only")
                    && after_a.indexed_db.as_deref() == Some("profile_a_only")
                    && after_a.cache_api.as_deref() == Some("profile_a_only"),
                format!("Profile A lost or mixed persistent data across restarts: {after_a:?}"),
            )?;
            require_not_contains_ci(&after_a.cookie, "profile_b_only", "Profile A leak from B")?;
            Ok(())
        }
        .await;
        let close_res = browser.close().await;
        outcome?;
        close_res?;
    }

    Ok(())
}
