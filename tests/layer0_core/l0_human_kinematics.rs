//! Layer 0 Pure CDP audit for curved human pointer trajectories, typing cadence, and scrolling.

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::require;
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::{Behavior, Browser};
use serde::Deserialize;

const MIN_MOVES: usize = 5;
const MIN_KEYS: usize = 7;
const MIN_CURVE_DEVIATION_PX: f64 = 0.1;
const EXPECTED_TYPED_TEXT: &str = "stealth";

#[derive(Debug, Deserialize)]
struct MoveSample {
    x: f64,
    y: f64,
    t: f64,
}

#[derive(Debug, Deserialize)]
struct KeySample {
    key: String,
    t: f64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KinematicsSnapshot {
    moves: Vec<MoveSample>,
    clicks: u64,
    keys: Vec<KeySample>,
    scroll_events: u64,
}

fn max_perpendicular_deviation(moves: &[MoveSample]) -> f64 {
    let Some(first) = moves.first() else {
        return 0.0;
    };
    let Some(last) = moves.last() else {
        return 0.0;
    };

    let end = if (last.x - first.x).hypot(last.y - first.y) >= 1.0 {
        last
    } else {
        moves
            .iter()
            .max_by(|a, b| {
                let dist_a = (a.x - first.x).hypot(a.y - first.y);
                let dist_b = (b.x - first.x).hypot(b.y - first.y);
                dist_a.total_cmp(&dist_b)
            })
            .unwrap_or(last)
    };

    let dx = end.x - first.x;
    let dy = end.y - first.y;
    let chord = dx.hypot(dy);
    if chord <= f64::EPSILON {
        return 0.0;
    }

    moves
        .iter()
        .map(|pt| ((pt.x - first.x) * dy - (pt.y - first.y) * dx).abs() / chord)
        .fold(0.0_f64, f64::max)
}

fn verify_kinematics(snapshot: &KinematicsSnapshot, input_value: &str) -> Result<()> {
    tracing::info!(
        clicks = snapshot.clicks,
        moves = snapshot.moves.len(),
        keys = snapshot.keys.len(),
        scroll_events = snapshot.scroll_events,
        "human kinematics telemetry recorded"
    );

    require(
        snapshot.clicks >= 1,
        format!(
            "expected at least 1 click on #target, got {}",
            snapshot.clicks
        ),
    )?;
    require(
        snapshot.moves.len() >= MIN_MOVES,
        format!(
            "expected at least {MIN_MOVES} mousemove samples, got {}",
            snapshot.moves.len()
        ),
    )?;

    for pair in snapshot.moves.windows(2) {
        require(
            pair[1].t >= pair[0].t,
            format!(
                "mousemove timestamps regressed: {} followed by {}",
                pair[0].t, pair[1].t
            ),
        )?;
    }

    let max_dev = max_perpendicular_deviation(&snapshot.moves);
    require(
        max_dev > MIN_CURVE_DEVIATION_PX,
        format!(
            "expected curved pointer path (max deviation > {MIN_CURVE_DEVIATION_PX}px), got {max_dev:.4}px"
        ),
    )?;

    require(
        snapshot.keys.len() >= MIN_KEYS,
        format!(
            "expected at least {MIN_KEYS} keydown events for `{EXPECTED_TYPED_TEXT}`, got {}",
            snapshot.keys.len()
        ),
    )?;
    for sample in &snapshot.keys {
        require(
            !sample.key.is_empty(),
            "recorded keydown with empty key name",
        )?;
    }
    for pair in snapshot.keys.windows(2) {
        require(
            pair[1].t >= pair[0].t,
            format!(
                "keydown timestamps regressed: {} followed by {}",
                pair[0].t, pair[1].t
            ),
        )?;
    }

    require(
        input_value == EXPECTED_TYPED_TEXT,
        format!("expected #input value `{EXPECTED_TYPED_TEXT}`, got `{input_value}`"),
    )?;

    Ok(())
}

#[tokio::test]
async fn pure_cdp_human_kinematics_produces_curved_moves_and_typing() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let outcome: Result<()> = async {
        let page = browser.new_page().await?;
        page.goto(server.url("/kinematics")).await?;

        let human = page.human(Behavior::default());
        human.click(&page.locator("#target")).await?;
        human.click(&page.locator("#input")).await?;
        human
            .type_text(&page.locator("#input"), EXPECTED_TYPED_TEXT)
            .await?;
        human.scroll_by(360.0).await?;

        let snapshot: KinematicsSnapshot = page.evaluate_as("window.__kinematics").await?;
        let input_value: String = page
            .evaluate_as("document.getElementById('input')?.value ?? ''")
            .await?;
        verify_kinematics(&snapshot, &input_value)
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
