//! Layer 0 anti-bot human-likeness audit for mouse trajectories, click dwell, and typing cadence.
//!
//! Verifies that humanized input avoids robotic tells flagged by behavioral detectors:
//! linear constant-speed strokes, teleport jumps, identical dead-center clicks, zero-ms clicks,
//! flat constant-interval typing, and unrecovered typos.

use std::time::Duration;

use advanced_undetected_seleniumbase_rs_testing::browsers::launch_options_for;
use advanced_undetected_seleniumbase_rs_testing::harness::LoopbackServer;
use advanced_undetected_seleniumbase_rs_testing::require;
use seleniumbase_rs::Result;
use seleniumbase_rs::sb_cdp::human::behavior::Keystroke;
use seleniumbase_rs::sb_cdp::human::{Behavior, Humanizer, KeyAction, Step};
use seleniumbase_rs::sb_cdp::{Browser, Point, Rect};
use serde::Deserialize;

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
struct DetailedKinematics {
    moves: Vec<MoveSample>,
    clicks: u64,
    mouse_downs: Vec<MoveSample>,
    mouse_ups: Vec<MoveSample>,
    keys: Vec<KeySample>,
}

fn total_path_wait(steps: &[Step]) -> Duration {
    steps.iter().map(|s| s.wait).sum()
}

fn max_step_jump(points: &[(f64, f64)]) -> f64 {
    points
        .windows(2)
        .map(|pair| (pair[1].0 - pair[0].0).hypot(pair[1].1 - pair[0].1))
        .fold(0.0_f64, f64::max)
}

fn max_curve_deviation(points: &[(f64, f64)]) -> f64 {
    let (Some(first), Some(last)) = (points.first(), points.last()) else {
        return 0.0;
    };
    let dx = last.0 - first.0;
    let dy = last.1 - first.1;
    let chord = dx.hypot(dy);
    if chord <= f64::EPSILON {
        return 0.0;
    }
    points
        .iter()
        .map(|pt| ((pt.0 - first.0) * dy - (pt.1 - first.1) * dx).abs() / chord)
        .fold(0.0_f64, f64::max)
}

/// Computes `(start_speed, mid_speed, end_speed)` across thirds of a stroke (px/step).
fn third_slice_speeds(points: &[(f64, f64)]) -> (f64, f64, f64) {
    let step_dists: Vec<f64> = points
        .windows(2)
        .map(|pair| (pair[1].0 - pair[0].0).hypot(pair[1].1 - pair[0].1))
        .collect();
    if step_dists.len() < 6 {
        return (0.0, 0.0, 0.0);
    }
    let third = step_dists.len() / 3;
    let avg = |slice: &[f64]| -> f64 {
        let len = u32::try_from(slice.len()).unwrap_or(1);
        slice.iter().sum::<f64>() / f64::from(len)
    };
    (
        avg(&step_dists[..third]),
        avg(&step_dists[third..third * 2]),
        avg(&step_dists[step_dists.len() - third..]),
    )
}

fn coefficient_of_variation(values: &[f64]) -> f64 {
    let Ok(count) = u32::try_from(values.len()) else {
        return 0.0;
    };
    if count < 2 {
        return 0.0;
    }
    let n = f64::from(count);
    let mean = values.iter().sum::<f64>() / n;
    if mean <= f64::EPSILON {
        return 0.0;
    }
    let variance = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n;
    variance.sqrt() / mean
}

fn replay_typing_plan(plan: &[Keystroke]) -> String {
    let mut out = String::new();
    for ks in plan {
        match ks.action {
            KeyAction::Type(ch) => out.push(ch),
            KeyAction::Backspace => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

#[test]
fn offline_human_pointer_bell_curve_and_click_scatter() -> Result<()> {
    let careful_human = Behavior::builder()
        .typing_wpm(45.0)
        .typing_variability(0.35)
        .pointer_speed(0.7)
        .overshoot(1.0)
        .seed(42)
        .build()?;
    let fluent_human = Behavior::builder()
        .typing_wpm(110.0)
        .typing_variability(0.30)
        .pointer_speed(1.5)
        .overshoot(0.0)
        .seed(42)
        .build()?;

    let mut careful = Humanizer::new(careful_human);
    let mut fluent = Humanizer::new(fluent_human);

    let start = Point::new(40.0, 60.0);
    let end = Point::new(560.0, 340.0);
    let straight_dist = (end.x - start.x).hypot(end.y - start.y);

    // No-overshoot fluent stroke must exhibit a bell-shaped speed curve.
    let fluent_path = fluent.mouse_path(start, end, 90.0);
    let fluent_coords: Vec<(f64, f64)> = fluent_path.iter().map(|s| (s.at.x, s.at.y)).collect();
    let (v_start, v_mid, v_end) = third_slice_speeds(&fluent_coords);
    require(
        v_mid > v_start && v_mid > v_end,
        format!(
            "pointer velocity must follow human bell profile (start={v_start:.2}, mid={v_mid:.2}, end={v_end:.2} px/frame)"
        ),
    )?;

    let careful_path = careful.mouse_path(start, end, 90.0);
    let careful_wait = total_path_wait(&careful_path);
    let fluent_wait = total_path_wait(&fluent_path);
    require(
        careful_wait > fluent_wait,
        format!(
            "careful pointer ({careful_wait:?}) should take longer than fluent ({fluent_wait:?})"
        ),
    )?;
    require(
        careful_path.last().map(|s| s.at) == Some(end)
            && fluent_path.last().map(|s| s.at) == Some(end),
        "both human pointer profiles must arrive cleanly on destination",
    )?;

    for (label, path) in [("careful", &careful_path), ("fluent", &fluent_path)] {
        let coords: Vec<(f64, f64)> = path.iter().map(|s| (s.at.x, s.at.y)).collect();
        let jump = max_step_jump(&coords);
        let curve = max_curve_deviation(&coords);
        require(
            jump < straight_dist * 0.25,
            format!("{label} pointer jumped too abruptly: {jump:.2}px / {straight_dist:.2}px"),
        )?;
        require(
            curve > 1.5,
            format!("{label} pointer looks too straight (robotic): curve={curve:.3}px"),
        )?;
    }

    let max_dist = careful_path
        .iter()
        .map(|s| (s.at.x - start.x).hypot(s.at.y - start.y))
        .fold(0.0_f64, f64::max);
    require(
        max_dist > straight_dist,
        format!(
            "overshoot stroke should extend past target ({straight_dist:.2}px), max={max_dist:.2}px"
        ),
    )?;

    let button = Rect {
        x: 420.0,
        y: 260.0,
        width: 140.0,
        height: 48.0,
    };
    let picks: Vec<Point> = (0..12).map(|_| fluent.target_point(button)).collect();
    for pt in &picks {
        require(
            pt.x >= button.x
                && pt.x <= button.x + button.width
                && pt.y >= button.y
                && pt.y <= button.y + button.height,
            format!("human click point {pt:?} landed outside target rect {button:?}"),
        )?;
    }
    let spread_x = picks.iter().map(|p| p.x).fold(f64::MIN, f64::max)
        - picks.iter().map(|p| p.x).fold(f64::MAX, f64::min);
    require(
        spread_x > 10.0,
        format!("click target spread ({spread_x:.2}px) looks robotic; expected natural scatter"),
    )
}

#[test]
fn offline_human_typing_rhythm_dwell_and_typo_recovery() -> Result<()> {
    let mut careful = Humanizer::new(
        Behavior::builder()
            .typing_wpm(45.0)
            .typing_variability(0.35)
            .seed(42)
            .build()?,
    );
    let mut fluent = Humanizer::new(
        Behavior::builder()
            .typing_wpm(110.0)
            .typing_variability(0.30)
            .seed(42)
            .build()?,
    );

    let sentence = "The quick brown fox jumps over the lazy dog. Ready now, let us continue.";
    let careful_keys = careful.typing_plan(sentence);
    let fluent_keys = fluent.typing_plan(sentence);
    let careful_total: Duration = careful_keys.iter().map(|k| k.wait).sum();
    let fluent_total: Duration = fluent_keys.iter().map(|k| k.wait).sum();
    require(
        careful_total > fluent_total * 2,
        format!(
            "careful typing ({careful_total:?}) should be noticeably slower than fluent ({fluent_total:?})"
        ),
    )?;

    let fluent_gaps_ms: Vec<f64> = fluent_keys
        .iter()
        .map(|k| k.wait.as_secs_f64() * 1000.0)
        .collect();
    let cv = coefficient_of_variation(&fluent_gaps_ms);
    require(
        cv >= 0.20,
        format!("typing interval CV={cv:.3} is too uniform (robotic constant-delay tell)"),
    )?;

    let mut typo_human = Humanizer::new(
        Behavior::builder()
            .typing_wpm(80.0)
            .typing_variability(0.30)
            .typo_rate(0.16)
            .seed(1234)
            .build()?,
    );
    let typo_phrase = "realistic human mistypes get noticed and corrected naturally";
    let typo_plan = typo_human.typing_plan(typo_phrase);
    let backspaces = typo_plan
        .iter()
        .filter(|k| matches!(k.action, KeyAction::Backspace))
        .count();
    require(
        backspaces >= 1,
        "expected self-corrected Backspace events when typo_rate > 0",
    )?;
    require(
        replay_typing_plan(&typo_plan) == typo_phrase,
        "replaying typo-corrected typing plan must yield exact target text",
    )?;

    let dwells: Vec<f64> = (0..12)
        .map(|_| careful.click_dwell().as_secs_f64() * 1000.0)
        .collect();
    for &ms in &dwells {
        require(
            (30.0..=160.0).contains(&ms),
            format!("click dwell {ms:.1}ms outside physiological range [30, 160]ms"),
        )?;
    }
    require(
        coefficient_of_variation(&dwells) > 0.05,
        "repeated click dwells look constant (robotic)",
    )?;
    for _ in 0..10 {
        let reaction = careful.reaction();
        require(
            reaction >= Duration::from_millis(80) && reaction <= Duration::from_millis(450),
            format!("reaction delay out of human bounds: {reaction:?}"),
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn live_mouse_smoothness_click_dwell_and_landing_scatter_appear_human() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let outcome: Result<()> = async {
        let run_clicks = |behavior: Behavior| {
            let browser = &browser;
            let url = server.url("/kinematics");
            async move {
                let page = browser.new_page().await?;
                page.goto(&url).await?;
                let human = page.human(behavior);
                // Click #target, move away to #input, then return to #target so we observe
                // smooth multi-stroke movement, distinct landing points, and natural click dwell.
                human.click(&page.locator("#target")).await?;
                human.click(&page.locator("#input")).await?;
                human.click(&page.locator("#target")).await?;
                let snap: DetailedKinematics = page.evaluate_as("window.__kinematics").await?;
                page.close().await?;
                Ok::<DetailedKinematics, seleniumbase_rs::SeleniumBaseError>(snap)
            }
        };

        let careful = Behavior::builder()
            .pointer_speed(0.7)
            .overshoot(0.4)
            .seed(77)
            .build()?;
        let fluent = Behavior::builder()
            .pointer_speed(1.6)
            .overshoot(0.0)
            .seed(77)
            .build()?;

        let careful_snap = run_clicks(careful).await?;
        let fluent_snap = run_clicks(fluent).await?;

        for (label, snap) in [("careful", &careful_snap), ("fluent", &fluent_snap)] {
            require(
                snap.clicks == 2,
                format!("{label}: expected 2 clicks on #target, got {}", snap.clicks),
            )?;
            require(
                snap.moves.len() >= 15,
                format!(
                    "{label}: expected smooth multi-frame path (>= 15 moves), got {}",
                    snap.moves.len()
                ),
            )?;
            for pair in snap.moves.windows(2) {
                require(
                    pair[1].t >= pair[0].t,
                    format!("{label}: mousemove timestamp regressed"),
                )?;
            }
            let coords: Vec<(f64, f64)> = snap.moves.iter().map(|m| (m.x, m.y)).collect();
            let jump = max_step_jump(&coords);
            require(
                jump < 200.0,
                format!("{label}: detected non-human pointer teleport jump ({jump:.1}px)"),
            )?;

            require(
                snap.mouse_downs.len() >= 2 && snap.mouse_ups.len() >= 2,
                format!("{label}: expected >= 2 mousedown/mouseup pairs on #target"),
            )?;
            for (down, up) in snap.mouse_downs.iter().zip(&snap.mouse_ups) {
                let dwell_ms = up.t - down.t;
                require(
                    (20.0..=450.0).contains(&dwell_ms),
                    format!(
                        "{label}: click dwell {dwell_ms:.1}ms looks synthetic (expected 20..=450ms)"
                    ),
                )?;
            }

            // Two separate clicks on the same button should not hit the exact same subpixel.
            let first = &snap.mouse_downs[0];
            let second = &snap.mouse_downs[1];
            let landing_delta = (second.x - first.x).hypot(second.y - first.y);
            require(
                landing_delta > 0.5,
                format!(
                    "{label}: repeated clicks hit identical coordinates ({:.1},{:.1}): dead-center bot tell",
                    first.x, first.y
                ),
            )?;
        }

        let move_span_ms = |moves: &[MoveSample]| -> f64 {
            match (moves.first(), moves.last()) {
                (Some(first), Some(last)) => last.t - first.t,
                _ => 0.0,
            }
        };
        let careful_span = move_span_ms(&careful_snap.moves);
        let fluent_span = move_span_ms(&fluent_snap.moves);
        require(
            careful_span > fluent_span,
            format!(
                "expected careful human profile ({careful_span:.1}ms) slower than fluent ({fluent_span:.1}ms)"
            ),
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}

#[tokio::test]
async fn live_keyboard_typing_cadence_variance_and_typo_recovery_appear_human() -> Result<()> {
    let server = LoopbackServer::start().await?;
    let browser = Browser::launch(launch_options_for(None)?).await?;

    let outcome: Result<()> = async {
        let run_typing = |behavior: Behavior, text: &str| {
            let browser = &browser;
            let url = server.url("/kinematics");
            let text = text.to_owned();
            async move {
                let page = browser.new_page().await?;
                page.goto(&url).await?;
                let human = page.human(behavior);
                human.type_text(&page.locator("#input"), &text).await?;
                let snap: DetailedKinematics = page.evaluate_as("window.__kinematics").await?;
                let value: String = page
                    .evaluate_as("document.getElementById('input')?.value ?? ''")
                    .await?;
                page.close().await?;
                Ok::<(DetailedKinematics, String), seleniumbase_rs::SeleniumBaseError>((snap, value))
            }
        };

        let sample = "hello world, human pace";
        let (careful_snap, careful_val) = run_typing(
            Behavior::builder()
                .typing_wpm(55.0)
                .typing_variability(0.35)
                .seed(101)
                .build()?,
            sample,
        )
        .await?;
        let (fluent_snap, fluent_val) = run_typing(
            Behavior::builder()
                .typing_wpm(135.0)
                .typing_variability(0.30)
                .seed(101)
                .build()?,
            sample,
        )
        .await?;

        require(
            careful_val == sample && fluent_val == sample,
            format!("typed text mismatch: careful=`{careful_val}`, fluent=`{fluent_val}`"),
        )?;

        for (label, snap) in [("careful", &careful_snap), ("fluent", &fluent_snap)] {
            let gaps: Vec<f64> = snap
                .keys
                .windows(2)
                .map(|pair| pair[1].t - pair[0].t)
                .collect();
            let min_gap = gaps.iter().copied().fold(f64::INFINITY, f64::min);
            let cv = coefficient_of_variation(&gaps);
            require(
                min_gap >= 15.0,
                format!("{label}: inhuman instant keystroke gap detected ({min_gap:.1}ms)"),
            )?;
            require(
                cv >= 0.15,
                format!("{label}: live keystroke CV={cv:.3} is too uniform (robotic cadence)"),
            )?;
        }

        let span_ms = |keys: &[KeySample]| -> f64 {
            match (keys.first(), keys.last()) {
                (Some(first), Some(last)) => last.t - first.t,
                _ => 0.0,
            }
        };
        let careful_span = span_ms(&careful_snap.keys);
        let fluent_span = span_ms(&fluent_snap.keys);
        require(
            careful_span > fluent_span * 1.4,
            format!(
                "expected careful typist ({careful_span:.1}ms) slower than fluent typist ({fluent_span:.1}ms)"
            ),
        )?;

        let typo_text = "humanized typing with realistic correction";
        let (typo_snap, typo_val) = run_typing(
            Behavior::builder()
                .typing_wpm(115.0)
                .typing_variability(0.30)
                .typo_rate(0.18)
                .seed(1234)
                .build()?,
            typo_text,
        )
        .await?;
        require(
            typo_val == typo_text,
            format!("typo-correcting typing ended with wrong value: `{typo_val}`"),
        )?;
        let saw_backspace = typo_snap.keys.iter().any(|k| k.key == "Backspace");
        require(
            saw_backspace,
            "expected at least one Backspace keydown event during live typo-correcting typing",
        )?;
        Ok(())
    }
    .await;

    let close_res = browser.close().await;
    outcome?;
    close_res
}
