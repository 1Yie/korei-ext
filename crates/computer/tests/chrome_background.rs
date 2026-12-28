//! Opt-in macOS smoke test. Opens one local test tab in an already-running
//! background Chrome, checks a single click and a subsequent page scroll via the title.
#![cfg(target_os = "macos")]

use agent_computer::ui::{detect_backend, Action, Location, Request};
use agent_computer::{MouseButton, ScrollDir};
use anyhow::{ensure, Result};
use computer_use::Computer;
use std::time::Duration;

const CHROME: &str = "Google Chrome";

fn foreground() -> Result<u32> {
    let c = Computer::new()?;
    let permissions = c.permissions();
    ensure!(
        permissions.all_granted(),
        "test process requires macOS Accessibility and Screen Recording: {permissions:?}"
    );
    let apps = c.list_apps()?;
    ensure!(
        apps.iter()
            .any(|a| a.is_running && a.name == CHROME && !a.is_active),
        "Chrome must already be running in the background"
    );
    apps.iter()
        .find(|a| a.is_active)
        .and_then(|a| a.pid)
        .ok_or_else(|| anyhow::anyhow!("unknown foreground app"))
}

#[tokio::test]
#[ignore = "requires macOS privileges and background Chrome; opens a local test tab"]
async fn click_once_without_activating_chrome() -> Result<()> {
    let front = tokio::task::spawn_blocking(foreground).await??;
    let dir = tempfile::tempdir()?;
    let page = dir.path().join("click.html");
    let token = format!("HuskClickTest-{}-", std::process::id());
    std::fs::write(
        &page,
        format!(
            r#"<!doctype html><title>{token}0.</title>
        <body style="height:400vh"><button style="position:fixed;inset:0;background:#21cb64"
        onclick="document.title='{token}'+(++window.clicks)+'.'">Test click</button>
        <script>
        window.clicks=0;
        window.onscroll=()=>{{
            if (scrollY > innerHeight / 4) document.title='{token}'+window.clicks+'.down';
        }};
        </script>"#
        ),
    )?;
    let status = tokio::process::Command::new("/usr/bin/open")
        .args(["-g", "-a", CHROME])
        .arg(page)
        .status()
        .await?;
    ensure!(status.success(), "could not open fixture");
    let ui = detect_backend();
    let id = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(id) = ui
                .windows(CHROME)
                .await?
                .iter()
                .find(|w| {
                    w.title
                        .as_ref()
                        .is_some_and(|t| t.starts_with(&format!("{token}0.")))
                })
                .and_then(|w| w.id)
            {
                return Ok::<_, anyhow::Error>(id);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await??;
    let shot = ui.screenshot(CHROME, Some(id)).await?;
    let [w, h] = shot.size;
    let at = [w as i32 / 2, h as i32 * 2 / 3];
    let image = image::load_from_memory(&shot.png)?.into_rgb8();
    let [r, g, b] = image.get_pixel(at[0] as u32, at[1] as u32).0;
    ensure!(
        r < 90 && g > 150 && b < 150,
        "fixture button not under click point"
    );
    assert_eq!(tokio::task::spawn_blocking(foreground).await??, front);
    ui.perform(
        Request {
            app: CHROME.into(),
            snapshot_id: shot.snapshot_id,
            action: Action::Click(Location::Pixel(at), MouseButton::Left, 1),
        },
        None,
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(750)).await;
    assert_eq!(tokio::task::spawn_blocking(foreground).await??, front);
    ensure!(
        ui.windows(CHROME).await?.iter().any(|w| w.id == Some(id)
            && w.title
                .as_ref()
                .is_some_and(|t| t.starts_with(&format!("{token}1.")))),
        "Chrome did not register exactly one click"
    );
    let shot = ui.screenshot(CHROME, Some(id)).await?;
    ensure!(shot.size == [w, h], "fixture window resized");
    ui.perform(
        Request {
            app: CHROME.into(),
            snapshot_id: shot.snapshot_id,
            action: Action::Scroll(
                Location::Pixel(at),
                ScrollDir::Down,
                agent_computer::ui::ScrollAmount::Pages(1.0),
            ),
        },
        None,
    )
    .await?;
    let expected = format!("{token}1.down");
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if ui.windows(CHROME).await?.iter().any(|w| {
                w.id == Some(id) && w.title.as_ref().is_some_and(|t| t.starts_with(&expected))
            }) {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("background page did not scroll down by a quarter viewport"))??;
    assert_eq!(tokio::task::spawn_blocking(foreground).await??, front);
    Ok(())
}
