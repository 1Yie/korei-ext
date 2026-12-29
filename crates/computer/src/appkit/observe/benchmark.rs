//! End-to-end window observation without keyboard, pointer or model calls.
//! scripts/check-window-observer.py --benchmark drives a disposable test app.
use super::*;
use std::io::{Cursor, Write};

struct Approved {
    keyframe: bool,
}

#[async_trait::async_trait]
impl Feedback for Approved {
    fn automatic_observation(&self) -> bool {
        true
    }
    fn force_keyframe(&self) -> bool {
        self.keyframe
    }
    async fn before(&self, _: usize) -> Result<()> {
        unreachable!()
    }
    fn after(&self, _: usize, _: bool) {
        unreachable!()
    }
    async fn before_observe(&self, _: bool) -> Result<Box<dyn Send>> {
        unreachable!()
    }
}

fn usage() -> (f64, i64) {
    let mut usage = std::mem::MaybeUninit::uninit();
    // SAFETY: getrusage initializes the struct on success.
    assert_eq!(
        unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) },
        0
    );
    let u = unsafe { usage.assume_init() };
    let seconds = |v: libc::timeval| v.tv_sec as f64 + v.tv_usec as f64 / 1e6;
    (seconds(u.ru_utime) + seconds(u.ru_stime), u.ru_maxrss)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "requires the isolated HuskTileFixture and Screen Recording"]
async fn visual_feedback_metrics() -> Result<()> {
    let number = |key| std::env::var(key).unwrap().parse::<u64>().unwrap();
    assert_eq!(std::env::var("HUSK_TEST_PANEL_APP")?, "HuskTileFixture");
    let pid = number("HUSK_TEST_PID") as u32;
    let original = number("HUSK_TEST_PARENT_ID");
    let trigger = std::env::var("HUSK_TEST_TRIGGER")?;
    let window = sheet::stack(pid)
        .into_iter()
        .find(|w| w.id == Some(original))
        .unwrap();
    ensure!(window.title.as_deref() == Some("Husk Observer Test"));
    // The runner supplies a private pipe to the Husk transfer test. Keep
    // screenshot bytes out of test output. Core stages them only in a
    // private temporary workspace for validation and re-encoding.
    let fd = number("HUSK_TEST_PNG_FD");
    ensure!(fd > 2);
    let mut pipe = std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/dev/fd/{fd}"))?;
    let session = Arc::new(Session::default());
    let mut samples = Vec::new();
    let mut previous = Vec::new();
    let (mut bytes, mut repeats, mut full) = (0, 0, 0);
    let mut coverage = 0.;
    let cpu = usage().0;
    let wall = Instant::now();
    // Match Core's bounded image history for this isolated one-window run.
    // The observer crate has no dependency on the receiving host.
    const PRUNE_AT: usize = 6;
    const KEEP: usize = 2;
    let mut retained = 0;
    let mut required = Vec::new();
    let mut actual = Vec::new();
    for index in 1..=20 {
        let keyframe = retained == 0 || retained >= PRUNE_AT;
        if keyframe {
            required.push(index);
        }
        let mut before = sheet::baseline(pid, original).unwrap();
        before.background = Some(crate::appkit::background::Target::begin(pid, original)?);
        let mut watch = session.start(
            pid,
            &window,
            Some(Arc::new(Approved { keyframe })),
            None,
            None,
        )?;
        watch.prepare(|| false)?;
        ensure!(watch.source.is_some(), "no live frame before action");
        watch.arm(Expect::Ordinary)?;
        let start = Instant::now();
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&trigger)?;
        ensure!(
            watch.select_changed(original, &before, || false)?,
            "missing visual feedback"
        );
        let mut selected = watch.wait(original, &before, || false)?;
        ensure!(selected.id == original);
        before.check_background()?;
        let (png, [w, h], _) = watch.encode(&selected)?.expect("stream image");
        let captured = selected.window.clone();
        ensure!(watch.confirm(original, &before, &mut selected, &captured)?);
        before.check_background()?;
        watch.acknowledge()?;
        samples.push(start.elapsed().as_micros());
        watch.finish();
        let (pw, ph) = image::ImageReader::with_format(Cursor::new(&png), image::ImageFormat::Png)
            .into_dimensions()?;
        coverage += f64::from(pw) * f64::from(ph) / (f64::from(w) * f64::from(h));
        if (pw, ph) == (w, h) {
            full += 1;
            actual.push(index);
        } else {
            ensure!(!keyframe, "missing required keyframe at update {index}");
        }
        retained += 1;
        if retained > PRUNE_AT {
            retained = KEEP;
        }
        bytes += png.len();
        pipe.write_all(&u32::try_from(png.len())?.to_be_bytes())?;
        pipe.write_all(&png)?;
        repeats += usize::from(png == previous);
        previous = png;
    }
    session.stop();
    let (used, peak) = usage();
    let elapsed = wall.elapsed().as_secs_f64();
    samples.sort_unstable();
    let [trees, local, still_requests, frames, before, after] = crate::metrics::counts();
    let [still, stream, keyframes, dirty, pixels] = crate::metrics::encodings();
    assert_eq!(required, [1, 7, 12, 17]);
    ensure!(still == 0 && stream == 20 && pixels > 0);
    println!("simulated Core history prune_at={PRUNE_AT} keep={KEEP} required={required:?} full_images={actual:?}");
    println!("screen-only n=20 full={full} frames={frames} still_requests={still_requests} still_encodes={still} stream_encodes={stream} keyframes={keyframes} png={bytes} image_area={:.3}% selected_dirty={:.3}% rects={before}->{after} trees={trees} local={local} repeated_png={repeats} p50={}us p95={}us cpu={:.3}s ({:.1}% of one core) rss={}KiB",
        100. * coverage / 20., 100. * dirty as f64 / pixels as f64, samples[9], samples[18], used-cpu, 100.*(used-cpu)/elapsed, peak/1024);
    ensure!(repeats == 0, "fixture alternates colors on every update");
    Ok(())
}
