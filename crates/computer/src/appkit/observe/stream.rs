//! Retain at most one waiting IOSurface. The serial ScreenCaptureKit queue
//! never waits for comparison, scheduling, PNG encoding or a model reply.
use super::spatial::Rect;
use std::{
    ffi::c_void,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr::NonNull,
    sync::{mpsc, Arc, Mutex},
};

type Frame = unsafe extern "C" fn(
    *mut c_void,
    *const c_void,
    usize,
    usize,
    u64,
    *const Rect,
    usize,
    bool,
    bool,
) -> bool;
type Release = unsafe extern "C" fn(*mut c_void);

unsafe extern "C" {
    fn CFRetain(buffer: *const c_void) -> *const c_void;
    fn CFRelease(buffer: *const c_void);
    fn CVPixelBufferLockBaseAddress(buffer: *const c_void, flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(buffer: *const c_void, flags: u64) -> i32;
    fn CVPixelBufferGetBaseAddress(buffer: *const c_void) -> *const u8;
    fn CVPixelBufferGetBytesPerRow(buffer: *const c_void) -> usize;
    fn CVPixelBufferGetDataSize(buffer: *const c_void) -> usize;
    fn mach_absolute_time() -> u64;
    fn korei_observer_millis(ticks: u64) -> u64;
    fn korei_observer_start(
        pid: i32,
        window: u32,
        width: usize,
        height: usize,
        fps: u32,
        on_screen: bool,
        context: *mut c_void,
        frame: Frame,
        release: Release,
    ) -> *mut c_void;
    fn korei_observer_valid(handle: *mut c_void) -> bool;
    fn korei_observer_suspended(handle: *mut c_void) -> bool;
    fn korei_observer_fresh(handle: *mut c_void) -> bool;
    fn korei_observer_probe(handle: *mut c_void, awaiting_panel: bool, verify_only: bool) -> bool;
    fn korei_observer_stop(handle: *mut c_void);
}

/// Same clock and units as SCStreamFrameInfoDisplayTime.
pub(super) fn now() -> u64 {
    // SAFETY: mach_absolute_time has no preconditions.
    unsafe { mach_absolute_time() }
}

pub(super) fn elapsed_ms(start: u64, display: u64) -> u64 {
    // SAFETY: accepts any Mach absolute time interval, including zero.
    unsafe { korei_observer_millis(display.saturating_sub(start)) }
}

// At most one press may wait for a raw cross-check. A late response cannot
// satisfy another press or retain a buffer after its receiver is dropped.
struct PendingPress {
    start: u64,
    tx: mpsc::SyncSender<Sample>,
    wake: Box<dyn FnOnce() + Send>,
}
type PressWaiter = Arc<Mutex<Option<PendingPress>>>;
pub(super) struct Stream(NonNull<c_void>, PressWaiter);

fn reserve_press(
    waiter: &PressWaiter,
    reserve: impl FnOnce() -> bool,
    wake: impl FnOnce() + Send + 'static,
) -> Option<mpsc::Receiver<Sample>> {
    // Hold the slot until registration so a fast asynchronous response
    // cannot race the waiter. Busy checks leave the old request intact.
    let mut pending = waiter.lock().unwrap();
    let start = now();
    if !reserve() {
        return None;
    }
    let (tx, rx) = mpsc::sync_channel(1);
    *pending = Some(PendingPress {
        start,
        tx,
        wake: Box::new(wake),
    });
    Some(rx)
}

// SAFETY: the retained native handle uses atomic cancellation and a serial
// queue for all stream state. Dropping the handle has no thread affinity.
unsafe impl Send for Stream {}

impl Stream {
    /// Return false from the callback to stop sampling immediately.
    pub(super) fn start<F>(
        pid: u32,
        window: u64,
        width: usize,
        height: usize,
        on_screen: bool,
        on_frame: F,
    ) -> Option<Self>
    where
        F: Fn(Sample) -> bool + Send + Sync + 'static,
    {
        let pid = i32::try_from(pid).ok()?;
        let window = u32::try_from(window).ok()?;
        if pid == 0 || window == 0 || width == 0 || height == 0 {
            return None;
        }
        let waiter = PressWaiter::default();
        let callback = (on_frame, waiter.clone());
        let context = Box::into_raw(Box::new(callback)).cast();
        // SAFETY: the bridge accepts ownership of this exact callback pair on success
        // and releases it once all outstanding callbacks have returned.
        let handle = unsafe {
            korei_observer_start(
                pid,
                window,
                width,
                height,
                super::CAPTURE_FPS,
                on_screen,
                context,
                frame::<F>,
                release::<F>,
            )
        };
        if handle.is_null() {
            // SAFETY: startup declined ownership and scheduled no callbacks.
            unsafe { release::<F>(context) };
        }
        NonNull::new(handle).map(|handle| Self(handle, waiter))
    }

    pub(super) fn fresh(&self) -> bool {
        // SAFETY: both timestamps are atomic and Self owns the native handle.
        unsafe { korei_observer_fresh(self.0.as_ptr()) }
    }

    pub(super) fn probe(&self, awaiting_panel: bool) {
        // SAFETY: the native bridge serializes refresh changes with stop.
        unsafe {
            korei_observer_probe(self.0.as_ptr(), awaiting_panel, false);
        }
    }

    pub(super) fn verify_press(
        &self,
        wake: impl FnOnce() + Send + 'static,
    ) -> Option<mpsc::Receiver<Sample>> {
        reserve_press(
            &self.1,
            // SAFETY: as in probe(). The bridge only queues asynchronous work.
            || unsafe { korei_observer_probe(self.0.as_ptr(), true, true) },
            wake,
        )
    }

    /// Includes pending startup and the short suspension recovery period.
    pub(super) fn valid(&self) -> bool {
        // SAFETY: the retained handle remains live until Drop.
        unsafe { korei_observer_valid(self.0.as_ptr()) }
    }

    /// The last frame cannot establish stability until a fresh frame arrives.
    pub(super) fn suspended(&self) -> bool {
        // SAFETY: the retained handle remains live until Drop.
        unsafe { korei_observer_suspended(self.0.as_ptr()) }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: consumes the single retain returned by korei_observer_start.
        unsafe { korei_observer_stop(self.0.as_ptr()) }
    }
}

pub(super) struct Sample {
    surface: *const c_void,
    pub size: [usize; 2],
    pub tick: u64,
    pub dirty: Vec<Rect>,
    pub reset: bool,
}

// SAFETY: uniquely owned retain, locked read-only on the diff worker only.
unsafe impl Send for Sample {}

impl Drop for Sample {
    fn drop(&mut self) {
        // SAFETY: balanced with the retain in frame().
        unsafe { CFRelease(self.surface) }
    }
}

impl Sample {
    pub(super) fn read(&self, apply: impl FnOnce(&[u8], usize)) -> bool {
        const READ_ONLY: u64 = 1;
        struct Lock(*const c_void);
        impl Drop for Lock {
            fn drop(&mut self) {
                // SAFETY: created only after locking this exact surface.
                unsafe {
                    CVPixelBufferUnlockBaseAddress(self.0, READ_ONLY);
                }
            }
        }
        // SAFETY: the native bridge validates format and dimensions. Borrow
        // the complete padded rows only while holding the CVPixelBuffer lock.
        unsafe {
            if CVPixelBufferLockBaseAddress(self.surface, READ_ONLY) != 0 {
                return false;
            }
            let _lock = Lock(self.surface);
            let data = CVPixelBufferGetBaseAddress(self.surface);
            let stride = CVPixelBufferGetBytesPerRow(self.surface);
            let Some(len) = stride.checked_mul(self.size[1]) else {
                return false;
            };
            if data.is_null()
                || stride / 4 < self.size[0]
                || len > isize::MAX as usize
                || len > CVPixelBufferGetDataSize(self.surface)
            {
                return false;
            }
            apply(std::slice::from_raw_parts(data, len), stride);
        }
        true
    }
}

unsafe extern "C" fn frame<F: Fn(Sample) -> bool>(
    context: *mut c_void,
    pixels: *const c_void,
    width: usize,
    height: usize,
    tick: u64,
    rects: *const Rect,
    count: usize,
    reset: bool,
    verify_only: bool,
) -> bool {
    // SAFETY: the bridge keeps context, pixels and the stack array of
    // repr(C) dirty rectangles live throughout this callback.
    let (callback, waiter) = unsafe { &*context.cast::<(F, PressWaiter)>() };
    catch_unwind(AssertUnwindSafe(|| {
        let dirty = if count == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(rects, count) }.to_vec()
        };
        let sample = Sample {
            surface: unsafe { CFRetain(pixels) },
            size: [width, height],
            tick,
            dirty,
            reset,
        };
        if verify_only {
            let pending = waiter.lock().unwrap().take_if(|p| tick >= p.start);
            if let Some(p) = pending {
                if p.tx.try_send(sample).is_ok() {
                    (p.wake)();
                }
            }
            true
        } else {
            callback(sample)
        }
    }))
    .unwrap_or(false)
}

unsafe extern "C" fn release<F>(context: *mut c_void) {
    // SAFETY: unique final release of the callback pair allocated in start().
    unsafe { drop(Box::from_raw(context.cast::<(F, PressWaiter)>())) };
}

#[test]
fn a_busy_probe_cannot_replace_the_outstanding_press_waiter() {
    let waiter = PressWaiter::default();
    assert!(reserve_press(&waiter, || false, || {}).is_none());
    assert!(waiter.lock().unwrap().is_none());
    let first = reserve_press(&waiter, || true, || {}).unwrap();
    assert!(reserve_press(&waiter, || false, || {}).is_none());
    let outstanding = waiter.lock().unwrap().take().unwrap();
    outstanding
        .tx
        .try_send(tracked_sample(7, Arc::new(())))
        .unwrap();
    assert_eq!(first.try_recv().unwrap().tick, 7);
    let next = reserve_press(&waiter, || true, || {}).unwrap();
    assert!(next.try_recv().is_err());
}

#[test]
fn late_verification_does_not_replace_a_stream_frame_or_satisfy_a_later_press() {
    let waiter = PressWaiter::default();
    let (tx, rx) = mpsc::sync_channel(1);
    let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let w = wakes.clone();
    *waiter.lock().unwrap() = Some(PendingPress {
        start: 50,
        tx,
        wake: Box::new(move || {
            w.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }),
    });
    let marker = Arc::new(());
    let sample = tracked_sample(1, marker.clone());
    let frames = std::cell::Cell::new(0);
    let receive: &dyn Fn(Sample) -> bool = &|_| {
        frames.set(frames.get() + 1);
        true
    };
    let mut pair = (receive, waiter);
    let context = std::ptr::from_mut(&mut pair).cast();
    let emit = |tick, verify| unsafe {
        // SAFETY: pair and sample remain alive throughout these synchronous calls.
        frame::<&dyn Fn(Sample) -> bool>(
            context,
            sample.surface,
            8,
            8,
            tick,
            std::ptr::null(),
            0,
            false,
            verify,
        )
    };
    assert!(emit(49, true));
    assert!(emit(51, false));
    assert!(rx.try_recv().is_err());
    assert!(emit(52, true));
    assert_eq!(rx.try_recv().unwrap().tick, 52);
    assert!(emit(53, true));
    assert_eq!(frames.get(), 1);
    assert_eq!(wakes.load(std::sync::atomic::Ordering::Relaxed), 1);
    drop(sample);
    assert_eq!(Arc::strong_count(&marker), 1);
}

#[cfg(test)]
pub(super) fn tracked_sample(tick: u64, marker: std::sync::Arc<()>) -> Sample {
    sample_bytes(tick, marker, [8, 8], vec![0; 256])
}

#[cfg(test)]
pub(super) fn sample_bytes(
    tick: u64,
    marker: std::sync::Arc<()>,
    size: [usize; 2],
    bytes: Vec<u8>,
) -> Sample {
    use std::ptr;
    assert_eq!(size[0] * size[1] * 4, bytes.len());
    // Create ordinary CVPixelBuffers with a release callback. The marker
    // measures ownership without relying on CoreFoundation retain counts.
    type Storage = (Vec<u8>, std::sync::Arc<()>);
    unsafe extern "C" fn release_bytes(context: *mut c_void, _: *const c_void) {
        // SAFETY: CV invokes this once at the last release of the buffer.
        unsafe { drop(Box::from_raw(context.cast::<Storage>())) }
    }
    unsafe extern "C" {
        fn CVPixelBufferCreateWithBytes(
            allocator: *const c_void,
            width: usize,
            height: usize,
            format: u32,
            bytes: *mut u8,
            stride: usize,
            release: unsafe extern "C" fn(*mut c_void, *const c_void),
            context: *mut c_void,
            properties: *const c_void,
            surface: *mut *const c_void,
        ) -> i32;
    }
    let mut storage = Box::new((bytes, marker));
    let data = storage.0.as_mut_ptr();
    let context = Box::into_raw(storage).cast();
    let mut surface = ptr::null();
    // SAFETY: The boxed rows live until release_bytes. CV writes just one
    // owned surface, and only takes ownership of storage on success.
    unsafe {
        let error = CVPixelBufferCreateWithBytes(
            ptr::null(),
            size[0],
            size[1],
            u32::from_be_bytes(*b"BGRA"),
            data,
            size[0] * 4,
            release_bytes,
            context,
            ptr::null(),
            &mut surface,
        );
        if error != 0 {
            release_bytes(context, ptr::null());
            panic!("could not allocate a test surface ({error})");
        }
    }
    Sample {
        surface,
        size,
        tick,
        dirty: Vec::new(),
        reset: false,
    }
}
