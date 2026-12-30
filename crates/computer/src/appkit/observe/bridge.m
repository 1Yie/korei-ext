#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <CoreVideo/CoreVideo.h>
#include <mach/mach_time.h>
#include <stdatomic.h>

typedef struct { size_t x, y, width, height; } Dirty;
typedef bool (*Frame)(void *, CVPixelBufferRef, size_t, size_t, uint64_t,
                      const Dirty *, size_t, bool, bool);
typedef void (*Release)(void *);

uint64_t korei_observer_millis(uint64_t ticks) {
    mach_timebase_info_data_t timebase;
    if (mach_timebase_info(&timebase) != KERN_SUCCESS || !timebase.denom) return 0;
    return (uint64_t)((__uint128_t)ticks * timebase.numer / timebase.denom / 1000000);
}

API_AVAILABLE(macos(12.3))
@interface KoreiWindowObserver : NSObject <SCStreamOutput, SCStreamDelegate> {
@public
    void *context;
    Frame frame;
    Release releaseContext;
    size_t width, height;
    uint32_t interval;
    dispatch_queue_t queue;
    atomic_bool stopped;
    atomic_bool suspended;
    atomic_bool probing;
    atomic_uint_fast64_t heartbeat;
    atomic_uint_fast64_t latestProbe;
@private
    // Accessed only on the sample queue.
    SCStream *running;
    SCContentFilter *target;
    SCStreamConfiguration *format;
    uint64_t lastDisplayTime;
    CGFloat lastScale;
    BOOL scanNext;
}
- (void)start:(SCWindow *)window fps:(uint32_t)fps;
- (void)stop;
- (BOOL)probe:(BOOL)awaitingPanel verifyOnly:(BOOL)verifyOnly;
@end

@implementation KoreiWindowObserver
- (void)dealloc {
    releaseContext(context);
}

// A background stream can be throttled even when its surface is changing.
// Allow one sample in flight when the stream has missed a heartbeat,
// or when a specific transition or press still needs fresh pixels.
- (BOOL)probe:(BOOL)awaitingPanel verifyOnly:(BOOL)verifyOnly {
    if (@available(macOS 14.0, *)) {
        uint64_t now = mach_absolute_time();
        // A fully covered window can send idle heartbeats even while a
        // sheet is appearing. During an expected transition only, measure
        // cadence from the last usable pixels, with one probe in flight.
        uint64_t last = awaitingPanel ? lastDisplayTime : MAX(heartbeat, latestProbe);
        if (stopped || !running || suspended || !last || now <= last) return NO;
        // A press already checked the idle interval before reserving
        // this slot. A newer rounded frame can still need corroboration.
        if (!verifyOnly && korei_observer_millis(now - last) < 2 * interval) return NO;
        [SCScreenshotManager captureSampleBufferWithFilter:target configuration:format
            completionHandler:^(CMSampleBufferRef sample, NSError *error) {
                if (sample) CFRetain(sample);
                dispatch_async(self->queue, ^{
                    // A late response must never overwrite a newer stream
                    // frame or cross an input boundary with a new timestamp.
                    if (!error && sample && CMSampleBufferIsValid(sample) && !self->stopped &&
                        !self->suspended && now > self->lastDisplayTime) {
                        if (verifyOnly) {
                            // A local cross-check must not enter the stream's
                            // timeline, change dirty hints or advance its clock.
                            CVPixelBufferRef buffer = CMSampleBufferGetImageBuffer(sample);
                            if (buffer && CVPixelBufferGetPixelFormatType(buffer) == kCVPixelFormatType_32BGRA &&
                                CVPixelBufferGetWidth(buffer) == self->width &&
                                CVPixelBufferGetHeight(buffer) == self->height &&
                                !self->frame(self->context, buffer, self->width, self->height,
                                             now, NULL, 0, false, true)) [self stop];
                        } else {
                            [self sample:sample ticks:now info:nil];
                            self->latestProbe = now;
                        }
                    }
                    if (sample) CFRelease(sample);
                    self->probing = NO;
                });
            }];
        return YES;
    }
    return NO;
}

- (void)stop {
    if (atomic_exchange(&stopped, true)) return;
    dispatch_async(queue, ^{
        [self->running stopCaptureWithCompletionHandler:nil];
        self->running = nil;
    });
}

- (void)start:(SCWindow *)window fps:(uint32_t)fps {
    if (stopped) return;
    SCContentFilter *filter = [[SCContentFilter alloc] initWithDesktopIndependentWindow:window];
    SCStreamConfiguration *config = [SCStreamConfiguration new];
    if (@available(macOS 14.0, *)) {
        CGFloat scale = filter.pointPixelScale;
        if (!isfinite(scale) || scale < 1 || scale > 4) return [self stop];
        width = lround(width * scale);
        height = lround(height * scale);
    }
    // Keep even a malicious oversized virtual window within a fixed budget.
    if (!width || !height || width > 16384 || height > 16384 ||
        width * height > 16777216) return [self stop];
    config.width = width;
    config.height = height;
    config.pixelFormat = kCVPixelFormatType_32BGRA;
    config.colorSpaceName = kCGColorSpaceSRGB;
    config.queueDepth = 3;
    config.minimumFrameInterval = CMTimeMake(1, fps);
    config.showsCursor = NO;
    config.scalesToFit = YES;
    if (@available(macOS 13.0, *)) config.capturesAudio = NO;
    if (@available(macOS 14.0, *)) {
        config.ignoreShadowsSingleWindow = YES;
        config.ignoreGlobalClipSingleWindow = YES;
        config.preservesAspectRatio = NO;
    }
    if (@available(macOS 14.2, *)) config.includeChildWindows = NO;
    if (@available(macOS 15.0, *)) config.captureMicrophone = NO;
    SCStream *stream = [[SCStream alloc] initWithFilter:filter configuration:config delegate:self];
    if (![stream addStreamOutput:self type:SCStreamOutputTypeScreen sampleHandlerQueue:queue error:NULL]) {
        [self stop];
        return;
    }
    if (stopped) return;
    [stream startCaptureWithCompletionHandler:^(NSError *error) {
        dispatch_async(self->queue, ^{
            // Drop may race either window discovery or asynchronous startup.
            if (error) [self stop];
            else if (self->stopped) [stream stopCaptureWithCompletionHandler:nil];
            else {
                self->running = stream;
                self->target = filter;
                self->format = config;
            }
        });
    }];
}

- (void)stream:(SCStream *)stream didStopWithError:(NSError *)error {
    [self stop];
}

- (void)streamDidBecomeInactive:(SCStream *)stream {
    [self stop];
}

- (void)stream:(SCStream *)stream didOutputSampleBuffer:(CMSampleBufferRef)sample
        ofType:(SCStreamOutputType)type {
    if (stopped || type != SCStreamOutputTypeScreen) return;
    if (!CMSampleBufferIsValid(sample)) return [self stop];
    NSArray *attachments = (__bridge NSArray *)CMSampleBufferGetSampleAttachmentsArray(sample, NO);
    NSDictionary *info = attachments.firstObject;
    NSNumber *status = info[SCStreamFrameInfoStatus];
    if (!status) return [self stop];
    if (status.integerValue == SCFrameStatusIdle) {
        heartbeat = mach_absolute_time();
        return;
    }
    if (status.integerValue == SCFrameStatusSuspended) {
        // WindowServer can briefly suspend even a healthy stream at startup.
        // Only a fresh frame can establish recovery, never an idle sample.
        // Before the first image there are no old pixels to invalidate.
        // The caller already bounds startup and requires an actual sample.
        // Do not cut that wait short with the mid-stream suspension timer.
        if (!lastDisplayTime) return;
        if (atomic_exchange(&suspended, true)) return;
        uint64_t previous = lastDisplayTime;
        __weak KoreiWindowObserver *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150 * NSEC_PER_MSEC), queue, ^{
            KoreiWindowObserver *observer = weakSelf;
            if (observer && observer->lastDisplayTime == previous) [observer stop];
        });
        return;
    }
    if (status.integerValue != SCFrameStatusStarted && status.integerValue != SCFrameStatusComplete)
        return [self stop];
    uint64_t ticks = [info[SCStreamFrameInfoDisplayTime] unsignedLongLongValue];
    if (!ticks) return [self stop];
    [self sample:sample ticks:ticks info:info];
    heartbeat = ticks;
}

- (void)sample:(CMSampleBufferRef)sample ticks:(uint64_t)ticks info:(NSDictionary *)info {
    if (ticks <= lastDisplayTime) return;
    CVPixelBufferRef pixels = CMSampleBufferGetImageBuffer(sample);
    if (!pixels || CVPixelBufferGetPixelFormatType(pixels) != kCVPixelFormatType_32BGRA ||
        CVPixelBufferGetWidth(pixels) != width || CVPixelBufferGetHeight(pixels) != height)
        return [self stop];

    CGFloat scale = [info[SCStreamFrameInfoScaleFactor] doubleValue];
    if (scale > 0 && lastScale > 0 && scale != lastScale) return [self stop];
    if (scale > 0) lastScale = scale;
    BOOL reset = suspended || (lastDisplayTime && info &&
        [info[SCStreamFrameInfoStatus] integerValue] == SCFrameStatusStarted);
    // A still-image probe isn't part of the stream's dirty-rect chain.
    NSArray *rects = info[SCStreamFrameInfoDirtyRects];
    Dirty dirty[256];
    size_t count = 0;
    if (lastDisplayTime && !reset && !scanNext && [rects isKindOfClass:NSArray.class]
        && rects.count <= 256) {
        for (id value in rects) {
            CGRect r = CGRectZero;
            if ([value isKindOfClass:NSValue.class] &&
                !strcmp([(NSValue *)value objCType], @encode(CGRect))) {
                [(NSValue *)value getValue:&r size:sizeof(r)];
            } else if (![value isKindOfClass:NSDictionary.class] ||
                       !CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)value, &r)) {
                count = 0;
                break;
            }
            CGRect box = CGRectIntegral(r);
            if (CGRectIsEmpty(box) || !CGRectContainsRect(CGRectMake(0, 0, width, height), box)) {
                count = 0;
                break;
            }
            dirty[count++] = (Dirty){box.origin.x, box.origin.y, box.size.width, box.size.height};
        }
    }
    scanNext = info == nil;
    bool keep = !stopped && frame(context, pixels, width, height, ticks, dirty, count, reset, false);
    if (!keep) return [self stop];
    lastDisplayTime = ticks;
    suspended = false;
}
@end

void *korei_observer_start(pid_t pid, CGWindowID window, size_t width, size_t height,
                           uint32_t fps, bool onScreen, void *context, Frame frame, Release releaseContext) {
    if (@available(macOS 12.3, *)) {
        @autoreleasepool {
            if (!CGPreflightScreenCaptureAccess()) return NULL;
            KoreiWindowObserver *observer = [KoreiWindowObserver new];
            atomic_init(&observer->stopped, false);
            atomic_init(&observer->suspended, false);
            atomic_init(&observer->probing, false);
            atomic_init(&observer->heartbeat, 0);
            atomic_init(&observer->latestProbe, 0);
            observer->context = context;
            observer->frame = frame;
            observer->releaseContext = releaseContext;
            observer->interval = (1000 + fps - 1) / fps;
            observer->width = width;
            observer->height = height;
            observer->queue = dispatch_queue_create("korei.window.observer", DISPATCH_QUEUE_SERIAL);
            [SCShareableContent getShareableContentExcludingDesktopWindows:YES onScreenWindowsOnly:onScreen
                completionHandler:^(SCShareableContent *content, NSError *error) {
                    if (observer->stopped) return;
                    for (SCWindow *candidate in content.windows) {
                        if (!error && candidate.windowID == window &&
                            candidate.owningApplication.processID == pid) {
                            [observer start:candidate fps:fps];
                            return;
                        }
                    }
                    [observer stop];
                }];
            return (__bridge_retained void *)observer;
        }
    }
    return NULL;
}

bool korei_observer_valid(void *handle) {
    if (@available(macOS 12.3, *)) {
        return !((__bridge KoreiWindowObserver *)handle)->stopped;
    }
    return false;
}

bool korei_observer_suspended(void *handle) {
    if (@available(macOS 12.3, *)) {
        return ((__bridge KoreiWindowObserver *)handle)->suspended;
    }
    return false;
}

bool korei_observer_fresh(void *handle) {
    if (@available(macOS 12.3, *)) {
        KoreiWindowObserver *observer = (__bridge KoreiWindowObserver *)handle;
        uint64_t observed = MAX(atomic_load(&observer->heartbeat), atomic_load(&observer->latestProbe));
        return observed && korei_observer_millis(mach_absolute_time() - observed) < 3 * observer->interval;
    }
    return false;
}

// Reserve the slot before enqueueing. A press that finds a busy stream
// must not install a waiter for a request that was never issued.
bool korei_observer_probe(void *handle, bool awaitingPanel, bool verifyOnly) {
    if (@available(macOS 14.0, *)) {
        KoreiWindowObserver *observer = (__bridge KoreiWindowObserver *)handle;
        const uint64_t heartbeat = atomic_load(&observer->heartbeat);
        if (!awaitingPanel && (!heartbeat ||
            korei_observer_millis(mach_absolute_time() - heartbeat) < 2 * observer->interval)) return false;
        if (observer->stopped || observer->suspended || atomic_exchange(&observer->probing, true)) return false;
        dispatch_async(observer->queue, ^{
            if (![observer probe:awaitingPanel verifyOnly:verifyOnly]) observer->probing = NO;
        });
        return true;
    }
    return false;
}

void korei_observer_stop(void *handle) {
    if (@available(macOS 12.3, *)) {
        KoreiWindowObserver *observer = (__bridge_transfer KoreiWindowObserver *)handle;
        [observer stop];
    }
}
