//go:build darwin && cgo && !router && !ios

#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ApplicationServices/ApplicationServices.h>
#import <ImageIO/ImageIO.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static pthread_mutex_t gSCKMutex = PTHREAD_MUTEX_INITIALIZER;
static id gCachedFilter = nil;
static CGDirectDisplayID gCachedDisplayID = 0;
static NSInteger gCachedPointW = 0;
static NSInteger gCachedPointH = 0;
static CFAbsoluteTime gCachedAt = 0;

static void writeErr(char *errBuf, size_t errBufLen, const char *msg) {
	if (!errBuf || errBufLen == 0) return;
	if (!msg) msg = "unknown error";
	snprintf(errBuf, errBufLen, "%s", msg);
}

int amDarwinPreflightScreenCapture(void) {
	return CGPreflightScreenCaptureAccess() ? 1 : 0;
}

int amDarwinRequestScreenCapture(void) {
	return CGRequestScreenCaptureAccess() ? 1 : 0;
}

int amDarwinPreflightAccessibility(void) {
	return (AXIsProcessTrusted() && CGPreflightPostEventAccess()) ? 1 : 0;
}

int amDarwinRequestAccessibility(void) {
	const void *keys[] = { kAXTrustedCheckOptionPrompt };
	const void *vals[] = { kCFBooleanTrue };
	CFDictionaryRef opts = CFDictionaryCreate(
		kCFAllocatorDefault,
		keys,
		vals,
		1,
		&kCFTypeDictionaryKeyCallBacks,
		&kCFTypeDictionaryValueCallBacks
	);
	Boolean trusted = AXIsProcessTrustedWithOptions(opts);
	if (opts) CFRelease(opts);
	return trusted ? 1 : 0;
}

void amDarwinWakeDisplay(void) {
	IOPMAssertionID aid = 0;
	IOPMAssertionDeclareUserActivity(CFSTR("AetherMesh Remote Desktop"), kIOPMUserActiveLocal, &aid);
	if (aid != 0) {
		IOPMAssertionRelease(aid);
	}
}

void amDarwinInvalidateSCKCache(void) {
	pthread_mutex_lock(&gSCKMutex);
	gCachedFilter = nil;
	gCachedDisplayID = 0;
	gCachedPointW = 0;
	gCachedPointH = 0;
	gCachedAt = 0;
	pthread_mutex_unlock(&gSCKMutex);
}

static int encodeCGImageJPEG(CGImageRef img, int quality, unsigned char **outBuf, size_t *outLen, int *outW, int *outH, char *errBuf, size_t errBufLen) {
	if (!img) {
		writeErr(errBuf, errBufLen, "nil CGImage from ScreenCaptureKit");
		return -1;
	}
	CFMutableDataRef data = CFDataCreateMutable(kCFAllocatorDefault, 0);
	if (!data) {
		writeErr(errBuf, errBufLen, "CFDataCreateMutable failed");
		return -1;
	}
	CGImageDestinationRef dest = CGImageDestinationCreateWithData(data, CFSTR("public.jpeg"), 1, NULL);
	if (!dest) {
		CFRelease(data);
		writeErr(errBuf, errBufLen, "CGImageDestinationCreateWithData failed");
		return -1;
	}
	double q = (double)quality / 100.0;
	if (q < 0.2) q = 0.2;
	if (q > 0.95) q = 0.95;
	NSDictionary *opts = @{
		(__bridge NSString *)kCGImageDestinationLossyCompressionQuality: @(q),
	};
	CGImageDestinationAddImage(dest, img, (__bridge CFDictionaryRef)opts);
	bool finalized = CGImageDestinationFinalize(dest);
	CFRelease(dest);
	if (!finalized) {
		CFRelease(data);
		writeErr(errBuf, errBufLen, "CGImageDestinationFinalize failed");
		return -1;
	}
	CFIndex len = CFDataGetLength(data);
	if (len <= 0) {
		CFRelease(data);
		writeErr(errBuf, errBufLen, "encoded JPEG is empty");
		return -1;
	}
	unsigned char *buf = (unsigned char *)malloc((size_t)len);
	if (!buf) {
		CFRelease(data);
		writeErr(errBuf, errBufLen, "malloc JPEG buffer failed");
		return -1;
	}
	memcpy(buf, CFDataGetBytePtr(data), (size_t)len);
	CFRelease(data);
	*outBuf = buf;
	*outLen = (size_t)len;
	*outW = (int)CGImageGetWidth(img);
	*outH = (int)CGImageGetHeight(img);
	return 0;
}

// Returns:
//   0  -> success
//  -2  -> ScreenCaptureKit SCScreenshotManager unavailable on this macOS version (caller falls back to CLI)
//  -1  -> capture failed (errBuf populated)
int amDarwinCaptureSCKJPEG(int maxWidth, int quality, int showCursor, unsigned char **outBuf, size_t *outLen, int *outW, int *outH, char *errBuf, size_t errBufLen) {
	@autoreleasepool {
		if (@available(macOS 14.0, *)) {
			if (NSClassFromString(@"SCScreenshotManager") == nil || NSClassFromString(@"SCShareableContent") == nil) {
				writeErr(errBuf, errBufLen, "ScreenCaptureKit runtime classes unavailable");
				return -2;
			}

			CGDirectDisplayID mainID = CGMainDisplayID();
			SCContentFilter *filter = nil;
			NSInteger pointW = 0;
			NSInteger pointH = 0;
			CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();

			pthread_mutex_lock(&gSCKMutex);
			if (gCachedFilter != nil && gCachedDisplayID == mainID && (now - gCachedAt) < 5.0) {
				filter = (SCContentFilter *)gCachedFilter;
				pointW = gCachedPointW;
				pointH = gCachedPointH;
			}
			pthread_mutex_unlock(&gSCKMutex);

			if (filter == nil) {
				dispatch_semaphore_t contentSem = dispatch_semaphore_create(0);
				__block SCShareableContent *content = nil;
				__block NSError *contentErr = nil;

				[SCShareableContent getShareableContentExcludingDesktopWindows:NO
															 onScreenWindowsOnly:YES
															   completionHandler:^(SCShareableContent *sc, NSError *err) {
					content = sc;
					contentErr = err;
					dispatch_semaphore_signal(contentSem);
				}];

				if (dispatch_semaphore_wait(contentSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC))) != 0) {
					writeErr(errBuf, errBufLen, "SCShareableContent timed out");
					return -1;
				}
				if (contentErr != nil || content == nil || content.displays.count == 0) {
					const char *desc = contentErr ? contentErr.localizedDescription.UTF8String : "no shareable displays found";
					writeErr(errBuf, errBufLen, desc);
					return -1;
				}

				SCDisplay *chosen = content.displays.firstObject;
				for (SCDisplay *d in content.displays) {
					if (d.displayID == mainID) {
						chosen = d;
						break;
					}
				}
				filter = [[SCContentFilter alloc] initWithDisplay:chosen excludingWindows:@[]];
				pointW = chosen.width;
				pointH = chosen.height;
				mainID = chosen.displayID;

				pthread_mutex_lock(&gSCKMutex);
				gCachedFilter = filter;
				gCachedDisplayID = mainID;
				gCachedPointW = pointW;
				gCachedPointH = pointH;
				gCachedAt = CFAbsoluteTimeGetCurrent();
				pthread_mutex_unlock(&gSCKMutex);
			}

			size_t nativeW = (size_t)(pointW > 0 ? pointW : 1280);
			size_t nativeH = (size_t)(pointH > 0 ? pointH : 720);
			CGDisplayModeRef mode = CGDisplayCopyDisplayMode(mainID);
			if (mode != NULL) {
				size_t pw = CGDisplayModeGetPixelWidth(mode);
				size_t ph = CGDisplayModeGetPixelHeight(mode);
				if (pw > 0 && ph > 0) {
					nativeW = pw;
					nativeH = ph;
				}
				CGDisplayModeRelease(mode);
			}

			size_t targetW = nativeW;
			size_t targetH = nativeH;
			if (maxWidth > 0 && (size_t)maxWidth < targetW) {
				double ratio = (double)maxWidth / (double)targetW;
				targetW = (size_t)maxWidth;
				targetH = (size_t)((double)targetH * ratio + 0.5);
			}
			if (targetW < 2) targetW = 2;
			if (targetH < 2) targetH = 2;
			// Keep dimensions even for optimal GPU/JPEG 4:2:0 encoding.
			targetW &= ~(size_t)1;
			targetH &= ~(size_t)1;

			SCStreamConfiguration *cfg = [[SCStreamConfiguration alloc] init];
			cfg.width = targetW;
			cfg.height = targetH;
			cfg.showsCursor = showCursor ? YES : NO;
			cfg.scalesToFit = YES;
			cfg.capturesAudio = NO;

			dispatch_semaphore_t capSem = dispatch_semaphore_create(0);
			__block CGImageRef capturedImg = NULL;
			__block NSError *capErr = nil;

			[SCScreenshotManager captureImageWithFilter:filter
										  configuration:cfg
									  completionHandler:^(CGImageRef sampleImg, NSError *err) {
				if (sampleImg != NULL) {
					capturedImg = CGImageRetain(sampleImg);
				}
				capErr = err;
				dispatch_semaphore_signal(capSem);
			}];

			if (dispatch_semaphore_wait(capSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC))) != 0) {
				amDarwinInvalidateSCKCache();
				writeErr(errBuf, errBufLen, "SCScreenshotManager capture timed out");
				return -1;
			}
			if (capErr != nil || capturedImg == NULL) {
				amDarwinInvalidateSCKCache();
				const char *desc = capErr ? capErr.localizedDescription.UTF8String : "capture returned nil image";
				writeErr(errBuf, errBufLen, desc);
				return -1;
			}

			int encRC = encodeCGImageJPEG(capturedImg, quality, outBuf, outLen, outW, outH, errBuf, errBufLen);
			CGImageRelease(capturedImg);
			return encRC;
		}
		writeErr(errBuf, errBufLen, "macOS < 14.0 does not support SCScreenshotManager");
		return -2;
	}
}
