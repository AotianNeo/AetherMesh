//go:build darwin && cgo && !router && !ios

#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <VideoToolbox/VideoToolbox.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

extern void goOnDarwinVTFrame(uint64_t handle, const void *data, int dataLen, int width, int height, int isKey, int64_t ptsUS);

static void writeStreamErr(char *errBuf, size_t errBufLen, const char *msg) {
	if (!errBuf || errBufLen == 0) return;
	if (!msg) msg = "unknown error";
	snprintf(errBuf, errBufLen, "%s", msg);
}

static const uint8_t kAnnexBStartCode[4] = {0x00, 0x00, 0x00, 0x01};

@interface AetherSCKVTStreamer : NSObject <SCStreamOutput, SCStreamDelegate> {
@public
	uint64_t _handle;
	dispatch_queue_t _queue;
	SCStream *_stream;
	SCDisplay *_display;
	VTCompressionSessionRef _vt;
	CVPixelBufferRef _lastPixelBuf;
	int _fps;
	int _maxWidth;
	int _bitrateKbps;
	int _showCursor;
	int _targetW;
	int _targetH;
	BOOL _stopped;
	BOOL _forceNextIDR;
	int64_t _frameCount;
	CFAbsoluteTime _lastEncodedAt;
}
- (instancetype)initWithHandle:(uint64_t)handle fps:(int)fps maxWidth:(int)maxWidth bitrateKbps:(int)bitrateKbps showCursor:(int)showCursor;
- (BOOL)startWithError:(NSString **)outErr;
- (BOOL)updateFPS:(int)fps maxWidth:(int)maxWidth bitrateKbps:(int)bitrateKbps showCursor:(int)showCursor error:(NSString **)outErr;
- (void)requestKeyframe;
- (void)stopAndWait;
@end

static void vtOutputCallback(void *outputCallbackRefCon, void *sourceFrameRefCon, OSStatus status, VTEncodeInfoFlags infoFlags, CMSampleBufferRef sampleBuffer) {
	(void)sourceFrameRefCon;
	(void)infoFlags;
	if (status != noErr || sampleBuffer == NULL || !CMSampleBufferDataIsReady(sampleBuffer)) {
		return;
	}
	AetherSCKVTStreamer *self = (__bridge AetherSCKVTStreamer *)outputCallbackRefCon;
	if (!self || self->_stopped) {
		return;
	}

	// Determine whether this encoded frame is an IDR keyframe.
	BOOL isKey = YES;
	CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
	if (attachments != NULL && CFArrayGetCount(attachments) > 0) {
		CFDictionaryRef dict = (CFDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
		if (dict != NULL && CFDictionaryContainsKey(dict, kCMSampleAttachmentKey_NotSync)) {
			CFBooleanRef notSync = (CFBooleanRef)CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync);
			if (notSync == kCFBooleanTrue) {
				isKey = NO;
			}
		}
	}

	CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sampleBuffer);
	int nalHeaderLen = 4;
	int encW = self->_targetW;
	int encH = self->_targetH;
	if (fmt != NULL) {
		CMVideoDimensions dims = CMVideoFormatDescriptionGetDimensions(fmt);
		if (dims.width > 0 && dims.height > 0) {
			encW = (int)dims.width;
			encH = (int)dims.height;
		}
	}

	NSMutableData *annexB = [NSMutableData dataWithCapacity:65536];

	// Prepend Annex-B SPS/PPS parameter sets on every IDR keyframe so WebCodecs VideoDecoder
	// can initialize or recover immediately from any keyframe without out-of-band description.
	if (isKey && fmt != NULL) {
		size_t paramCount = 0;
		int headerLenOut = 4;
		if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 0, NULL, NULL, &paramCount, &headerLenOut) == noErr) {
			if (headerLenOut > 0 && headerLenOut <= 4) {
				nalHeaderLen = headerLenOut;
			}
			for (size_t i = 0; i < paramCount; i++) {
				const uint8_t *psPtr = NULL;
				size_t psLen = 0;
				if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, i, &psPtr, &psLen, NULL, NULL) == noErr && psPtr != NULL && psLen > 0) {
					[annexB appendBytes:kAnnexBStartCode length:4];
					[annexB appendBytes:psPtr length:psLen];
				}
			}
		}
	} else if (fmt != NULL) {
		int headerLenOut = 4;
		if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 0, NULL, NULL, NULL, &headerLenOut) == noErr && headerLenOut > 0 && headerLenOut <= 4) {
			nalHeaderLen = headerLenOut;
		}
	}

	CMBlockBufferRef blockBuf = CMSampleBufferGetDataBuffer(sampleBuffer);
	if (blockBuf == NULL) {
		return;
	}
	size_t totalLen = 0;
	char *dataPtr = NULL;
	if (CMBlockBufferGetDataPointer(blockBuf, 0, NULL, &totalLen, &dataPtr) != kCMBlockBufferNoErr || dataPtr == NULL || totalLen == 0) {
		return;
	}

	size_t offset = 0;
	while (offset + (size_t)nalHeaderLen <= totalLen) {
		uint32_t nalLen = 0;
		for (int b = 0; b < nalHeaderLen; b++) {
			nalLen = (nalLen << 8) | (uint8_t)dataPtr[offset + (size_t)b];
		}
		offset += (size_t)nalHeaderLen;
		if (nalLen == 0 || offset + (size_t)nalLen > totalLen) {
			break;
		}
		[annexB appendBytes:kAnnexBStartCode length:4];
		[annexB appendBytes:(dataPtr + offset) length:nalLen];
		offset += (size_t)nalLen;
	}

	if (annexB.length == 0) {
		return;
	}

	CMTime pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer);
	int64_t ptsUS = 0;
	if (CMTIME_IS_VALID(pts) && pts.timescale > 0) {
		ptsUS = (int64_t)((double)pts.value * 1000000.0 / (double)pts.timescale);
	} else {
		ptsUS = (int64_t)(CFAbsoluteTimeGetCurrent() * 1000000.0);
	}
	if (ptsUS < 0) ptsUS = 0;

	goOnDarwinVTFrame(self->_handle, annexB.bytes, (int)annexB.length, encW, encH, isKey ? 1 : 0, ptsUS);
}

@implementation AetherSCKVTStreamer

- (instancetype)initWithHandle:(uint64_t)handle fps:(int)fps maxWidth:(int)maxWidth bitrateKbps:(int)bitrateKbps showCursor:(int)showCursor {
	self = [super init];
	if (self) {
		_handle = handle;
		_fps = fps > 0 ? fps : 60;
		_maxWidth = maxWidth > 0 ? maxWidth : 1920;
		_bitrateKbps = bitrateKbps > 0 ? bitrateKbps : 10000;
		_showCursor = showCursor;
		_forceNextIDR = YES;
		_queue = dispatch_queue_create("com.aethermesh.sck.vt", DISPATCH_QUEUE_SERIAL);
	}
	return self;
}

- (void)computeTargetDimsForDisplay:(SCDisplay *)display outW:(int *)outW outH:(int *)outH {
	size_t nativeW = (size_t)(display.width > 0 ? display.width : 1920);
	size_t nativeH = (size_t)(display.height > 0 ? display.height : 1080);
	CGDisplayModeRef mode = CGDisplayCopyDisplayMode(display.displayID);
	if (mode != NULL) {
		size_t pw = CGDisplayModeGetPixelWidth(mode);
		size_t ph = CGDisplayModeGetPixelHeight(mode);
		if (pw > 0 && ph > 0) {
			nativeW = pw;
			nativeH = ph;
		}
		CGDisplayModeRelease(mode);
	}
	size_t w = nativeW;
	size_t h = nativeH;
	if (_maxWidth > 0 && (size_t)_maxWidth < w) {
		double ratio = (double)_maxWidth / (double)w;
		w = (size_t)_maxWidth;
		h = (size_t)((double)h * ratio + 0.5);
	}
	if (w < 64) w = 64;
	if (h < 64) h = 64;
	w &= ~(size_t)1;
	h &= ~(size_t)1;
	*outW = (int)w;
	*outH = (int)h;
}

- (BOOL)setupVTSessionWidth:(int)w height:(int)h error:(NSString **)outErr {
	if (_vt != NULL) {
		VTCompressionSessionInvalidate(_vt);
		CFRelease(_vt);
		_vt = NULL;
	}
	NSDictionary *encSpec = @{
		(__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
	};
	OSStatus st = VTCompressionSessionCreate(
		kCFAllocatorDefault,
		(int32_t)w,
		(int32_t)h,
		kCMVideoCodecType_H264,
		(__bridge CFDictionaryRef)encSpec,
		NULL,
		NULL,
		vtOutputCallback,
		(__bridge void *)self,
		&_vt
	);
	if (st != noErr || _vt == NULL) {
		if (outErr) *outErr = [NSString stringWithFormat:@"VTCompressionSessionCreate failed (OSStatus=%d)", (int)st];
		return NO;
	}

	int64_t avgBps = (int64_t)_bitrateKbps * 1000;
	int64_t peakBytesPerSec = (avgBps * 3) / 16; // 1.5x burst ceiling in bytes/sec
	int keyInterval = _fps * 2;
	if (keyInterval < 30) keyInterval = 30;
	if (keyInterval > 240) keyInterval = 240;

	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_Main_AutoLevel);
	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_MaxKeyFrameInterval, (__bridge CFTypeRef)@(keyInterval));
	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, (__bridge CFTypeRef)@(2.0));
	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_ExpectedFrameRate, (__bridge CFTypeRef)@(_fps));
	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_AverageBitRate, (__bridge CFTypeRef)@(avgBps));
	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_DataRateLimits, (__bridge CFTypeRef)@[@(peakBytesPerSec), @(1.0)]);
	VTSessionSetProperty(_vt, kVTCompressionPropertyKey_MaxFrameDelayCount, (__bridge CFTypeRef)@(1));

	VTCompressionSessionPrepareToEncodeFrames(_vt);
	_targetW = w;
	_targetH = h;
	_forceNextIDR = YES;
	return YES;
}

- (SCStreamConfiguration *)makeStreamConfigWidth:(int)w height:(int)h {
	SCStreamConfiguration *cfg = [[SCStreamConfiguration alloc] init];
	cfg.width = (size_t)w;
	cfg.height = (size_t)h;
	cfg.minimumFrameInterval = CMTimeMake(1, _fps);
	cfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
	cfg.queueDepth = 3;
	cfg.showsCursor = _showCursor ? YES : NO;
	cfg.scalesToFit = YES;
	cfg.capturesAudio = NO;
	return cfg;
}

- (BOOL)startWithError:(NSString **)outErr {
	if (@available(macOS 13.0, *)) {
		dispatch_semaphore_t sem = dispatch_semaphore_create(0);
		__block SCShareableContent *content = nil;
		__block NSError *contentErr = nil;

		[SCShareableContent getShareableContentExcludingDesktopWindows:NO
													 onScreenWindowsOnly:YES
													   completionHandler:^(SCShareableContent *sc, NSError *err) {
			content = sc;
			contentErr = err;
			dispatch_semaphore_signal(sem);
		}];
		if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC))) != 0) {
			if (outErr) *outErr = @"SCShareableContent timed out";
			return NO;
		}
		if (contentErr != nil || content == nil || content.displays.count == 0) {
			if (outErr) *outErr = contentErr ? contentErr.localizedDescription : @"no shareable displays found";
			return NO;
		}

		CGDirectDisplayID mainID = CGMainDisplayID();
		SCDisplay *chosen = content.displays.firstObject;
		for (SCDisplay *d in content.displays) {
			if (d.displayID == mainID) {
				chosen = d;
				break;
			}
		}
		_display = chosen;

		int w = 1280, h = 720;
		[self computeTargetDimsForDisplay:chosen outW:&w outH:&h];
		if (![self setupVTSessionWidth:w height:h error:outErr]) {
			return NO;
		}

		SCContentFilter *filter = [[SCContentFilter alloc] initWithDisplay:chosen excludingWindows:@[]];
		SCStreamConfiguration *cfg = [self makeStreamConfigWidth:w height:h];
		_stream = [[SCStream alloc] initWithFilter:filter configuration:cfg delegate:self];

		NSError *addErr = nil;
		if (![_stream addStreamOutput:self type:SCStreamOutputTypeScreen sampleHandlerQueue:_queue error:&addErr]) {
			if (outErr) *outErr = addErr ? addErr.localizedDescription : @"addStreamOutput failed";
			return NO;
		}

		dispatch_semaphore_t startSem = dispatch_semaphore_create(0);
		__block NSError *startErr = nil;
		[_stream startCaptureWithCompletionHandler:^(NSError *err) {
			startErr = err;
			dispatch_semaphore_signal(startSem);
		}];
		if (dispatch_semaphore_wait(startSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC))) != 0) {
			if (outErr) *outErr = @"SCStream startCapture timed out";
			return NO;
		}
		if (startErr != nil) {
			if (outErr) *outErr = startErr.localizedDescription;
			return NO;
		}
		return YES;
	}
	if (outErr) *outErr = @"ScreenCaptureKit SCStream requires macOS 13.0+";
	return NO;
}

- (BOOL)updateFPS:(int)fps maxWidth:(int)maxWidth bitrateKbps:(int)bitrateKbps showCursor:(int)showCursor error:(NSString **)outErr {
	__block BOOL ok = YES;
	__block NSString *errMsg = nil;
	dispatch_sync(_queue, ^{
		if (self->_stopped || self->_stream == nil || self->_display == nil) {
			ok = NO;
			errMsg = @"stream stopped";
			return;
		}
		self->_fps = fps > 0 ? fps : self->_fps;
		self->_maxWidth = maxWidth > 0 ? maxWidth : self->_maxWidth;
		self->_bitrateKbps = bitrateKbps > 0 ? bitrateKbps : self->_bitrateKbps;
		self->_showCursor = showCursor;

		int newW = self->_targetW, newH = self->_targetH;
		[self computeTargetDimsForDisplay:self->_display outW:&newW outH:&newH];

		BOOL dimChanged = (newW != self->_targetW || newH != self->_targetH);
		if (dimChanged || self->_vt == NULL) {
			NSString *vtErr = nil;
			if (![self setupVTSessionWidth:newW height:newH error:&vtErr]) {
				ok = NO;
				errMsg = vtErr;
				return;
			}
			if (self->_lastPixelBuf != NULL) {
				CVBufferRelease(self->_lastPixelBuf);
				self->_lastPixelBuf = NULL;
			}
		} else {
			int64_t avgBps = (int64_t)self->_bitrateKbps * 1000;
			int64_t peakBytesPerSec = (avgBps * 3) / 16;
			VTSessionSetProperty(self->_vt, kVTCompressionPropertyKey_AverageBitRate, (__bridge CFTypeRef)@(avgBps));
			VTSessionSetProperty(self->_vt, kVTCompressionPropertyKey_DataRateLimits, (__bridge CFTypeRef)@[@(peakBytesPerSec), @(1.0)]);
			VTSessionSetProperty(self->_vt, kVTCompressionPropertyKey_ExpectedFrameRate, (__bridge CFTypeRef)@(self->_fps));
			self->_forceNextIDR = YES;
		}

		SCStreamConfiguration *cfg = [self makeStreamConfigWidth:newW height:newH];
		dispatch_semaphore_t updSem = dispatch_semaphore_create(0);
		__block NSError *updErr = nil;
		[self->_stream updateConfiguration:cfg completionHandler:^(NSError *err) {
			updErr = err;
			dispatch_semaphore_signal(updSem);
		}];
		dispatch_semaphore_wait(updSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
		if (updErr != nil) {
			ok = NO;
			errMsg = updErr.localizedDescription;
		}
	});
	if (!ok && outErr) *outErr = errMsg;
	return ok;
}

- (void)encodePixelBufferOnQueue:(CVPixelBufferRef)pixBuf pts:(CMTime)pts forceKey:(BOOL)forceKey {
	if (_stopped || _vt == NULL || pixBuf == NULL) {
		return;
	}
	NSDictionary *frameProps = nil;
	if (forceKey || _forceNextIDR) {
		frameProps = @{(__bridge NSString *)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES};
		_forceNextIDR = NO;
	}
	CMTime dur = CMTimeMake(1, _fps > 0 ? _fps : 60);
	VTEncodeInfoFlags flagsOut = 0;
	OSStatus st = VTCompressionSessionEncodeFrame(
		_vt,
		pixBuf,
		pts,
		dur,
		(__bridge CFDictionaryRef)frameProps,
		NULL,
		&flagsOut
	);
	if (st == noErr) {
		_frameCount++;
		_lastEncodedAt = CFAbsoluteTimeGetCurrent();
	}
}

- (void)requestKeyframe {
	dispatch_async(_queue, ^{
		if (self->_stopped) return;
		self->_forceNextIDR = YES;
		// If screen is static and we hold a valid recent GPU CVPixelBuffer, re-encode an instant IDR
		// so late-joining viewers or recovery paths never wait for pixel motion.
		if (self->_lastPixelBuf != NULL && (CFAbsoluteTimeGetCurrent() - self->_lastEncodedAt) > 0.08) {
			CMTime nowPTS = CMTimeMake((int64_t)(CFAbsoluteTimeGetCurrent() * 1000000.0), 1000000);
			[self encodePixelBufferOnQueue:self->_lastPixelBuf pts:nowPTS forceKey:YES];
		}
	});
}

- (void)stream:(SCStream *)stream didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer ofType:(SCStreamOutputType)type {
	(void)stream;
	if (_stopped || type != SCStreamOutputTypeScreen || sampleBuffer == NULL || !CMSampleBufferIsValid(sampleBuffer)) {
		return;
	}
	// Filter out SCFrameStatusIdle / Blank / Suspended buffers so static screens consume ~0 bandwidth.
	CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
	if (attachments != NULL && CFArrayGetCount(attachments) > 0) {
		CFDictionaryRef dict = (CFDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
		if (dict != NULL) {
			NSNumber *statusNum = (__bridge NSNumber *)CFDictionaryGetValue(dict, (__bridge const void *)SCStreamFrameInfoStatus);
			if (statusNum != nil && statusNum.integerValue != SCFrameStatusComplete) {
				return;
			}
		}
	}

	CVPixelBufferRef pixBuf = CMSampleBufferGetImageBuffer(sampleBuffer);
	if (pixBuf == NULL) {
		return;
	}
	int pw = (int)CVPixelBufferGetWidth(pixBuf);
	int ph = (int)CVPixelBufferGetHeight(pixBuf);
	if (pw > 0 && ph > 0 && (pw != _targetW || ph != _targetH)) {
		NSString *vtErr = nil;
		if (![self setupVTSessionWidth:pw height:ph error:&vtErr]) {
			return;
		}
	}

	if (_lastPixelBuf != NULL) {
		CVBufferRelease(_lastPixelBuf);
	}
	_lastPixelBuf = CVBufferRetain(pixBuf);

	CMTime pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer);
	if (!CMTIME_IS_VALID(pts)) {
		pts = CMTimeMake((int64_t)(CFAbsoluteTimeGetCurrent() * 1000000.0), 1000000);
	}
	[self encodePixelBufferOnQueue:pixBuf pts:pts forceKey:NO];
}

- (void)stream:(SCStream *)stream didStopWithError:(NSError *)error {
	(void)stream;
	(void)error;
}

- (void)stopAndWait {
	dispatch_sync(_queue, ^{
		self->_stopped = YES;
	});
	if (_stream != nil) {
		dispatch_semaphore_t stopSem = dispatch_semaphore_create(0);
		[_stream stopCaptureWithCompletionHandler:^(NSError *err) {
			(void)err;
			dispatch_semaphore_signal(stopSem);
		}];
		dispatch_semaphore_wait(stopSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
		_stream = nil;
	}
	dispatch_sync(_queue, ^{
		if (self->_vt != NULL) {
			VTCompressionSessionCompleteFrames(self->_vt, kCMTimeInvalid);
			VTCompressionSessionInvalidate(self->_vt);
			CFRelease(self->_vt);
			self->_vt = NULL;
		}
		if (self->_lastPixelBuf != NULL) {
			CVBufferRelease(self->_lastPixelBuf);
			self->_lastPixelBuf = NULL;
		}
		self->_display = nil;
	});
}

@end

void *amDarwinStartVTStream(uint64_t handle, int fps, int maxWidth, int bitrateKbps, int showCursor, char *errBuf, size_t errBufLen) {
	@autoreleasepool {
		AetherSCKVTStreamer *s = [[AetherSCKVTStreamer alloc] initWithHandle:handle
																		 fps:fps
																	maxWidth:maxWidth
																 bitrateKbps:bitrateKbps
																  showCursor:showCursor];
		NSString *err = nil;
		if (![s startWithError:&err]) {
			[s stopAndWait];
			writeStreamErr(errBuf, errBufLen, err ? err.UTF8String : "failed to start SCStream+VideoToolbox");
			return NULL;
		}
		return (__bridge_retained void *)s;
	}
}

int amDarwinUpdateVTStream(void *ptr, int fps, int maxWidth, int bitrateKbps, int showCursor, char *errBuf, size_t errBufLen) {
	if (!ptr) {
		writeStreamErr(errBuf, errBufLen, "nil stream handle");
		return -1;
	}
	@autoreleasepool {
		AetherSCKVTStreamer *s = (__bridge AetherSCKVTStreamer *)ptr;
		NSString *err = nil;
		if (![s updateFPS:fps maxWidth:maxWidth bitrateKbps:bitrateKbps showCursor:showCursor error:&err]) {
			writeStreamErr(errBuf, errBufLen, err ? err.UTF8String : "update failed");
			return -1;
		}
		return 0;
	}
}

void amDarwinRequestVTKeyframe(void *ptr) {
	if (!ptr) return;
	@autoreleasepool {
		AetherSCKVTStreamer *s = (__bridge AetherSCKVTStreamer *)ptr;
		[s requestKeyframe];
	}
}

void amDarwinStopVTStream(void *ptr) {
	if (!ptr) return;
	@autoreleasepool {
		AetherSCKVTStreamer *s = (__bridge_transfer AetherSCKVTStreamer *)ptr;
		[s stopAndWait];
	}
}
