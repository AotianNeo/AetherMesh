//go:build darwin

package main

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa -framework WebKit -framework QuartzCore

#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#import <QuartzCore/QuartzCore.h>
#import <math.h>

@interface AetherBreakoutDockView : NSView
@property (strong) NSImage *freeformImg;
@property (assign) CGFloat progress;
@property (strong) NSDockTile *ownerTile;
@property (strong) NSTimer *animTimer;
@end

static AetherBreakoutDockView *gDockBreakoutView = nil;
static BOOL gShouldPlayInitialBreakout = NO;

@implementation AetherBreakoutDockView
- (BOOL)isOpaque {
    return NO;
}

- (void)onBreakoutTick:(NSTimer *)timer {
    self.progress += (1.0 / 66.0); // ~2.2s smooth 30fps sequence
    if (self.progress >= 1.0) {
        self.progress = 1.0;
        [self setNeedsDisplay:YES];
        [self.ownerTile display];
        [timer invalidate];
        self.animTimer = nil;
        return;
    }
    [self setNeedsDisplay:YES];
    [self.ownerTile display];
}

- (void)startBreakoutAnimation {
    if (self.animTimer) {
        [self.animTimer invalidate];
        self.animTimer = nil;
    }
    if ([self.ownerTile contentView] != self) {
        [self.ownerTile setContentView:self];
    }
    self.progress = 0.0;
    [self setNeedsDisplay:YES];
    [self.ownerTile display];
    self.animTimer = [NSTimer timerWithTimeInterval:(1.0 / 30.0)
                                             target:self
                                           selector:@selector(onBreakoutTick:)
                                           userInfo:nil
                                            repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:self.animTimer forMode:NSRunLoopCommonModes];
}

- (void)drawRect:(NSRect)dirtyRect {
    [[NSColor clearColor] set];
    NSRectFillUsingOperation(dirtyRect, NSCompositingOperationClear);

    NSRect b = [self bounds];
    CGFloat w = b.size.width;
    CGFloat h = b.size.height;
    CGFloat cx = w * 0.5;
    CGFloat cy = h * 0.5;
    CGFloat p = self.progress;

    CGFloat inset = w * 0.08;
    NSRect prisonRect = NSMakeRect(inset, inset, w - 2.0 * inset, h - 2.0 * inset);
    CGFloat radius = w * 0.21;

    // 1. Phase 1 (0.00 -> 0.36): Intact White Squircle Prison + Trapped Icon + Surface Cracks
    if (p < 0.36) {
        CGFloat shakeX = 0.0;
        CGFloat shakeY = 0.0;
        if (p > 0.10) {
            CGFloat amp = w * 0.032 * ((p - 0.10) / 0.26);
            shakeX = sin(p * 125.0) * amp;
            shakeY = cos(p * 105.0) * amp * 0.65;
        }
        CGFloat boxSX = (p > 0.14) ? shakeX * 0.35 : 0.0;
        CGFloat boxSY = (p > 0.14) ? shakeY * 0.35 : 0.0;

        NSRect shakenPrison = NSOffsetRect(prisonRect, boxSX, boxSY);
        NSBezierPath *prison = [NSBezierPath bezierPathWithRoundedRect:shakenPrison xRadius:radius yRadius:radius];
        [[NSColor colorWithSRGBRed:0.97 green:0.98 blue:1.00 alpha:0.98] setFill];
        [prison fill];
        [[NSColor colorWithSRGBRed:0.64 green:0.74 blue:0.86 alpha:0.85] setStroke];
        [prison setLineWidth:w * 0.022];
        [prison stroke];

        // Trapped freeform icon shaking inside the white prison
        if (self.freeformImg) {
            CGFloat iw = w * 0.78;
            CGFloat ih = h * 0.78;
            NSRect dst = NSMakeRect(cx - iw * 0.5 + shakeX, cy - ih * 0.5 + shakeY, iw, ih);
            [self.freeformImg drawInRect:dst fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
        }

        // Crisp radial & spider-web cracks clipped to the white prison (no white veil over icon)
        [NSGraphicsContext saveGraphicsState];
        [prison addClip];

        if (p > 0.10) {
            CGFloat crackT = (p - 0.10) / 0.26;
            const CGFloat angles[8] = {0.22, 0.98, 1.78, 2.52, 3.35, 4.12, 4.92, 5.68};
            CGFloat maxR = w * 0.44 * crackT;

            NSBezierPath *crackGlow = [NSBezierPath bezierPath];
            [crackGlow setLineWidth:w * 0.028];
            [crackGlow setLineCapStyle:NSLineCapStyleRound];
            [crackGlow setLineJoinStyle:NSLineJoinStyleRound];

            NSBezierPath *crackCore = [NSBezierPath bezierPath];
            [crackCore setLineWidth:w * 0.013];
            [crackCore setLineCapStyle:NSLineCapStyleRound];
            [crackCore setLineJoinStyle:NSLineJoinStyleRound];

            for (int i = 0; i < 8; i++) {
                CGFloat a = angles[i];
                CGFloat r1 = maxR * 0.45;
                CGFloat r2 = maxR;
                NSPoint p0 = NSMakePoint(cx + boxSX, cy + boxSY);
                NSPoint p1 = NSMakePoint(p0.x + cos(a - 0.08) * r1, p0.y + sin(a - 0.08) * r1);
                NSPoint p2 = NSMakePoint(p0.x + cos(a + 0.10) * r2, p0.y + sin(a + 0.10) * r2);
                [crackGlow moveToPoint:p0];
                [crackGlow lineToPoint:p1];
                [crackGlow lineToPoint:p2];
                [crackCore moveToPoint:p0];
                [crackCore lineToPoint:p1];
                [crackCore lineToPoint:p2];
            }

            if (crackT > 0.35) {
                for (int i = 0; i < 8; i++) {
                    CGFloat a1 = angles[i];
                    CGFloat a2 = angles[(i + 1) % 8];
                    CGFloat wr1 = maxR * 0.45;
                    NSPoint q1 = NSMakePoint(cx + boxSX + cos(a1 - 0.08) * wr1, cy + boxSY + sin(a1 - 0.08) * wr1);
                    NSPoint q2 = NSMakePoint(cx + boxSX + cos(a2 - 0.08) * wr1, cy + boxSY + sin(a2 - 0.08) * wr1);
                    [crackGlow moveToPoint:q1];
                    [crackGlow lineToPoint:q2];
                    [crackCore moveToPoint:q1];
                    [crackCore lineToPoint:q2];

                    if (crackT > 0.62) {
                        CGFloat wr2 = maxR * 0.78;
                        NSPoint s1 = NSMakePoint(cx + boxSX + cos(a1 + 0.05) * wr2, cy + boxSY + sin(a1 + 0.05) * wr2);
                        NSPoint s2 = NSMakePoint(cx + boxSX + cos(a2 + 0.05) * wr2, cy + boxSY + sin(a2 + 0.05) * wr2);
                        [crackGlow moveToPoint:s1];
                        [crackGlow lineToPoint:s2];
                        [crackCore moveToPoint:s1];
                        [crackCore lineToPoint:s2];
                    }
                }
            }

            [[NSColor colorWithSRGBRed:0.02 green:0.52 blue:0.86 alpha:(0.45 + 0.50 * crackT)] setStroke];
            [crackGlow stroke];
            [[NSColor colorWithSRGBRed:0.78 green:0.96 blue:1.00 alpha:(0.65 + 0.35 * crackT)] setStroke];
            [crackCore stroke];
        }
        [NSGraphicsContext restoreGraphicsState];

        // Glowing cyan pressure rim just before shatter
        if (p > 0.24) {
            CGFloat rimT = (p - 0.24) / 0.12;
            [[NSColor colorWithSRGBRed:0.05 green:0.70 blue:0.95 alpha:0.75 * rimT] setStroke];
            [prison setLineWidth:w * 0.024];
            [prison stroke];
        }
        return;
    }

    // 2. Phase 2 (0.36 -> 0.84): White Squircle Shatters into 6 Large Flying Porcelain Chunks
    if (p >= 0.36 && p < 0.84) {
        CGFloat st = (p - 0.36) / 0.48; // 0 -> 1
        CGFloat easeOut = 1.0 - pow(1.0 - st, 3.0);
        CGFloat fade = pow(1.0 - st, 1.35);

        // Initial high-energy impact flash
        if (p < 0.48) {
            CGFloat ft = 1.0 - (p - 0.36) / 0.12;
            CGFloat fr = w * (0.25 + 0.22 * (1.0 - ft));
            NSRect flashRect = NSMakeRect(cx - fr, cy - fr, fr * 2.0, fr * 2.0);
            NSBezierPath *flash = [NSBezierPath bezierPathWithOvalInRect:flashRect];
            [[NSColor colorWithSRGBRed:0.85 green:0.97 blue:1.00 alpha:0.80 * ft] setFill];
            [flash fill];
        }

        // Dual expanding shockwave rings (outer crisp white + inner electric cyan)
        CGFloat outerR = w * (0.18 + 0.38 * easeOut);
        NSBezierPath *outerRing = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - outerR, cy - outerR, outerR * 2.0, outerR * 2.0)];
        [[NSColor colorWithSRGBRed:1.00 green:1.00 blue:1.00 alpha:0.88 * fade] setStroke];
        [outerRing setLineWidth:w * (0.032 * fade + 0.005)];
        [outerRing stroke];

        CGFloat innerR = w * (0.14 + 0.32 * easeOut);
        NSBezierPath *innerRing = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - innerR, cy - innerR, innerR * 2.0, innerR * 2.0)];
        [[NSColor colorWithSRGBRed:0.05 green:0.68 blue:0.94 alpha:0.85 * fade] setStroke];
        [innerRing setLineWidth:w * (0.024 * fade + 0.004)];
        [innerRing stroke];

        // 6 large wedge-clipped chunks of the actual white rounded rectangle flying outward
        const CGFloat edges[7] = {0.0, 1.02, 2.08, 3.12, 4.18, 5.22, M_PI * 2.0};
        for (int i = 0; i < 6; i++) {
            CGFloat a0 = edges[i];
            CGFloat a1 = edges[i + 1];
            CGFloat mid = (a0 + a1) * 0.5;
            CGFloat dist = w * (0.34 * easeOut);
            CGFloat grav = -w * 0.08 * st * st;
            CGFloat rot = st * 1.45 * ((i % 2 == 0) ? 1.0 : -1.0);
            CGFloat cs = 1.0 - 0.18 * st;

            [NSGraphicsContext saveGraphicsState];
            NSAffineTransform *xf = [NSAffineTransform transform];
            [xf translateXBy:(cx + cos(mid) * dist) yBy:(cy + sin(mid) * dist + grav)];
            [xf rotateByRadians:rot];
            [xf scaleBy:cs];
            [xf translateXBy:-cx yBy:-cy];
            [xf concat];

            CGFloat farR = w * 0.90;
            NSBezierPath *wedge = [NSBezierPath bezierPath];
            [wedge moveToPoint:NSMakePoint(cx, cy)];
            [wedge lineToPoint:NSMakePoint(cx + cos(a0) * farR, cy + sin(a0) * farR)];
            [wedge lineToPoint:NSMakePoint(cx + cos(mid) * farR, cy + sin(mid) * farR)];
            [wedge lineToPoint:NSMakePoint(cx + cos(a1) * farR, cy + sin(a1) * farR)];
            [wedge closePath];
            [wedge addClip];

            NSBezierPath *chunkBox = [NSBezierPath bezierPathWithRoundedRect:prisonRect xRadius:radius yRadius:radius];
            [[NSColor colorWithSRGBRed:0.97 green:0.99 blue:1.00 alpha:0.96 * fade] setFill];
            [chunkBox fill];
            [[NSColor colorWithSRGBRed:0.55 green:0.67 blue:0.82 alpha:0.85 * fade] setStroke];
            [chunkBox setLineWidth:w * 0.020];
            [chunkBox stroke];

            // Glowing fractured edges along the split lines
            NSBezierPath *splitEdges = [NSBezierPath bezierPath];
            [splitEdges moveToPoint:NSMakePoint(cx + cos(a0) * w * 0.45, cy + sin(a0) * w * 0.45)];
            [splitEdges lineToPoint:NSMakePoint(cx, cy)];
            [splitEdges lineToPoint:NSMakePoint(cx + cos(a1) * w * 0.45, cy + sin(a1) * w * 0.45)];
            [[NSColor colorWithSRGBRed:0.05 green:0.65 blue:0.91 alpha:0.95 * fade] setStroke];
            [splitEdges setLineWidth:w * 0.018];
            [splitEdges stroke];

            [NSGraphicsContext restoreGraphicsState];
        }
    }

    // 3. Free-form Aether Prism Icon Breakout & Settle (0.36 -> 1.00)
    CGFloat scale = 1.0;
    if (p < 0.66) {
        CGFloat t = (p - 0.36) / 0.30;
        CGFloat ease = 1.0 - pow(1.0 - t, 3.0);
        scale = 0.78 + (1.15 - 0.78) * ease;
    } else if (p < 1.0) {
        CGFloat t = (p - 0.66) / 0.34;
        CGFloat ease = 1.0 - pow(1.0 - t, 2.0);
        scale = 1.15 - 0.15 * ease;
    }

    if (self.freeformImg) {
        CGFloat iw = w * scale;
        CGFloat ih = h * scale;
        NSRect dst = NSMakeRect(cx - iw * 0.5, cy - ih * 0.5, iw, ih);
        [self.freeformImg drawInRect:dst fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
    }

    // 4. Foreground Flying White/Cyan Glass Splinters (0.36 -> 0.84)
    if (p >= 0.36 && p < 0.84) {
        CGFloat st = (p - 0.36) / 0.48;
        CGFloat easeOut = 1.0 - pow(1.0 - st, 3.0);
        CGFloat fade = pow(1.0 - st, 1.25);

        for (int i = 0; i < 12; i++) {
            CGFloat ang = (M_PI * 2.0 / 12.0) * i + 0.15;
            CGFloat dist = w * (0.16 + 0.36 * easeOut * (0.82 + 0.28 * (i % 2)));
            CGFloat sx = cx + cos(ang) * dist;
            CGFloat sy = cy + sin(ang) * dist - w * 0.06 * st * st;
            CGFloat sz = w * 0.062 * (1.0 - 0.32 * st);

            [NSGraphicsContext saveGraphicsState];
            NSAffineTransform *xf = [NSAffineTransform transform];
            [xf translateXBy:sx yBy:sy];
            [xf rotateByRadians:ang + st * 3.1 * ((i % 2 == 0) ? 1.0 : -1.0)];
            [xf concat];

            NSBezierPath *shard = [NSBezierPath bezierPath];
            [shard moveToPoint:NSMakePoint(-sz, -sz * 0.55)];
            [shard lineToPoint:NSMakePoint(sz * 0.95, -sz * 0.15)];
            [shard lineToPoint:NSMakePoint(0.0, sz)];
            [shard closePath];

            [[NSColor colorWithSRGBRed:0.97 green:0.99 blue:1.00 alpha:0.94 * fade] setFill];
            [shard fill];
            [[NSColor colorWithSRGBRed:0.05 green:0.65 blue:0.91 alpha:0.95 * fade] setStroke];
            [shard setLineWidth:1.4];
            [shard stroke];
            [NSGraphicsContext restoreGraphicsState];
        }
    }
}
@end

@interface WKWebView (AetherPresSync)
- (void)_doAfterNextPresentationUpdate:(void (^)(void))block;
@end

enum {
    AetherResizeNone   = 0,
    AetherResizeLeft   = 1 << 0,
    AetherResizeRight  = 1 << 1,
    AetherResizeTop    = 1 << 2,
    AetherResizeBottom = 1 << 3,
};

@interface AetherRightFillView : NSView
@property (nonatomic, copy) NSString *themeMode;
- (void)syncLayerBackgroundColor;
@end

@implementation AetherRightFillView
- (void)syncLayerBackgroundColor {
    if (![self layer]) return;
    BOOL dark = NO;
    if ([self.themeMode isEqualToString:@"dark"]) {
        dark = YES;
    } else if ([self.themeMode isEqualToString:@"light"]) {
        dark = NO;
    } else {
        NSAppearanceName match = [[self effectiveAppearance] bestMatchFromAppearancesWithNames:@[NSAppearanceNameDarkAqua, NSAppearanceNameAqua]];
        dark = [match isEqualToString:NSAppearanceNameDarkAqua];
    }
    NSColor *c = dark
        ? [NSColor colorWithSRGBRed:(15.0/255.0) green:(18.0/255.0) blue:(25.0/255.0) alpha:1.0]
        : [NSColor colorWithSRGBRed:(244.0/255.0) green:(247.0/255.0) blue:(251.0/255.0) alpha:1.0];
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    [[self layer] setBackgroundColor:[c CGColor]];
    [CATransaction commit];
}
- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    [self syncLayerBackgroundColor];
}
- (void)dealloc {
    [_themeMode release];
    [super dealloc];
}
@end

@interface AetherWindow : NSWindow {
    CGRect *_dragRects;
    NSUInteger _dragCount;
    CGRect *_noDragRects;
    NSUInteger _noDragCount;
    BOOL _hasSyncedRegions;
    CGFloat _cachedSidebarWidth;

    // Saved unzoomed frame for smooth lockstep zoom/restore toggle
    NSRect _savedUnzoomedFrame;
    BOOL _hasSavedUnzoomedFrame;
    uint64_t _zoomAnimGen;
    BOOL _isZoomAnimating;

    // Non-blocking async reverse-lockstep interactive edge/corner resize state
    int _activeResizeMask;
    NSPoint _resizeStartMouse;
    NSRect _resizeStartFrame;
    NSRect _pendingResizeFrame;
    BOOL _hasPendingResizeFrame;
    BOOL _resizePaintInFlight;
    NSSize _lastPaintedWebSize;
    uint64_t _resizeStepToken;
    CADisplayLink *_resizeDisplayLink;
    BOOL _resizePrevCoalescing;
    BOOL _resizeHasCoalescingOverride;
}
@property (assign) WKWebView *dragWebView;
@property (assign) AetherRightFillView *rightFillView;
@property (assign) BOOL isActivelyDragging;
- (void)updateDragRegionsFromDictionary:(NSDictionary *)dict;
- (BOOL)isCSSPointInDragRegion:(NSPoint)cssPt;
- (void)performLockstepAnimatedZoomToFrame:(NSRect)targetFrame;
- (void)toggleLockstepZoom;
@end

static CGRect *parseRectArray(id raw, NSUInteger *outCount) {
    *outCount = 0;
    if (![raw isKindOfClass:[NSArray class]]) {
        return NULL;
    }
    NSArray *arr = (NSArray *)raw;
    NSUInteger n = [arr count];
    if (n == 0) {
        return NULL;
    }
    if (n > 2048) {
        n = 2048;
    }
    CGRect *buf = (CGRect *)calloc(n, sizeof(CGRect));
    if (!buf) {
        return NULL;
    }
    NSUInteger k = 0;
    for (NSUInteger i = 0; i < n; i++) {
        id item = arr[i];
        if (![item isKindOfClass:[NSArray class]]) continue;
        NSArray *nums = (NSArray *)item;
        if ([nums count] < 4) continue;
        CGFloat x = [nums[0] doubleValue];
        CGFloat y = [nums[1] doubleValue];
        CGFloat w = [nums[2] doubleValue];
        CGFloat h = [nums[3] doubleValue];
        if (w <= 0.0 || h <= 0.0) continue;
        buf[k++] = CGRectMake(x, y, w, h);
    }
    if (k == 0) {
        free(buf);
        return NULL;
    }
    *outCount = k;
    return buf;
}

@implementation AetherWindow
- (void)dealloc {
    if (_resizeDisplayLink) {
        [_resizeDisplayLink invalidate];
        [_resizeDisplayLink release];
        _resizeDisplayLink = nil;
    }
    if (_dragRects) {
        free(_dragRects);
        _dragRects = NULL;
    }
    if (_noDragRects) {
        free(_noDragRects);
        _noDragRects = NULL;
    }
    [super dealloc];
}

- (void)updateDragRegionsFromDictionary:(NSDictionary *)dict {
    if (![dict isKindOfClass:[NSDictionary class]]) {
        return;
    }
    NSUInteger newDragCount = 0;
    CGRect *newDrag = parseRectArray(dict[@"drag"], &newDragCount);
    NSUInteger newNoDragCount = 0;
    CGRect *newNoDrag = parseRectArray(dict[@"noDrag"], &newNoDragCount);

    if (_dragRects) free(_dragRects);
    if (_noDragRects) free(_noDragRects);
    _dragRects = newDrag;
    _dragCount = newDragCount;
    _noDragRects = newNoDrag;
    _noDragCount = newNoDragCount;
    _hasSyncedRegions = YES;

    id swObj = dict[@"sidebarWidth"];
    if (swObj && [swObj respondsToSelector:@selector(doubleValue)]) {
        CGFloat sw = [swObj doubleValue];
        if (sw < 0.0) sw = 0.0;
        _cachedSidebarWidth = sw;
        if (self.rightFillView && [self contentView] && !_isZoomAnimating && _activeResizeMask == 0 && !_resizePaintInFlight) {
            NSRect b = [[self contentView] bounds];
            if (sw > b.size.width) sw = b.size.width;
            NSRect cur = [self.rightFillView frame];
            NSRect want = NSMakeRect(sw, 0.0, b.size.width - sw, b.size.height);
            if (fabs(cur.origin.x - want.origin.x) > 0.5 || fabs(cur.size.width - want.size.width) > 0.5) {
                [self.rightFillView setFrame:want];
            }
        }
    }
}

- (BOOL)isCSSPointInDragRegion:(NSPoint)cssPt {
    if (!_hasSyncedRegions) {
        return (cssPt.y >= 0.0 && cssPt.y <= 34.0 && cssPt.x > 78.0 && cssPt.x <= 264.0);
    }
    CGPoint pt = CGPointMake(cssPt.x, cssPt.y);
    BOOL inDrag = NO;
    for (NSUInteger i = 0; i < _dragCount; i++) {
        if (CGRectContainsPoint(_dragRects[i], pt)) {
            inDrag = YES;
            break;
        }
    }
    if (!inDrag) {
        return NO;
    }
    for (NSUInteger i = 0; i < _noDragCount; i++) {
        if (CGRectContainsPoint(_noDragRects[i], pt)) {
            return NO;
        }
    }
    return YES;
}

- (NSRect)snapRectToBacking:(NSRect)r {
    CGFloat s = [self backingScaleFactor];
    if (s < 1.0) s = 2.0;
    return NSMakeRect(
        round(r.origin.x * s) / s,
        round(r.origin.y * s) / s,
        round(r.size.width * s) / s,
        round(r.size.height * s) / s
    );
}

- (void)commitLockstepWindowFrame:(NSRect)f {
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    [self setFrame:f display:YES];
    if (self.dragWebView) {
        [self.dragWebView setFrame:NSMakeRect(0.0, 0.0, f.size.width, f.size.height)];
    }
    if (self.rightFillView) {
        CGFloat sw = _cachedSidebarWidth > 0.0 ? _cachedSidebarWidth : 274.0;
        if (sw > f.size.width) sw = f.size.width;
        [self.rightFillView setFrame:NSMakeRect(sw, 0.0, f.size.width - sw, f.size.height)];
    }
    [CATransaction commit];
    _lastPaintedWebSize = f.size;
}

- (void)preLayoutWebViewForTargetSize:(NSSize)sz {
    if (!self.dragWebView || ![self contentView]) return;
    CGFloat curWinH = [[self contentView] bounds].size.height;
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    [self.dragWebView setFrame:NSMakeRect(0.0, curWinH - sz.height, sz.width, sz.height)];
    [CATransaction commit];
}

- (double)currentDisplayFrameInterval {
    NSScreen *scr = [self screen] ?: [NSScreen mainScreen];
    NSInteger maxFPS = 60;
    if (scr && [scr respondsToSelector:@selector(maximumFramesPerSecond)]) {
        maxFPS = [scr maximumFramesPerSecond];
    }
    if (maxFPS < 30) maxFPS = 60;
    if (maxFPS > 480) maxFPS = 480;
    return 1.0 / (double)maxFPS;
}

- (void)performLockstepAnimatedZoomToFrame:(NSRect)targetFrame {
    targetFrame = [self snapRectToBacking:targetFrame];
    NSRect startFrame = [self frame];
    if (fabs(startFrame.origin.x - targetFrame.origin.x) < 1.0 &&
        fabs(startFrame.origin.y - targetFrame.origin.y) < 1.0 &&
        fabs(startFrame.size.width - targetFrame.size.width) < 1.0 &&
        fabs(startFrame.size.height - targetFrame.size.height) < 1.0) {
        return;
    }
    if (!self.dragWebView || ![self.dragWebView respondsToSelector:@selector(_doAfterNextPresentationUpdate:)]) {
        [self setFrame:targetFrame display:YES animate:YES];
        return;
    }

    uint64_t gen = ++_zoomAnimGen;
    if (_resizeDisplayLink) {
        [_resizeDisplayLink invalidate];
        [_resizeDisplayLink release];
        _resizeDisplayLink = nil;
    }
    if (_resizeHasCoalescingOverride) {
        [self enableCursorRects];
        [NSEvent setMouseCoalescingEnabled:_resizePrevCoalescing];
        _resizeHasCoalescingOverride = NO;
    }
    _isZoomAnimating = YES;
    _activeResizeMask = AetherResizeNone;
    _hasPendingResizeFrame = NO;
    [[self contentView] setAutoresizesSubviews:NO];
    [self.dragWebView evaluateJavaScript:@"document.documentElement.dataset.resizing='1';" completionHandler:nil];

    CFAbsoluteTime tStart = CFAbsoluteTimeGetCurrent();
    double duration = (double)[self animationResizeTime:targetFrame];
    if (duration < 0.08) duration = 0.20;
    if (duration > 1.20) duration = 1.20;
    AetherWindow *winRef = self;

    __block void (^runStep)(void) = nil;
    void (^cleanupCanceled)(void) = ^{
        if (winRef->_activeResizeMask == AetherResizeNone) {
            [[winRef contentView] setAutoresizesSubviews:YES];
        }
        if (runStep) {
            [runStep release];
            runStep = nil;
        }
    };
    void (^stepBody)(void) = ^{
        if (winRef->_zoomAnimGen != gen) {
            cleanupCanceled();
            return;
        }
        // Sample at upcoming VSync presentation time (+1 live display frame interval) using Apple's exact
        // NSWindow cosine S-curve: ease(p) = 0.5 * (1 - cos(pi * p)), adapting automatically to 60/75/120/240Hz.
        double frameDt = [winRef currentDisplayFrameInterval];
        double elapsed = (CFAbsoluteTimeGetCurrent() - tStart) + frameDt;
        double p = elapsed / duration;
        if (p >= 1.0) p = 1.0;
        double ease = 0.5 * (1.0 - cos(M_PI * p));
        NSRect stepF = [winRef snapRectToBacking:NSMakeRect(
            startFrame.origin.x + (targetFrame.origin.x - startFrame.origin.x) * ease,
            startFrame.origin.y + (targetFrame.origin.y - startFrame.origin.y) * ease,
            startFrame.size.width + (targetFrame.size.width - startFrame.size.width) * ease,
            startFrame.size.height + (targetFrame.size.height - startFrame.size.height) * ease
        )];

        void (^finishStep)(void) = ^{
            if (winRef->_zoomAnimGen != gen) {
                cleanupCanceled();
                return;
            }
            [winRef commitLockstepWindowFrame:stepF];
            if (p >= 1.0) {
                winRef->_isZoomAnimating = NO;
                [[winRef contentView] setAutoresizesSubviews:YES];
                [winRef.dragWebView evaluateJavaScript:@"delete document.documentElement.dataset.resizing; window.__aetherSyncMacDragRegions && window.__aetherSyncMacDragRegions();" completionHandler:nil];
                if (runStep) {
                    [runStep release];
                    runStep = nil;
                }
            } else if (runStep) {
                runStep();
            }
        };

        if (fabs(stepF.size.width - winRef->_lastPaintedWebSize.width) < 0.5 &&
            fabs(stepF.size.height - winRef->_lastPaintedWebSize.height) < 0.5) {
            dispatch_async(dispatch_get_main_queue(), finishStep);
            return;
        }

        __block BOOL committed = NO;
        void (^onceCommit)(void) = [^{
            if (committed) return;
            committed = YES;
            finishStep();
        } copy];

        [winRef preLayoutWebViewForTargetSize:stepF.size];
        [winRef.dragWebView _doAfterNextPresentationUpdate:onceCommit];
        int64_t watchdogNs = (int64_t)(fmax(28.0, frameDt * 2500.0) * (double)NSEC_PER_MSEC);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, watchdogNs), dispatch_get_main_queue(), onceCommit);
        [onceCommit release];
    };
    runStep = [stepBody copy];
    runStep();
}

- (void)toggleLockstepZoom {
    NSScreen *scr = [self screen] ?: [NSScreen mainScreen];
    if (!scr) return;
    NSRect vis = [scr visibleFrame];
    NSRect cur = [self frame];
    BOOL currentlyZoomed = (fabs(cur.origin.x - vis.origin.x) <= 4.0 &&
                            fabs(cur.origin.y - vis.origin.y) <= 4.0 &&
                            fabs(cur.size.width - vis.size.width) <= 4.0 &&
                            fabs(cur.size.height - vis.size.height) <= 4.0);
    if (currentlyZoomed && _hasSavedUnzoomedFrame) {
        _hasSavedUnzoomedFrame = NO;
        [self performLockstepAnimatedZoomToFrame:_savedUnzoomedFrame];
    } else {
        if (!currentlyZoomed) {
            _savedUnzoomedFrame = cur;
            _hasSavedUnzoomedFrame = YES;
        }
        [self performLockstepAnimatedZoomToFrame:vis];
    }
}

- (void)performNativeDoubleClickAction {
    NSString *action = [[NSUserDefaults standardUserDefaults] stringForKey:@"AppleActionOnDoubleClick"];
    if ([action isEqualToString:@"Minimize"]) {
        [self performMiniaturize:nil];
    } else if ([action isEqualToString:@"None"]) {
        return;
    } else {
        [self toggleLockstepZoom];
    }
}

static NSPoint clampOriginForScreens(NSPoint origin, CGSize winSize, NSPoint cursor) {
    NSArray<NSScreen *> *screens = [NSScreen screens];
    NSScreen *curScreen = nil;
    for (NSScreen *scr in screens) {
        if (NSPointInRect(cursor, [scr frame])) {
            curScreen = scr;
            break;
        }
    }
    if (!curScreen) {
        return origin;
    }
    NSRect curFrame = [curScreen frame];
    NSRect visFrame = [curScreen visibleFrame];

    BOOL hasScreenAbove = NO;
    for (NSScreen *other in screens) {
        if (other == curScreen) continue;
        NSRect of = [other frame];
        if (of.origin.y >= NSMaxY(curFrame) - 2.0 &&
            cursor.x >= NSMinX(of) && cursor.x <= NSMaxX(of)) {
            hasScreenAbove = YES;
            break;
        }
    }
    if (!hasScreenAbove) {
        CGFloat maxOriginY = NSMaxY(visFrame) - winSize.height;
        if (origin.y > maxOriginY) {
            origin.y = maxOriginY;
        }
    }
    CGFloat minOriginY = NSMinY(visFrame) + 28.0 - winSize.height;
    BOOL hasScreenBelow = NO;
    for (NSScreen *other in screens) {
        if (other == curScreen) continue;
        NSRect of = [other frame];
        if (NSMaxY(of) <= NSMinY(curFrame) + 2.0 &&
            cursor.x >= NSMinX(of) && cursor.x <= NSMaxX(of)) {
            hasScreenBelow = YES;
            break;
        }
    }
    if (!hasScreenBelow && origin.y < minOriginY) {
        origin.y = minOriginY;
    }
    return origin;
}

- (void)performZeroDeadZoneLowLatencyDrag {
    NSPoint startMouse = [NSEvent mouseLocation];
    NSRect startFrame = [self frame];
    NSPoint startOrigin = startFrame.origin;
    CGSize winSize = startFrame.size;
    CGFloat scale = [self backingScaleFactor];
    if (scale < 1.0) scale = 2.0;
    __block NSPoint lastOrigin = startOrigin;

    // Disable AppKit's VSync hold-buffer coalescing so the first HID packet wakes us immediately
    // before the upcoming VSync deadline, and freeze WKWebView cursor/tracking IPC during motion.
    BOOL prevCoalescing = [NSEvent isMouseCoalescingEnabled];
    [NSEvent setMouseCoalescingEnabled:NO];
    [self disableCursorRects];
    self.isActivelyDragging = YES;

    @try {
        [self trackEventsMatchingMask:(NSEventMaskLeftMouseDragged | NSEventMaskLeftMouseUp)
                              timeout:NSEventDurationForever
                                 mode:NSEventTrackingRunLoopMode
                              handler:^(NSEvent *ev, BOOL *stop) {
            if (!ev || [ev type] == NSEventTypeLeftMouseUp || ([NSEvent pressedMouseButtons] & 1) == 0) {
                *stop = YES;
                return;
            }
            // Drain any queued high-rate HID drag packets non-blockingly so we jump straight to latest cursor.
            while ([NSApp nextEventMatchingMask:NSEventMaskLeftMouseDragged
                                      untilDate:[NSDate distantPast]
                                         inMode:NSEventTrackingRunLoopMode
                                        dequeue:YES] != nil) {
                if (([NSEvent pressedMouseButtons] & 1) == 0) {
                    *stop = YES;
                    return;
                }
            }
            NSPoint cur = [NSEvent mouseLocation];
            NSPoint nextOrigin = NSMakePoint(
                startOrigin.x + (cur.x - startMouse.x),
                startOrigin.y + (cur.y - startMouse.y)
            );
            nextOrigin = clampOriginForScreens(nextOrigin, winSize, cur);
            // Snap to exact physical Retina pixel grid to eliminate sub-pixel resampling & redundant IPC.
            nextOrigin.x = round(nextOrigin.x * scale) / scale;
            nextOrigin.y = round(nextOrigin.y * scale) / scale;

            if (fabs(nextOrigin.x - lastOrigin.x) >= (0.5 / scale) ||
                fabs(nextOrigin.y - lastOrigin.y) >= (0.5 / scale)) {
                lastOrigin = nextOrigin;
                [CATransaction begin];
                [CATransaction setDisableActions:YES];
                [self setFrameOrigin:nextOrigin];
                [CATransaction commit];
            }
        }];
    } @finally {
        self.isActivelyDragging = NO;
        [self enableCursorRects];
        [NSEvent setMouseCoalescingEnabled:prevCoalescing];
    }
}

- (int)hitResizeMaskAtWindowPoint:(NSPoint)pt {
    NSSize sz = [self frame].size;
    CGFloat edge = 6.0;
    CGFloat corner = 14.0;
    int mask = AetherResizeNone;
    if (pt.x <= edge) {
        mask |= AetherResizeLeft;
        if (pt.y <= corner) mask |= AetherResizeBottom;
        else if (pt.y >= sz.height - corner) mask |= AetherResizeTop;
    } else if (pt.x >= sz.width - edge) {
        mask |= AetherResizeRight;
        if (pt.y <= corner) mask |= AetherResizeBottom;
        else if (pt.y >= sz.height - corner) mask |= AetherResizeTop;
    } else if (pt.y <= edge) {
        mask |= AetherResizeBottom;
        if (pt.x <= corner) mask |= AetherResizeLeft;
        else if (pt.x >= sz.width - corner) mask |= AetherResizeRight;
    } else if (pt.y >= sz.height - edge) {
        mask |= AetherResizeTop;
        if (pt.x <= corner) mask |= AetherResizeLeft;
        else if (pt.x >= sz.width - corner) mask |= AetherResizeRight;
    }
    return mask;
}

- (NSRect)computeResizedFrameForMouse:(NSPoint)curMouse {
    CGFloat dx = curMouse.x - _resizeStartMouse.x;
    CGFloat dy = curMouse.y - _resizeStartMouse.y;
    NSRect f = _resizeStartFrame;
    NSSize minSz = [self minSize];

    if (_activeResizeMask & AetherResizeRight) {
        f.size.width = MAX(minSz.width, _resizeStartFrame.size.width + dx);
    } else if (_activeResizeMask & AetherResizeLeft) {
        CGFloat newW = MAX(minSz.width, _resizeStartFrame.size.width - dx);
        f.origin.x = NSMaxX(_resizeStartFrame) - newW;
        f.size.width = newW;
    }

    if (_activeResizeMask & AetherResizeTop) {
        CGFloat newH = MAX(minSz.height, _resizeStartFrame.size.height + dy);
        NSScreen *scr = [self screen];
        if (scr) {
            CGFloat maxTop = NSMaxY([scr visibleFrame]);
            if (_resizeStartFrame.origin.y + newH > maxTop) {
                newH = MAX(minSz.height, maxTop - _resizeStartFrame.origin.y);
            }
        }
        f.size.height = newH;
    } else if (_activeResizeMask & AetherResizeBottom) {
        CGFloat newH = MAX(minSz.height, _resizeStartFrame.size.height - dy);
        f.origin.y = NSMaxY(_resizeStartFrame) - newH;
        f.size.height = newH;
    }
    return [self snapRectToBacking:f];
}

- (void)teardownInteractiveResizeIfIdle {
    if (_activeResizeMask != AetherResizeNone || _resizePaintInFlight || _hasPendingResizeFrame) {
        return;
    }
    if (_resizeDisplayLink) {
        [_resizeDisplayLink invalidate];
        [_resizeDisplayLink release];
        _resizeDisplayLink = nil;
    }
    if (_resizeHasCoalescingOverride) {
        [self enableCursorRects];
        [NSEvent setMouseCoalescingEnabled:_resizePrevCoalescing];
        _resizeHasCoalescingOverride = NO;
    }
    [[self contentView] setAutoresizesSubviews:YES];
    if (self.dragWebView) {
        [self.dragWebView evaluateJavaScript:@"delete document.documentElement.dataset.resizing; window.__aetherSyncMacDragRegions && window.__aetherSyncMacDragRegions();" completionHandler:nil];
    }
}

- (void)startResizeDisplayLink {
    if (_resizeDisplayLink) {
        return;
    }
    if ([self respondsToSelector:@selector(displayLinkWithTarget:selector:)]) {
        CADisplayLink *dl = [self displayLinkWithTarget:self selector:@selector(onResizeDisplayLink:)];
        if (dl) {
            _resizeDisplayLink = [dl retain];
            [dl addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
        }
    }
}

- (void)onResizeDisplayLink:(CADisplayLink *)sender {
    (void)sender;
    if (_activeResizeMask != AetherResizeNone && ([NSEvent pressedMouseButtons] & 1) == 0) {
        _pendingResizeFrame = [self computeResizedFrameForMouse:[NSEvent mouseLocation]];
        _hasPendingResizeFrame = YES;
        _activeResizeMask = AetherResizeNone;
    }
    if (_resizePaintInFlight) {
        return;
    }
    if (_activeResizeMask != AetherResizeNone) {
        NSRect freshF = [self computeResizedFrameForMouse:[NSEvent mouseLocation]];
        NSRect curWinF = [self frame];
        if (fabs(freshF.size.width - _lastPaintedWebSize.width) >= 0.5 ||
            fabs(freshF.size.height - _lastPaintedWebSize.height) >= 0.5 ||
            fabs(freshF.origin.x - curWinF.origin.x) >= 0.5 ||
            fabs(freshF.origin.y - curWinF.origin.y) >= 0.5) {
            _pendingResizeFrame = freshF;
            _hasPendingResizeFrame = YES;
        }
    }
    if (_hasPendingResizeFrame) {
        [self pumpLockstepInteractiveResize];
    } else if (_activeResizeMask == AetherResizeNone) {
        [self teardownInteractiveResizeIfIdle];
    }
}

- (void)pumpLockstepInteractiveResize {
    if (_resizePaintInFlight || !_hasPendingResizeFrame) {
        return;
    }
    NSRect nextF = _pendingResizeFrame;
    _hasPendingResizeFrame = NO;

    if (!self.dragWebView || ![self.dragWebView respondsToSelector:@selector(_doAfterNextPresentationUpdate:)] ||
        (fabs(nextF.size.width - _lastPaintedWebSize.width) < 0.5 &&
         fabs(nextF.size.height - _lastPaintedWebSize.height) < 0.5)) {
        [self commitLockstepWindowFrame:nextF];
        [self teardownInteractiveResizeIfIdle];
        return;
    }

    _resizePaintInFlight = YES;
    uint64_t tok = ++_resizeStepToken;
    AetherWindow *winRef = self;

    __block BOOL done = NO;
    void (^onReady)(void) = [^{
        if (done || winRef->_resizeStepToken != tok) return;
        done = YES;
        winRef->_resizePaintInFlight = NO;
        [winRef commitLockstepWindowFrame:nextF];
        // CRITICAL: Never start the next preLayoutWebViewForTargetSize: synchronously in the same RunLoop/CATransaction
        // turn as commitLockstepWindowFrame:, otherwise dragWebView.frame.origin.y gets overwritten to (H1 - H2) before
        // WindowServer latches H1, causing bottom-anchored elements (#sidebarNav) to oscillate by +/-dH at VSync!
        if (winRef->_resizeDisplayLink) {
            if (winRef->_activeResizeMask == AetherResizeNone && !winRef->_hasPendingResizeFrame) {
                [winRef teardownInteractiveResizeIfIdle];
            }
        } else if (winRef->_hasPendingResizeFrame) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [winRef pumpLockstepInteractiveResize];
            });
        } else {
            [winRef teardownInteractiveResizeIfIdle];
        }
    } copy];

    [self preLayoutWebViewForTargetSize:nextF.size];
    [self.dragWebView _doAfterNextPresentationUpdate:onReady];
    int64_t watchdogNs = (int64_t)(fmax(28.0, [self currentDisplayFrameInterval] * 2500.0) * (double)NSEC_PER_MSEC);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, watchdogNs), dispatch_get_main_queue(), onReady);
    [onReady release];
}

- (void)sendEvent:(NSEvent *)event {
    if (event && _activeResizeMask != AetherResizeNone) {
        NSEventType et = [event type];
        if (et == NSEventTypeLeftMouseDragged) {
            _pendingResizeFrame = [self computeResizedFrameForMouse:[NSEvent mouseLocation]];
            _hasPendingResizeFrame = YES;
            if (!_resizeDisplayLink) {
                [self pumpLockstepInteractiveResize];
            }
            return;
        }
        if (et == NSEventTypeLeftMouseUp) {
            _pendingResizeFrame = [self computeResizedFrameForMouse:[NSEvent mouseLocation]];
            _hasPendingResizeFrame = YES;
            _activeResizeMask = AetherResizeNone;
            if (!_resizeDisplayLink) {
                [self pumpLockstepInteractiveResize];
            }
            return;
        }
    }

    if (event && [event type] == NSEventTypeLeftMouseDown &&
        (!event.window || event.window == self) &&
        [self attachedSheet] == nil &&
        ([self styleMask] & NSWindowStyleMaskFullScreen) == 0 &&
        self.dragWebView != nil) {
        NSEventModifierFlags mods = [event modifierFlags] & (NSEventModifierFlagCommand | NSEventModifierFlagControl | NSEventModifierFlagOption | NSEventModifierFlagShift);
        if (mods == 0) {
            NSPoint winPt = [event locationInWindow];
            NSView *frameView = [[self contentView] superview];
            NSView *themeHit = frameView ? [frameView hitTest:winPt] : nil;
            BOOL hitNativeControl = (themeHit != nil && [themeHit isKindOfClass:[NSControl class]]);

            int rMask = hitNativeControl ? AetherResizeNone : [self hitResizeMaskAtWindowPoint:winPt];
            if (rMask != AetherResizeNone) {
                if (_resizeDisplayLink) {
                    [_resizeDisplayLink invalidate];
                    [_resizeDisplayLink release];
                    _resizeDisplayLink = nil;
                }
                _zoomAnimGen++;
                _isZoomAnimating = NO;
                _resizeStepToken++;
                _resizePaintInFlight = NO;
                _hasPendingResizeFrame = NO;
                _activeResizeMask = rMask;
                _resizeStartMouse = [NSEvent mouseLocation];
                _resizeStartFrame = [self frame];
                _lastPaintedWebSize = _resizeStartFrame.size;
                _hasSavedUnzoomedFrame = NO;
                if (!_resizeHasCoalescingOverride) {
                    _resizePrevCoalescing = [NSEvent isMouseCoalescingEnabled];
                    [NSEvent setMouseCoalescingEnabled:NO];
                    [self disableCursorRects];
                    _resizeHasCoalescingOverride = YES;
                }
                [[self contentView] setAutoresizesSubviews:NO];
                [self.dragWebView evaluateJavaScript:@"document.documentElement.dataset.resizing='1';" completionHandler:nil];
                [self startResizeDisplayLink];
                return;
            }

            NSPoint vPt = [self.dragWebView convertPoint:winPt fromView:nil];
            CGFloat cssX = vPt.x;
            CGFloat cssY = [self.dragWebView isFlipped] ? vPt.y : (self.dragWebView.bounds.size.height - vPt.y);
            BOOL inTrafficLights = (cssY <= 34.0 && cssX <= 78.0);

            if (!inTrafficLights && !hitNativeControl && [self isCSSPointInDragRegion:NSMakePoint(cssX, cssY)]) {
                _zoomAnimGen++;
                _isZoomAnimating = NO;
                if (![self isKeyWindow]) {
                    [self makeKeyAndOrderFront:nil];
                }
                if ([event clickCount] >= 2 && cssY <= 60.0) {
                    [self performNativeDoubleClickAction];
                    return;
                }
                [self performZeroDeadZoneLowLatencyDrag];
                return;
            }
        }
    }
    [super sendEvent:event];
}
@end

@interface AetherWebView : WKWebView
@end

@implementation AetherWebView
- (NSView *)hitTest:(NSPoint)point {
    NSWindow *w = [self window];
    if ([w isKindOfClass:[AetherWindow class]] && ((AetherWindow *)w).isActivelyDragging) {
        return nil;
    }
    return [super hitTest:point];
}
@end

@interface AetherAppDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate>
@property (strong) AetherWindow *window;
@property (assign) WKWebView *webView;
- (void)replayDockFromMenu:(id)sender;
@end

static void applyFreeformIconAndBreakJail(NSApplication *app);

@implementation AetherAppDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    applyFreeformIconAndBreakJail(NSApp);
}
- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    if (gShouldPlayInitialBreakout) {
        gShouldPlayInitialBreakout = NO;
        [webView evaluateJavaScript:@"window.playBrandBreakout && window.playBrandBreakout();" completionHandler:nil];
    }
    [webView evaluateJavaScript:@"window.__aetherSyncMacDragRegions && window.__aetherSyncMacDragRegions();" completionHandler:nil];
}
- (void)replayDockFromMenu:(id)sender {
    if (gDockBreakoutView) {
        [gDockBreakoutView startBreakoutAnimation];
    }
    if (self.webView) {
        [self.webView evaluateJavaScript:@"window.playBrandBreakout && window.playBrandBreakout();" completionHandler:nil];
    }
}
- (void)userContentController:(WKUserContentController *)userContentController didReceiveScriptMessage:(WKScriptMessage *)message {
    if ([[message name] isEqualToString:@"dragRegions"] && self.window) {
        if ([message.body isKindOfClass:[NSDictionary class]]) {
            [self.window updateDragRegionsFromDictionary:(NSDictionary *)message.body];
        }
        return;
    }
    if ([[message name] isEqualToString:@"replayDock"] && gDockBreakoutView) {
        [gDockBreakoutView startBreakoutAnimation];
        return;
    }
    if ([[message name] isEqualToString:@"setTheme"] && self.window) {
        NSString *mode = [message.body isKindOfClass:[NSString class]] ? (NSString *)message.body : @"";
        dispatch_async(dispatch_get_main_queue(), ^{
            if ([mode isEqualToString:@"dark"]) {
                [self.window setAppearance:[NSAppearance appearanceNamed:NSAppearanceNameDarkAqua]];
            } else if ([mode isEqualToString:@"light"]) {
                [self.window setAppearance:[NSAppearance appearanceNamed:NSAppearanceNameAqua]];
            } else {
                [self.window setAppearance:nil];
            }
            if (self.window.rightFillView) {
                self.window.rightFillView.themeMode = mode;
                [self.window.rightFillView syncLayerBackgroundColor];
            }
        });
    }
}
- (BOOL)windowShouldZoom:(NSWindow *)window toFrame:(NSRect)newFrame {
    if ([window isKindOfClass:[AetherWindow class]]) {
        [(AetherWindow *)window toggleLockstepZoom];
        return NO;
    }
    return YES;
}
- (void)windowWillStartLiveResize:(NSNotification *)notification {
    if (self.webView) {
        [self.webView evaluateJavaScript:@"document.documentElement.dataset.resizing='1';" completionHandler:nil];
    }
}
- (void)windowDidEndLiveResize:(NSNotification *)notification {
    if (self.webView) {
        [self.webView evaluateJavaScript:@"delete document.documentElement.dataset.resizing; window.__aetherSyncMacDragRegions && window.__aetherSyncMacDragRegions();" completionHandler:nil];
    }
}
- (void)webView:(WKWebView *)webView
    runOpenPanelWithParameters:(WKOpenPanelParameters *)parameters
              initiatedByFrame:(WKFrameInfo *)frame
             completionHandler:(void (^)(NSArray<NSURL *> *URLs))completionHandler {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    [panel setCanChooseFiles:YES];
    BOOL canChooseDirs = NO;
    if (parameters && [parameters respondsToSelector:@selector(allowsDirectories)]) {
        canChooseDirs = [parameters allowsDirectories];
    }
    [panel setCanChooseDirectories:canChooseDirs];
    [panel setAllowsMultipleSelection:(parameters ? [parameters allowsMultipleSelection] : NO)];
    [panel setResolvesAliases:YES];
    void (^copiedHandler)(NSArray<NSURL *> *) = [completionHandler copy];
    if (self.window) {
        [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
            if (result == NSModalResponseOK) {
                copiedHandler([panel URLs]);
            } else {
                copiedHandler(nil);
            }
            [copiedHandler release];
        }];
    } else {
        NSModalResponse res = [panel runModal];
        copiedHandler(res == NSModalResponseOK ? [panel URLs] : nil);
        [copiedHandler release];
    }
}
- (void)windowWillClose:(NSNotification *)notification {
    [NSApp terminate:nil];
}
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    return YES;
}
@end

static void setupMenuBar(id delegate) {
    NSMenu *menubar = [[NSMenu alloc] init];
    NSMenuItem *appMenuItem = [[NSMenuItem alloc] init];
    [menubar addItem:appMenuItem];

    NSMenu *appMenu = [[NSMenu alloc] init];
    NSMenuItem *replayItem = [[NSMenuItem alloc] initWithTitle:@"Replay Dock Breakout Animation" action:@selector(replayDockFromMenu:) keyEquivalent:@"R"];
    [replayItem setTarget:delegate];
    [appMenu addItem:replayItem];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItem:[[NSMenuItem alloc] initWithTitle:@"Quit AetherMesh" action:@selector(terminate:) keyEquivalent:@"q"]];
    [appMenuItem setSubmenu:appMenu];

    NSMenuItem *editMenuItem = [[NSMenuItem alloc] init];
    [menubar addItem:editMenuItem];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"Edit"];
    [editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"]];
    [editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"Z"]];
    [editMenu addItem:[NSMenuItem separatorItem]];
    [editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"]];
    [editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"]];
    [editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"]];
    [editMenu addItem:[[NSMenuItem alloc] initWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"]];
    [editMenuItem setSubmenu:editMenu];

    [NSApp setMainMenu:menubar];
}

static void applyFreeformIconAndBreakJail(NSApplication *app) {
    NSBundle *bundle = [NSBundle mainBundle];
    NSString *resPath = [bundle resourcePath];
    NSString *iconPath = [resPath stringByAppendingPathComponent:@"FreeformIcon.png"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:iconPath]) {
        NSString *exeDir = [[[bundle executablePath] stringByDeletingLastPathComponent] stringByDeletingLastPathComponent];
        NSString *fallback = [[exeDir stringByAppendingPathComponent:@"Resources"] stringByAppendingPathComponent:@"FreeformIcon.png"];
        if ([fm fileExistsAtPath:fallback]) {
            iconPath = fallback;
        } else {
            return;
        }
    }

    NSImage *freeformImg = [[NSImage alloc] initWithContentsOfFile:iconPath];
    if (!freeformImg) {
        return;
    }

    // 1. Detect whether Icon Jail is present (macOS 26+ first launch or post-update; legacy macOS < 26 uses frameless AppIcon.icns directly)
    BOOL needsBreakout = NO;
    NSOperatingSystemVersion ver = [[NSProcessInfo processInfo] operatingSystemVersion];
    NSString *bundlePath = [bundle bundlePath];
    if (ver.majorVersion >= 26 && [bundlePath hasSuffix:@".app"]) {
        NSString *customIconFork = [bundlePath stringByAppendingPathComponent:@"Icon\r"];
        BOOL shouldApply = ![fm fileExistsAtPath:customIconFork];
        if (!shouldApply) {
            NSDictionary *forkAttr = [fm attributesOfItemAtPath:customIconFork error:nil];
            NSDictionary *srcAttr = [fm attributesOfItemAtPath:iconPath error:nil];
            NSDate *forkDate = forkAttr[NSFileModificationDate];
            NSDate *srcDate = srcAttr[NSFileModificationDate];
            if (forkDate && srcDate && [srcDate compare:forkDate] == NSOrderedDescending) {
                shouldApply = YES;
            }
        }
        if (shouldApply) {
            needsBreakout = YES;
            [[NSWorkspace sharedWorkspace] setIcon:freeformImg forFile:bundlePath options:0];
        }
    }

    // 2. Attach Dock tile view; animate ONLY when Icon Jail was detected
    NSDockTile *tile = [app dockTile];
    NSSize tileSize = [tile size];
    if (tileSize.width <= 0 || tileSize.height <= 0) {
        tileSize = NSMakeSize(128, 128);
    }
    AetherBreakoutDockView *dockView = [[AetherBreakoutDockView alloc] initWithFrame:NSMakeRect(0, 0, tileSize.width, tileSize.height)];
    dockView.freeformImg = freeformImg;
    dockView.ownerTile = tile;
    gDockBreakoutView = dockView;
    [tile setContentView:dockView];

    if (needsBreakout) {
        gShouldPlayInitialBreakout = YES;
        dockView.progress = 0.0;
        [dockView setNeedsDisplay:YES];
        [tile display];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [dockView startBreakoutAnimation];
            id del = [app delegate];
            if ([del respondsToSelector:@selector(webView)]) {
                WKWebView *wv = [del performSelector:@selector(webView)];
                if (wv && gShouldPlayInitialBreakout) {
                    gShouldPlayInitialBreakout = NO;
                    [wv evaluateJavaScript:@"window.playBrandBreakout && window.playBrandBreakout();" completionHandler:nil];
                }
            }
        });
    } else {
        gShouldPlayInitialBreakout = NO;
        dockView.progress = 1.0;
        [dockView setNeedsDisplay:YES];
        [tile display];
    }
}

static int replayDockBreakoutAnimation(void) {
    if (!gDockBreakoutView) {
        return 0;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [gDockBreakoutView startBreakoutAnimation];
    });
    return 1;
}

static void launchWKWebView(const char *cTitle, const char *cURL) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

        AetherAppDelegate *delegate = [[AetherAppDelegate alloc] init];
        setupMenuBar(delegate);
        [NSApp setDelegate:delegate];

        NSRect frame = NSMakeRect(0, 0, 1180, 760);
        NSUInteger style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable | NSWindowStyleMaskFullSizeContentView;
        AetherWindow *window = [[AetherWindow alloc] initWithContentRect:frame styleMask:style backing:NSBackingStoreBuffered defer:NO];
        [window setTitle:[NSString stringWithUTF8String:cTitle]];
        [window setTitlebarAppearsTransparent:YES];
        [window setTitleVisibility:NSWindowTitleHidden];
        [window setMovableByWindowBackground:NO];
        [window setPreservesContentDuringLiveResize:NO];
        [window setMinSize:NSMakeSize(880, 580)];
        [window center];
        [window setDelegate:delegate];
        delegate.window = window;

        NSRect contentBounds = [[window contentView] bounds];
        NSVisualEffectView *vibrancyView = [[NSVisualEffectView alloc] initWithFrame:contentBounds];
        [vibrancyView setAutoresizingMask:(NSViewWidthSizable | NSViewHeightSizable)];
        [vibrancyView setMaterial:NSVisualEffectMaterialSidebar];
        [vibrancyView setBlendingMode:NSVisualEffectBlendingModeBehindWindow];
        [vibrancyView setState:NSVisualEffectStateFollowsWindowActiveState];

        // Pure CALayer right-pane pre-fill inside vibrancyView (x = 274..width): keeps 0..274 native behind-window
        // frosted glass 100% intact while expanding at 0.000ms in the UI process during rapid right/bottom resize.
        AetherRightFillView *rightFill = [[AetherRightFillView alloc] initWithFrame:NSMakeRect(274.0, 0.0, contentBounds.size.width - 274.0, contentBounds.size.height)];
        [rightFill setAutoresizingMask:(NSViewWidthSizable | NSViewHeightSizable)];
        [rightFill setWantsLayer:YES];
        rightFill.themeMode = @"auto";
        [rightFill syncLayerBackgroundColor];
        [vibrancyView addSubview:rightFill];
        window.rightFillView = rightFill;

        WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
        [[cfg userContentController] addScriptMessageHandler:delegate name:@"replayDock"];
        [[cfg userContentController] addScriptMessageHandler:delegate name:@"setTheme"];
        [[cfg userContentController] addScriptMessageHandler:delegate name:@"dragRegions"];
        NSString *nativeScriptSrc =
            @"document.documentElement.dataset.macosNative='1';"
             "(function(){"
             "  if (window.__aetherMacDragBound) return;"
             "  window.__aetherMacDragBound = true;"
             "  var noDragSel = 'button,a,input,select,textarea,label,summary,[role=\"button\"],[contenteditable=\"true\"],.btn,.icon-btn,.pill-btn,.pill-switch-btn,.nav-btn,.nav-item,.peer-card,.peer-item,.brand-icon-wrap,.chip,.pty-tab,.tab-btn,canvas,.xterm,[data-no-drag=\"1\"]';"
             "  var lastSig = '';"
             "  var rafId = 0;"
             "  function isVisible(el) {"
             "    if (!el || !el.getBoundingClientRect) return false;"
             "    var cs = window.getComputedStyle ? window.getComputedStyle(el) : null;"
             "    if (cs && (cs.display === 'none' || cs.visibility === 'hidden' || cs.pointerEvents === 'none')) return false;"
             "    var r = el.getBoundingClientRect();"
             "    return r.width > 0.5 && r.height > 0.5;"
             "  }"
             "  function intersectsAny(r, list) {"
             "    for (var i = 0; i < list.length; i++) {"
             "      var d = list[i];"
             "      if (r.right > d[0] && r.left < d[0] + d[2] && r.bottom > d[1] && r.top < d[1] + d[3]) return true;"
             "    }"
             "    return false;"
             "  }"
             "  function computeRegions() {"
             "    var vw = window.innerWidth || 0;"
             "    var vh = window.innerHeight || 0;"
             "    if (vw <= 0 || vh <= 0) return { drag: [], noDrag: [] };"
             "    var uu = document.getElementById('uuDesktopOverlay');"
             "    if (uu && !uu.classList.contains('is-hidden')) return { drag: [], noDrag: [], sidebarWidth: 0 };"
             "    var sbEl = document.querySelector('.sidebar');"
             "    var curSw = isVisible(sbEl) ? Math.round(sbEl.getBoundingClientRect().width) : 0;"
             "    if (document.querySelector('.modal-backdrop.open')) return { drag: [], noDrag: [], sidebarWidth: curSw };"
             "    var drag = [];"
             "    var noDrag = [];"
             "    var sidebarWidth = 0;"
             "    var ob = document.getElementById('onboardingLayer');"
             "    if (ob && !ob.classList.contains('is-hidden')) {"
             "      drag.push([0, 0, vw, 44]);"
             "    } else {"
             "      drag.push([0, 0, vw, 34]);"
             "      var topbar = document.querySelector('.topbar');"
             "      if (isVisible(topbar)) {"
             "        var tr = topbar.getBoundingClientRect();"
             "        drag.push([Math.floor(tr.left), Math.floor(tr.top), Math.ceil(tr.width), Math.ceil(tr.height)]);"
             "      }"
             "      var sidebar = document.querySelector('.sidebar');"
             "      if (isVisible(sidebar)) {"
             "        var sr = sidebar.getBoundingClientRect();"
             "        sidebarWidth = Math.round(sr.width);"
             "        drag.push([Math.floor(sr.left), Math.floor(sr.top), Math.ceil(sr.width), Math.ceil(sr.height)]);"
             "      }"
             "    }"
             "    var items = document.querySelectorAll(noDragSel);"
             "    for (var i = 0; i < items.length; i++) {"
             "      var el = items[i];"
             "      if (!isVisible(el)) continue;"
             "      var r = el.getBoundingClientRect();"
             "      if (!intersectsAny(r, drag)) continue;"
             "      noDrag.push([Math.floor(r.left - 1), Math.floor(r.top - 1), Math.ceil(r.width + 2), Math.ceil(r.height + 2)]);"
             "    }"
             "    var peerList = document.getElementById('peerList');"
             "    if (peerList && isVisible(peerList) && peerList.scrollHeight > peerList.clientHeight + 2) {"
             "      var pr = peerList.getBoundingClientRect();"
             "      noDrag.push([Math.floor(pr.right - 14), Math.floor(pr.top), 16, Math.ceil(pr.height)]);"
             "    }"
             "    return { drag: drag, noDrag: noDrag, sidebarWidth: sidebarWidth };"
             "  }"
             "  function syncNow() {"
             "    rafId = 0;"
             "    var mh = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.dragRegions;"
             "    if (!mh) return;"
             "    var payload = computeRegions();"
             "    var sig = JSON.stringify(payload);"
             "    if (sig === lastSig) return;"
             "    lastSig = sig;"
             "    mh.postMessage(payload);"
             "  }"
             "  function scheduleSync() {"
             "    if (rafId) return;"
             "    rafId = window.requestAnimationFrame(syncNow);"
             "  }"
             "  window.__aetherSyncMacDragRegions = function() { lastSig = ''; scheduleSync(); };"
             "  function attachObservers() {"
             "    scheduleSync();"
             "    if (typeof ResizeObserver === 'function') {"
             "      var ro = new ResizeObserver(scheduleSync);"
             "      if (document.documentElement) ro.observe(document.documentElement);"
             "      ['.topbar', '.sidebar', '#peerList'].forEach(function(s){"
             "        var el = document.querySelector(s); if (el) ro.observe(el);"
             "      });"
             "    }"
             "    if (typeof MutationObserver === 'function' && document.body) {"
             "      var mo = new MutationObserver(scheduleSync);"
             "      mo.observe(document.body, { childList: true });"
             "      ['.topbar', '.sidebar'].forEach(function(s){"
             "        var el = document.querySelector(s);"
             "        if (el) mo.observe(el, { childList: true, subtree: true, attributes: true, attributeFilter: ['class', 'style'] });"
             "      });"
             "      document.querySelectorAll('#uuDesktopOverlay, #onboardingLayer, .modal-backdrop').forEach(function(el){"
             "        mo.observe(el, { attributes: true, attributeFilter: ['class', 'style', 'aria-hidden'] });"
             "      });"
             "    }"
             "    var pl = document.getElementById('peerList');"
             "    if (pl) pl.addEventListener('scroll', scheduleSync, { passive: true });"
             "    setTimeout(scheduleSync, 250);"
             "  }"
             "  window.addEventListener('resize', scheduleSync, { passive: true });"
             "  if (document.readyState === 'loading') {"
             "    document.addEventListener('DOMContentLoaded', attachObservers, { once: true });"
             "  } else {"
             "    attachObservers();"
             "  }"
             "  window.addEventListener('load', function(){ lastSig = ''; scheduleSync(); }, { once: true });"
             "})();";
        WKUserScript *nativeTagScript = [[WKUserScript alloc] initWithSource:nativeScriptSrc
                                                               injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                                            forMainFrameOnly:YES];
        [[cfg userContentController] addUserScript:nativeTagScript];

        AetherWebView *webview = [[AetherWebView alloc] initWithFrame:[vibrancyView bounds] configuration:cfg];
        [webview setAutoresizingMask:(NSViewWidthSizable | NSViewHeightSizable)];
        if ([webview respondsToSelector:@selector(setClipsToBounds:)]) {
            [webview setClipsToBounds:NO];
        }
        [webview setValue:@NO forKey:@"drawsBackground"];
        [webview setNavigationDelegate:delegate];
        [webview setUIDelegate:delegate];
        delegate.webView = webview;
        window.dragWebView = webview;

        [vibrancyView addSubview:webview];
        [window setContentView:vibrancyView];

        NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:cURL]];
        [webview loadRequest:[NSURLRequest requestWithURL:url]];

        [window makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
        [NSApp run];
    }
}
*/
import "C"
import (
	"runtime"
	"unsafe"
)

func init() {
	runtime.LockOSThread()
}

func runNativeWindow(title, url string) error {
	cTitle := C.CString(title)
	cURL := C.CString(url)
	defer C.free(unsafe.Pointer(cTitle))
	defer C.free(unsafe.Pointer(cURL))
	C.launchWKWebView(cTitle, cURL)
	return nil
}

func replayDockAnimation() bool {
	return C.replayDockBreakoutAnimation() != 0
}
