//go:build darwin

package main

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa -framework WebKit

#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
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

@interface AetherWebView : WKWebView
@property (strong) NSEvent *lastMouseDownEvent;
@end

@implementation AetherWebView
- (void)mouseDown:(NSEvent *)event {
    self.lastMouseDownEvent = event;
    NSPoint loc = [self convertPoint:[event locationInWindow] fromView:nil];
    CGFloat topDist = self.bounds.size.height - loc.y;
    // Direct native drag & double-click zoom on the top-left sidebar titlebar strip
    // (to the right of the traffic lights, above the brand header where no controls live).
    if (topDist >= 0 && topDist <= 34.0 && loc.x >= 76.0 && loc.x <= 264.0) {
        if ([event clickCount] >= 2) {
            [self.window performZoom:nil];
            return;
        }
        [self.window performWindowDragWithEvent:event];
        return;
    }
    [super mouseDown:event];
}
@end

@interface AetherAppDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler, WKNavigationDelegate>
@property (strong) NSWindow *window;
@property (assign) AetherWebView *webView;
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
    if ([[message name] isEqualToString:@"windowDrag"] && self.window) {
        NSEvent *ev = [NSApp currentEvent];
        if (!ev || (ev.type != NSEventTypeLeftMouseDown && ev.type != NSEventTypeLeftMouseDragged)) {
            NSEvent *cached = self.webView ? self.webView.lastMouseDownEvent : nil;
            if (cached && ([NSEvent pressedMouseButtons] & 1) != 0) {
                ev = cached;
            }
        }
        if (ev) {
            [self.window performWindowDragWithEvent:ev];
        }
        return;
    }
    if ([[message name] isEqualToString:@"windowZoom"] && self.window) {
        [self.window performZoom:nil];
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
        });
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
        NSWindow *window = [[NSWindow alloc] initWithContentRect:frame styleMask:style backing:NSBackingStoreBuffered defer:NO];
        [window setTitle:[NSString stringWithUTF8String:cTitle]];
        [window setTitlebarAppearsTransparent:YES];
        [window setTitleVisibility:NSWindowTitleHidden];
        [window setMovableByWindowBackground:YES];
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

        WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
        [[cfg userContentController] addScriptMessageHandler:delegate name:@"replayDock"];
        [[cfg userContentController] addScriptMessageHandler:delegate name:@"setTheme"];
        [[cfg userContentController] addScriptMessageHandler:delegate name:@"windowDrag"];
        [[cfg userContentController] addScriptMessageHandler:delegate name:@"windowZoom"];
        NSString *nativeScriptSrc =
            @"document.documentElement.dataset.macosNative='1';"
             "(function(){"
             "  if (window.__aetherMacDragBound) return;"
             "  window.__aetherMacDragBound = true;"
             "  var noDragSel = 'button,a,input,select,textarea,label,summary,[role=\"button\"],[contenteditable=\"true\"],.btn,.icon-btn,.pill-btn,.pill-switch-btn,.nav-btn,.nav-item,.peer-list,.peer-item,.peer-card,.brand-icon-wrap,.chip,.pty-tab,.tab-btn,canvas,.xterm';"
             "  document.addEventListener('mousedown', function(e) {"
             "    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;"
             "    var t = e.target;"
             "    if (!t || !t.closest) return;"
             "    if (t.closest(noDragSel)) return;"
             "    var inDragRegion = (e.clientY <= 52) || Boolean(t.closest('.topbar, .brand, .sec-title, .sidebar'));"
             "    if (!inDragRegion) return;"
             "    if (e.detail === 2) {"
             "      e.preventDefault();"
             "      window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.windowZoom && window.webkit.messageHandlers.windowZoom.postMessage(1);"
             "      return;"
             "    }"
             "    if (e.detail === 1) {"
             "      e.preventDefault();"
             "      window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.windowDrag && window.webkit.messageHandlers.windowDrag.postMessage(1);"
             "    }"
             "  }, true);"
             "})();";
        WKUserScript *nativeTagScript = [[WKUserScript alloc] initWithSource:nativeScriptSrc
                                                               injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                                            forMainFrameOnly:YES];
        [[cfg userContentController] addUserScript:nativeTagScript];

        AetherWebView *webview = [[AetherWebView alloc] initWithFrame:[vibrancyView bounds] configuration:cfg];
        [webview setAutoresizingMask:(NSViewWidthSizable | NSViewHeightSizable)];
        [webview setValue:@NO forKey:@"drawsBackground"];
        [webview setNavigationDelegate:delegate];
        delegate.webView = webview;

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
