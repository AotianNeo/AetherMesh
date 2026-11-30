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

@implementation AetherBreakoutDockView
- (BOOL)isOpaque {
    return NO;
}

- (void)onBreakoutTick:(NSTimer *)timer {
    self.progress += (1.0 / 60.0); // ~2.0s smooth 30fps sequence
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

    // 1. Squircle Prison Cage (Phase 1: intact + cracking)
    if (p < 0.30) {
        CGFloat inset = w * 0.13;
        NSRect prisonRect = NSMakeRect(inset, inset, w - 2 * inset, h - 2 * inset);
        NSBezierPath *prison = [NSBezierPath bezierPathWithRoundedRect:prisonRect xRadius:w * 0.18 yRadius:h * 0.18];
        [[NSColor colorWithSRGBRed:0.95 green:0.97 blue:1.00 alpha:0.96] setFill];
        [prison fill];
        [[NSColor colorWithSRGBRed:0.58 green:0.70 blue:0.86 alpha:0.75] setStroke];
        [prison setLineWidth:2.0];
        [prison stroke];

        // Glowing cyan fracture lines growing from center
        if (p > 0.08) {
            CGFloat crackT = (p - 0.08) / 0.22;
            [[NSColor colorWithSRGBRed:0.02 green:0.52 blue:0.82 alpha:(0.5 + 0.5 * crackT)] setStroke];
            NSBezierPath *cracks = [NSBezierPath bezierPath];
            [cracks setLineWidth:1.8];
            const CGFloat angles[6] = {0.35, 1.25, 2.25, 3.35, 4.35, 5.45};
            for (int i = 0; i < 6; i++) {
                CGFloat r = (w * 0.34) * crackT;
                [cracks moveToPoint:NSMakePoint(cx, cy)];
                [cracks lineToPoint:NSMakePoint(cx + cos(angles[i]) * r * 0.55, cy + sin(angles[i]) * r * 0.55)];
                [cracks lineToPoint:NSMakePoint(cx + cos(angles[i] + 0.14) * r, cy + sin(angles[i] + 0.14) * r)];
            }
            [cracks stroke];
        }
    }

    // 2. Shattering Prison Shards + Photonic Shockwave (Phase 2: 0.30 -> 0.72)
    if (p >= 0.30 && p < 0.75) {
        CGFloat st = (p - 0.30) / 0.45; // 0 -> 1
        CGFloat easeOut = 1.0 - pow(1.0 - st, 3.0);
        CGFloat fade = 1.0 - st;

        // Expanding cyan shockwave ring
        CGFloat ringR = w * (0.20 + 0.34 * easeOut);
        NSRect ringRect = NSMakeRect(cx - ringR, cy - ringR, ringR * 2.0, ringR * 2.0);
        NSBezierPath *ring = [NSBezierPath bezierPathWithOvalInRect:ringRect];
        [[NSColor colorWithSRGBRed:0.05 green:0.65 blue:0.91 alpha:0.80 * fade] setStroke];
        [ring setLineWidth:3.5 * fade + 0.5];
        [ring stroke];

        // 8 flying glass shards
        for (int i = 0; i < 8; i++) {
            CGFloat ang = (M_PI * 2.0 / 8.0) * i + 0.2;
            CGFloat dist = w * (0.20 + 0.30 * easeOut);
            CGFloat sx = cx + cos(ang) * dist;
            CGFloat sy = cy + sin(ang) * dist;
            CGFloat sz = w * 0.085 * (1.0 - 0.35 * st);

            [NSGraphicsContext saveGraphicsState];
            NSAffineTransform *xf = [NSAffineTransform transform];
            [xf translateXBy:sx yBy:sy];
            [xf rotateByRadians:ang + st * 2.6 * ((i % 2 == 0) ? 1.0 : -1.0)];
            [xf concat];

            NSBezierPath *shard = [NSBezierPath bezierPath];
            [shard moveToPoint:NSMakePoint(-sz, -sz * 0.6)];
            [shard lineToPoint:NSMakePoint(sz * 0.9, -sz * 0.2)];
            [shard lineToPoint:NSMakePoint(0, sz)];
            [shard closePath];

            [[NSColor colorWithSRGBRed:0.92 green:0.96 blue:1.00 alpha:0.92 * fade] setFill];
            [shard fill];
            [[NSColor colorWithSRGBRed:0.05 green:0.65 blue:0.91 alpha:0.95 * fade] setStroke];
            [shard setLineWidth:1.2];
            [shard stroke];
            [NSGraphicsContext restoreGraphicsState];
        }
    }

    // 3. Free-form Aether Prism Icon Scale & Micro-Shake
    CGFloat scale = 1.0;
    CGFloat shakeX = 0.0;
    CGFloat shakeY = 0.0;
    if (p < 0.30) {
        scale = 0.64;
        CGFloat amp = w * 0.025 * (p / 0.30);
        shakeX = sin(p * 110.0) * amp;
        shakeY = cos(p * 95.0) * amp * 0.6;
    } else if (p < 0.68) {
        CGFloat t = (p - 0.30) / 0.38;
        CGFloat ease = 1.0 - pow(1.0 - t, 3.0);
        scale = 0.64 + (1.12 - 0.64) * ease;
    } else if (p < 1.0) {
        CGFloat t = (p - 0.68) / 0.32;
        CGFloat ease = 1.0 - pow(1.0 - t, 2.0);
        scale = 1.12 - 0.12 * ease;
    }

    if (self.freeformImg) {
        CGFloat iw = w * scale;
        CGFloat ih = h * scale;
        NSRect dst = NSMakeRect(cx - iw * 0.5 + shakeX, cy - ih * 0.5 + shakeY, iw, ih);
        [self.freeformImg drawInRect:dst fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
    }
}
@end

@interface AetherAppDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler>
@property (strong) NSWindow *window;
- (void)replayDockFromMenu:(id)sender;
@end

static void applyFreeformIconAndBreakJail(NSApplication *app);

@implementation AetherAppDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    applyFreeformIconAndBreakJail(NSApp);
}
- (void)replayDockFromMenu:(id)sender {
    if (gDockBreakoutView) {
        [gDockBreakoutView startBreakoutAnimation];
    }
}
- (void)userContentController:(WKUserContentController *)userContentController didReceiveScriptMessage:(WKScriptMessage *)message {
    if ([[message name] isEqualToString:@"replayDock"] && gDockBreakoutView) {
        [gDockBreakoutView startBreakoutAnimation];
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

    // 1. Live Dock Jail Break + Launch Breakout Animation
    NSDockTile *tile = [app dockTile];
    NSSize tileSize = [tile size];
    if (tileSize.width <= 0 || tileSize.height <= 0) {
        tileSize = NSMakeSize(128, 128);
    }
    AetherBreakoutDockView *dockView = [[AetherBreakoutDockView alloc] initWithFrame:NSMakeRect(0, 0, tileSize.width, tileSize.height)];
    dockView.freeformImg = freeformImg;
    dockView.ownerTile = tile;
    dockView.progress = 0.0;
    gDockBreakoutView = dockView;
    [tile setContentView:dockView];
    [dockView setNeedsDisplay:YES];
    [tile display];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [dockView startBreakoutAnimation];
    });

    // 2. Finder & Static Dock Jail Break on macOS 26+ (Tahoe and newer)
    NSOperatingSystemVersion ver = [[NSProcessInfo processInfo] operatingSystemVersion];
    if (ver.majorVersion >= 26) {
        NSString *bundlePath = [bundle bundlePath];
        if ([bundlePath hasSuffix:@".app"]) {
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
                [[NSWorkspace sharedWorkspace] setIcon:freeformImg forFile:bundlePath options:0];
            }
        }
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

        NSRect frame = NSMakeRect(0, 0, 1140, 740);
        NSUInteger style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
        NSWindow *window = [[NSWindow alloc] initWithContentRect:frame styleMask:style backing:NSBackingStoreBuffered defer:NO];
        [window setTitle:[NSString stringWithUTF8String:cTitle]];
        [window setAppearance:[NSAppearance appearanceNamed:NSAppearanceNameAqua]];
        [window setBackgroundColor:[NSColor colorWithSRGBRed:0.961 green:0.969 blue:0.980 alpha:1.0]];
        [window setMinSize:NSMakeSize(840, 560)];
        [window center];
        [window setDelegate:delegate];
        delegate.window = window;

        WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
        [[cfg userContentController] addScriptMessageHandler:delegate name:@"replayDock"];
        WKWebView *webview = [[WKWebView alloc] initWithFrame:[[window contentView] bounds] configuration:cfg];
        [webview setAutoresizingMask:(NSViewWidthSizable | NSViewHeightSizable)];
        [webview setValue:@NO forKey:@"drawsBackground"];

        NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:cURL]];
        [webview loadRequest:[NSURLRequest requestWithURL:url]];

        [window setContentView:webview];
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
