/* Native macOS AppKit UI bridge for wc-neo-testrunner.
 *
 * Line protocol over stdin/stdout:
 *   stdin  <- "ASK <remaining> <title>"
 *   stdout -> "START" | "CANCEL"
 *   stdin  <- "STATE <remaining> <total> <passed> <failed> <paused> <label>"
 *   stdin  <- "PAUSED <remaining> <total> <passed> <failed> <label>"
 *   stdin  <- "DONE"
 *   stdout -> "PAUSE" | "RESUME" | "STOP"
 *
 * Cross-compiled on Linux for aarch64-apple-darwin with -framework Cocoa.
 */
#import <Cocoa/Cocoa.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NEO_UI_MAX_LINE_LEN 65536U

static FILE *g_in = NULL;
static FILE *g_out = NULL;

static void send_cmd(const char *cmd) {
    FILE *out = g_out ? g_out : stdout;
    fprintf(out, "%s\n", cmd);
    fflush(out);
}

static void post_macos_notification(NSString *title, NSString *body) {
    NSTask *task = [[NSTask alloc] init];
    task.launchPath = @"/usr/bin/osascript";
    NSString *safeTitle = title ? title : @"";
    NSString *safeBody = body ? body : @"";
    NSString *script =
        @"on run argv\n"
         "display notification (item 1 of argv) with title (item 2 of argv) sound name \"Glass\"\n"
         "end run";
    task.arguments = @[
        @"-e",
        script,
        safeBody,
        safeTitle,
    ];
    /* Isolate osascript from the stdin/stdout protocol pipes and control FIFOs. */
    NSFileHandle *nullHandle = [NSFileHandle fileHandleWithNullDevice];
    task.standardInput = nullHandle;
    task.standardOutput = nullHandle;
    task.standardError = nullHandle;
    @try {
        [task launch];
    } @catch (NSException *ex) {
        (void)ex;
    }
}

@interface RunnerUIController : NSObject <NSApplicationDelegate, NSWindowDelegate>
@property (strong) NSWindow *window;
@property (strong) NSTextField *titleLabel;
@property (strong) NSTextField *remainingLabel;
@property (strong) NSTextField *currentLabel;
@property (strong) NSTextField *countsLabel;
@property (strong) NSProgressIndicator *progressBar;
@property (strong) NSButton *pauseResumeBtn;
@property (strong) NSButton *stopBtn;
@property (assign) BOOL isPaused;
@property (assign) BOOL pausePending;
@property (assign) BOOL suiteDone;
@end

@implementation RunnerUIController

- (void)buildWindowWithTitle:(NSString *)title total:(NSInteger)total {
    NSRect frame = NSMakeRect(0, 0, 480, 210);
    self.window = [[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    [self.window setTitle:@"Waycompose Neo Test Runner"];
    [self.window setLevel:NSFloatingWindowLevel];
    [self.window setDelegate:self];
    [self.window center];

    NSView *content = self.window.contentView;

    self.titleLabel = [NSTextField labelWithString:title];
    self.titleLabel.frame = NSMakeRect(20, 166, 440, 24);
    self.titleLabel.font = [NSFont boldSystemFontOfSize:15];
    [content addSubview:self.titleLabel];

    self.remainingLabel = [NSTextField labelWithString:
        [NSString stringWithFormat:@"Remaining: %ld of %ld tests", (long)total, (long)total]];
    self.remainingLabel.frame = NSMakeRect(20, 136, 440, 22);
    self.remainingLabel.font = [NSFont systemFontOfSize:14 weight:NSFontWeightMedium];
    [content addSubview:self.remainingLabel];

    self.currentLabel = [NSTextField labelWithString:@"Preparing..."];
    self.currentLabel.frame = NSMakeRect(20, 110, 440, 20);
    self.currentLabel.font = [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular];
    self.currentLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [content addSubview:self.currentLabel];

    self.progressBar = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(20, 82, 440, 20)];
    self.progressBar.indeterminate = NO;
    self.progressBar.minValue = 0;
    self.progressBar.maxValue = (total > 0) ? (double)total : 1.0;
    self.progressBar.doubleValue = 0;
    [content addSubview:self.progressBar];

    self.countsLabel = [NSTextField labelWithString:@"Passed: 0   Failed: 0   (Results synced immediately to disk)"];
    self.countsLabel.frame = NSMakeRect(20, 56, 440, 18);
    self.countsLabel.font = [NSFont systemFontOfSize:11];
    self.countsLabel.textColor = [NSColor secondaryLabelColor];
    [content addSubview:self.countsLabel];

    self.pauseResumeBtn = [NSButton buttonWithTitle:@"Pause After Current Test"
                                             target:self
                                             action:@selector(onPauseResume:)];
    self.pauseResumeBtn.frame = NSMakeRect(20, 16, 220, 32);
    [content addSubview:self.pauseResumeBtn];

    self.stopBtn = [NSButton buttonWithTitle:@"Stop After Current Test"
                                      target:self
                                      action:@selector(onStop:)];
    self.stopBtn.frame = NSMakeRect(260, 16, 200, 32);
    [content addSubview:self.stopBtn];

    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)onPauseResume:(id)sender {
    (void)sender;
    if (self.suiteDone) {
        [NSApp terminate:nil];
        return;
    }
    if (self.isPaused) {
        self.isPaused = NO;
        self.pausePending = NO;
        self.pauseResumeBtn.title = @"Pause After Current Test";
        self.pauseResumeBtn.enabled = YES;
        send_cmd("RESUME");
    } else if (!self.pausePending) {
        self.pausePending = YES;
        self.pauseResumeBtn.title = @"Pausing After Current Test...";
        self.pauseResumeBtn.enabled = NO;
        send_cmd("PAUSE");
    }
}

- (void)onStop:(id)sender {
    (void)sender;
    if (self.suiteDone) {
        [NSApp terminate:nil];
        return;
    }
    self.stopBtn.title = @"Stopping...";
    self.stopBtn.enabled = NO;
    send_cmd("STOP");
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    (void)sender;
    if (!self.suiteDone) {
        send_cmd("STOP");
    }
    return YES;
}

- (void)handleLine:(NSString *)line {
    if ([line hasPrefix:@"ASK "]) {
        NSString *rest = [line substringFromIndex:4];
        NSRange sp = [rest rangeOfString:@" "];
        NSInteger count = (sp.location != NSNotFound)
            ? [[rest substringToIndex:sp.location] integerValue]
            : [rest integerValue];
        if (count < 0) count = 0;
        NSString *title = (sp.location != NSNotFound)
            ? [rest substringFromIndex:sp.location + 1]
            : @"Waycompose Neo Test Suite";

        post_macos_notification(
            @"Waycompose Neo Tests Ready",
            [NSString stringWithFormat:@"%ld hardware tests ready. Approve dialog to begin.", (long)count]);

        [NSApp activateIgnoringOtherApps:YES];
        NSAlert *alert = [[NSAlert alloc] init];
        alert.alertStyle = NSAlertStyleWarning;
        alert.messageText = [NSString stringWithFormat:@"Start %@?", title];
        alert.informativeText = [NSString stringWithFormat:
            @"%ld hardware tests are queued on this Mac (including Hypervisor.framework tests).\n\n"
            @"Because HVF tests previously triggered a macOS kernel panic, please save open work before starting. "
            @"Each test result is written immediately with F_FULLFSYNC, and you can pause cleanly after the current test at any time.",
            (long)count];
        [alert addButtonWithTitle:@"Start Tests"];
        [alert addButtonWithTitle:@"Cancel"];

        NSModalResponse resp = [alert runModal];
        if (resp == NSAlertFirstButtonReturn) {
            [self buildWindowWithTitle:title total:count];
            send_cmd("START");
        } else {
            send_cmd("CANCEL");
            [NSApp terminate:nil];
        }
        return;
    }

    if ([line hasPrefix:@"STATE "] || [line hasPrefix:@"PAUSED "]) {
        BOOL pausedEvent = [line hasPrefix:@"PAUSED "];
        NSArray<NSString *> *parts = [line componentsSeparatedByString:@" "];
        if (parts.count >= 6) {
            NSInteger remaining = [parts[1] integerValue];
            NSInteger total = [parts[2] integerValue];
            NSInteger passed = [parts[3] integerValue];
            NSInteger failed = [parts[4] integerValue];
            if (remaining < 0) remaining = 0;
            if (total < 0) total = 0;
            if (passed < 0) passed = 0;
            if (failed < 0) failed = 0;
            if (remaining > total) remaining = total;
            NSUInteger labelIdx = pausedEvent ? 5 : 6;
            NSString *label = (parts.count > labelIdx)
                ? [[parts subarrayWithRange:NSMakeRange(labelIdx, parts.count - labelIdx)] componentsJoinedByString:@" "]
                : @"";

            NSInteger done = total - remaining;
            if (done < 0) done = 0;
            if (done > total) done = total;
            self.progressBar.maxValue = (total > 0) ? (double)total : 1.0;
            self.progressBar.doubleValue = (double)done;

            if (pausedEvent) {
                self.isPaused = YES;
                self.pausePending = NO;
                self.remainingLabel.stringValue = [NSString stringWithFormat:
                    @"PAUSED — Remaining: %ld of %ld tests", (long)remaining, (long)total];
                self.currentLabel.stringValue = [NSString stringWithFormat:@"Paused after: %@", label];
                self.pauseResumeBtn.title = @"Resume Tests";
                self.pauseResumeBtn.enabled = YES;
            } else {
                self.remainingLabel.stringValue = [NSString stringWithFormat:
                    @"Remaining: %ld of %ld tests", (long)remaining, (long)total];
                self.currentLabel.stringValue = [NSString stringWithFormat:@"Current: %@", label];
                if (!self.pausePending && !self.isPaused) {
                    self.pauseResumeBtn.title = @"Pause After Current Test";
                    self.pauseResumeBtn.enabled = YES;
                }
            }
            self.countsLabel.stringValue = [NSString stringWithFormat:
                @"Passed: %ld   Failed: %ld   (Synced immediately to disk)",
                (long)passed, (long)failed];
        }
        return;
    }

    if ([line hasPrefix:@"DONE"]) {
        self.suiteDone = YES;
        self.remainingLabel.stringValue = @"Suite finished (all results synced to disk)";
        self.pauseResumeBtn.title = @"Close";
        self.pauseResumeBtn.enabled = YES;
        self.stopBtn.enabled = NO;
        post_macos_notification(@"Waycompose Neo Tests Finished", self.countsLabel.stringValue);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [NSApp terminate:nil];
        });
    }
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        FILE *in_fp = g_in ? g_in : stdin;
        char *buf = NULL;
        size_t cap = 0;
        ssize_t nread;
        while ((nread = getline(&buf, &cap, in_fp)) >= 0) {
            size_t len = (size_t)nread;
            while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
                len--;
            }
            if (len > NEO_UI_MAX_LINE_LEN) {
                continue;
            }
            /* Reject embedded NUL bytes; decode UTF-8 with Latin-1 fallback so
             * non-UTF-8 test labels do not silently drop status updates. */
            if (memchr(buf, '\0', len) != NULL) {
                continue;
            }
            NSString *line = [[NSString alloc] initWithBytes:buf
                                                      length:len
                                                    encoding:NSUTF8StringEncoding];
            if (line == nil) {
                line = [[NSString alloc] initWithBytes:buf
                                                length:len
                                              encoding:NSISOLatin1StringEncoding];
            }
            if (line != nil) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [self handleLine:line];
                });
            }
        }
        free(buf);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.suiteDone) {
                [NSApp terminate:nil];
            }
        });
    });
}

@end

int main(int argc, const char *argv[]) {
    signal(SIGPIPE, SIG_IGN);
    const char *in_fifo = NULL;
    const char *out_fifo = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--in-fifo") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "neo-testrunner-ui: --in-fifo requires a path\n");
                return 2;
            }
            in_fifo = argv[++i];
        } else if (strcmp(argv[i], "--out-fifo") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "neo-testrunner-ui: --out-fifo requires a path\n");
                return 2;
            }
            out_fifo = argv[++i];
        } else {
            fprintf(stderr, "neo-testrunner-ui: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }
    if ((in_fifo != NULL) != (out_fifo != NULL)) {
        fprintf(stderr, "neo-testrunner-ui: --in-fifo and --out-fifo must both be specified\n");
        return 2;
    }
    if (in_fifo && out_fifo) {
        /* Open in matching order with runner: runner opens out_fifo for read
         * first, then in_fifo for write; UI opens out_fifo for write, then in_fifo for read. */
        g_out = fopen(out_fifo, "w");
        g_in = fopen(in_fifo, "r");
        if (!g_out || !g_in) {
            if (g_in) { fclose(g_in); g_in = NULL; }
            if (g_out) { fclose(g_out); g_out = NULL; }
            fprintf(stderr, "neo-testrunner-ui: failed to open control FIFOs\n");
            return 1;
        }
        (void)fcntl(fileno(g_out), F_SETFD, FD_CLOEXEC);
        (void)fcntl(fileno(g_in), F_SETFD, FD_CLOEXEC);
    }
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        RunnerUIController *ctrl = [[RunnerUIController alloc] init];
        app.delegate = ctrl;
        [app run];
    }
    if (g_in) fclose(g_in);
    if (g_out) fclose(g_out);
    return 0;
}
