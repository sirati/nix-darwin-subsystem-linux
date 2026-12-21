// Unmodified KWin 6 JavaScript bridge plugin (`waycompose-window-bridge`).
//
// 100% signal-driven (0 timers). Watches Wayland proxy windows belonging to
// native macOS applications (`macos-<sanitized_bundle_id>` or legacy
// `macos.<bundle_id>`) and forwards client_rect (derived from KWin 6
// `clientSize` / `bufferGeometry`), focus, minimize, workspace/overview
// visibility, and close events over D-Bus to `org.waycompose.MacWindowBridge`
// via 7-arg `WindowGeometry` (within KWin 6's 9-QJSValue `callDBus` limit),
// while exposing `ActivateWindow` via an event-driven async D-Bus waiter.

(function () {
    "use strict";

    var DBUS_SERVICE = "org.waycompose.MacWindowBridge";
    var DBUS_PATH = "/org/waycompose/MacWindowBridge";
    var DBUS_INTERFACE = "org.waycompose.MacWindowBridge";
    var PROXY_PREFIXES = ["macos-", "macos."];

    var trackedWindows = {}; // key -> { win: KWinWindow, appId: string }
    var activateWaiterArmed = false;

    function normalizeProxyId(id) {
        if (typeof id !== "string") {
            return "";
        }
        if (id.indexOf("macos.") === 0) {
            return "macos-" + id.slice("macos.".length);
        }
        return id;
    }

    function resolveProxyAppId(win) {
        if (!win) {
            return null;
        }
        var candidates = [];
        if (typeof win.desktopFileName === "string" && win.desktopFileName.length > 0) {
            candidates.push(win.desktopFileName);
        }
        if (typeof win.resourceClass === "string" && win.resourceClass.length > 0) {
            candidates.push(win.resourceClass);
        }
        if (typeof win.resourceName === "string" && win.resourceName.length > 0) {
            candidates.push(win.resourceName);
        }
        for (var i = 0; i < candidates.length; i++) {
            var id = candidates[i];
            for (var p = 0; p < PROXY_PREFIXES.length; p++) {
                if (id.indexOf(PROXY_PREFIXES[p]) === 0) {
                    return id;
                }
            }
        }
        return null;
    }

    function isOnCurrentWorkspace(win) {
        if (!win) {
            return false;
        }
        if (win.onAllDesktops) {
            return true;
        }
        var cur = workspace.currentDesktop;
        if (Array.isArray(win.desktops)) {
            if (win.desktops.length === 0) {
                return true;
            }
            for (var i = 0; i < win.desktops.length; i++) {
                if (win.desktops[i] === cur) {
                    return true;
                }
            }
            return false;
        }
        if (typeof win.desktop !== "undefined" && typeof cur !== "undefined") {
            return win.desktop === cur || win.desktop === -1;
        }
        return true;
    }

    function isOverviewActive() {
        if (workspace.showingDesktop) {
            return true;
        }
        try {
            if (typeof effects !== "undefined" && effects && typeof effects.isEffectActive === "function") {
                if (effects.isEffectActive("overview") || effects.isEffectActive("windowview")) {
                    return true;
                }
            }
        } catch (_e) {
            // Effects API may not be exposed in all KWin scripting contexts.
        }
        return false;
    }

    function computeClientRect(win, fg) {
        var cs = win.clientSize;
        if (cs && typeof cs.width === "number" && typeof cs.height === "number"
            && isFinite(cs.width) && isFinite(cs.height)
            && cs.width > 0 && cs.height > 0) {
            return {
                x: fg.x + Math.round((fg.width - cs.width) / 2),
                y: fg.y + (fg.height - cs.height),
                width: cs.width,
                height: cs.height
            };
        }
        var bg = win.bufferGeometry;
        if (bg && typeof bg.x === "number" && typeof bg.y === "number"
            && typeof bg.width === "number" && typeof bg.height === "number"
            && bg.width > 0 && bg.height > 0) {
            var x1 = Math.max(fg.x, bg.x);
            var y1 = Math.max(fg.y, bg.y);
            var x2 = Math.min(fg.x + fg.width, bg.x + bg.width);
            var y2 = Math.min(fg.y + fg.height, bg.y + bg.height);
            if (x2 > x1 && y2 > y1) {
                return { x: x1, y: y1, width: x2 - x1, height: y2 - y1 };
            }
        }
        return fg;
    }

    function sendWindowState(win, appId, steppedFrameRect) {
        if (!win || !appId) {
            return;
        }
        var fg = win.frameGeometry;
        if (!fg) {
            return;
        }
        var cg = computeClientRect(win, fg);
        var cx = cg.x;
        var cy = cg.y;
        var cw = cg.width;
        var ch = cg.height;
        if (steppedFrameRect && typeof steppedFrameRect.x === "number"
            && typeof steppedFrameRect.y === "number"
            && typeof steppedFrameRect.width === "number"
            && typeof steppedFrameRect.height === "number") {
            var dx = cg.x - fg.x;
            var dy = cg.y - fg.y;
            var dw = fg.width - cg.width;
            var dh = fg.height - cg.height;
            cx = steppedFrameRect.x + dx;
            cy = steppedFrameRect.y + dy;
            cw = Math.max(1, steppedFrameRect.width - dw);
            ch = Math.max(1, steppedFrameRect.height - dh);
        }
        cx = Math.round(cx);
        cy = Math.round(cy);
        cw = Math.max(1, Math.round(cw));
        ch = Math.max(1, Math.round(ch));
        var active = !!win.active;
        var minimized = !!win.minimized;
        var workspaceVisible = !minimized && isOnCurrentWorkspace(win);
        var overviewActive = isOverviewActive();
        var hidden = minimized || !workspaceVisible || overviewActive;

        callDBus(
            DBUS_SERVICE,
            DBUS_PATH,
            DBUS_INTERFACE,
            "WindowGeometry",
            appId,
            cx,
            cy,
            cw,
            ch,
            active && !hidden,
            hidden
        );
    }

    function pushAllTracked() {
        for (var key in trackedWindows) {
            if (Object.prototype.hasOwnProperty.call(trackedWindows, key)) {
                var entry = trackedWindows[key];
                sendWindowState(entry.win, entry.appId, null);
            }
        }
    }

    function resolveWindowAppId(win, proxyAppId) {
        if (proxyAppId) {
            return proxyAppId;
        }
        if (!win) {
            return "";
        }
        if (typeof win.desktopFileName === "string" && win.desktopFileName.length > 0) {
            return win.desktopFileName;
        }
        if (typeof win.resourceClass === "string" && win.resourceClass.length > 0) {
            return win.resourceClass;
        }
        if (typeof win.resourceName === "string" && win.resourceName.length > 0) {
            return win.resourceName;
        }
        return "";
    }

    function sendActiveWindow(win) {
        var pid = 0;
        var appId = "";
        var caption = "";
        var isMacProxy = false;
        if (win) {
            if (typeof win.pid === "number" && isFinite(win.pid) && win.pid > 0) {
                pid = Math.round(win.pid);
            }
            var proxyId = resolveProxyAppId(win);
            isMacProxy = !!proxyId;
            appId = resolveWindowAppId(win, proxyId);
            if (typeof win.caption === "string") {
                caption = win.caption;
            }
        }
        callDBus(
            DBUS_SERVICE,
            DBUS_PATH,
            DBUS_INTERFACE,
            "ActiveWindowChanged",
            pid,
            appId,
            caption,
            isMacProxy
        );
    }

    function sendClosed(appId) {
        if (!appId) {
            return;
        }
        callDBus(
            DBUS_SERVICE,
            DBUS_PATH,
            DBUS_INTERFACE,
            "WindowClosed",
            appId
        );
    }

    function activateWindow(appId) {
        if (!appId) {
            return false;
        }
        var targetNorm = normalizeProxyId(appId);
        for (var key in trackedWindows) {
            if (!Object.prototype.hasOwnProperty.call(trackedWindows, key)) {
                continue;
            }
            var entry = trackedWindows[key];
            if (entry.appId === appId || normalizeProxyId(entry.appId) === targetNorm) {
                var win = entry.win;
                if (win.minimized) {
                    win.minimized = false;
                }
                if (!win.onAllDesktops && Array.isArray(win.desktops) && win.desktops.length > 0) {
                    workspace.currentDesktop = win.desktops[0];
                }
                workspace.activeWindow = win;
                sendWindowState(win, entry.appId, null);
                return true;
            }
        }
        return false;
    }

    function armActivateWaiter() {
        if (activateWaiterArmed) {
            return;
        }
        activateWaiterArmed = true;
        callDBus(
            DBUS_SERVICE,
            DBUS_PATH,
            DBUS_INTERFACE,
            "WaitActivateWindow",
            function (appId) {
                activateWaiterArmed = false;
                if (typeof appId === "string" && appId.length > 0) {
                    activateWindow(appId);
                    armActivateWaiter();
                }
            }
        );
    }

    function attachWindow(win) {
        var appId = resolveProxyAppId(win);
        if (!appId) {
            return;
        }
        var key = String(win.internalId || appId);
        if (trackedWindows[key]) {
            return;
        }
        trackedWindows[key] = { win: win, appId: appId };

        var push = function () {
            sendWindowState(win, appId, null);
        };
        var pushStepped = function (a, b) {
            var rect = (b && typeof b.x === "number")
                ? b
                : (a && typeof a.x === "number")
                    ? a
                    : null;
            sendWindowState(win, appId, rect);
        };

        if (win.frameGeometryChanged && win.frameGeometryChanged.connect) {
            win.frameGeometryChanged.connect(push);
        }
        if (win.bufferGeometryChanged && win.bufferGeometryChanged.connect) {
            win.bufferGeometryChanged.connect(push);
        }
        if (win.moveResizedChanged && win.moveResizedChanged.connect) {
            win.moveResizedChanged.connect(push);
        }
        if (win.interactiveMoveResizeStarted && win.interactiveMoveResizeStarted.connect) {
            win.interactiveMoveResizeStarted.connect(push);
        }
        if (win.interactiveMoveResizeStepped && win.interactiveMoveResizeStepped.connect) {
            win.interactiveMoveResizeStepped.connect(pushStepped);
        }
        if (win.interactiveMoveResizeFinished && win.interactiveMoveResizeFinished.connect) {
            win.interactiveMoveResizeFinished.connect(push);
        }
        if (win.maximizedChanged && win.maximizedChanged.connect) {
            win.maximizedChanged.connect(push);
        }
        if (win.fullScreenChanged && win.fullScreenChanged.connect) {
            win.fullScreenChanged.connect(push);
        }
        if (win.tileChanged && win.tileChanged.connect) {
            win.tileChanged.connect(push);
        }
        if (win.minimizedChanged && win.minimizedChanged.connect) {
            win.minimizedChanged.connect(push);
        }
        if (win.activeChanged && win.activeChanged.connect) {
            win.activeChanged.connect(push);
        }
        if (win.desktopsChanged && win.desktopsChanged.connect) {
            win.desktopsChanged.connect(push);
        }
        if (win.closed && win.closed.connect) {
            win.closed.connect(function () {
                delete trackedWindows[key];
                sendClosed(appId);
            });
        }

        armActivateWaiter();
        // Push initial placement immediately so macOS aligns with KWin.
        sendWindowState(win, appId, null);
    }

    function watchLateProxyIdentity(win) {
        if (!win) {
            return;
        }
        var retry = function () {
            if (resolveProxyAppId(win)) {
                attachWindow(win);
            }
        };
        if (win.desktopFileNameChanged && win.desktopFileNameChanged.connect) {
            win.desktopFileNameChanged.connect(retry);
        }
        if (win.windowClassChanged && win.windowClassChanged.connect) {
            win.windowClassChanged.connect(retry);
        }
    }

    // Attach to any proxy windows already present when the script loads.
    if (typeof workspace.windowList === "function") {
        var existing = workspace.windowList();
        for (var i = 0; i < existing.length; i++) {
            if (resolveProxyAppId(existing[i])) {
                attachWindow(existing[i]);
            } else {
                watchLateProxyIdentity(existing[i]);
            }
        }
    }

    // Watch newly created windows (proxy windows AND potential occluders).
    if (workspace.windowAdded && workspace.windowAdded.connect) {
        workspace.windowAdded.connect(function (win) {
            if (resolveProxyAppId(win)) {
                attachWindow(win);
            } else {
                watchLateProxyIdentity(win);
                pushAllTracked();
            }
        });
    }

    if (workspace.windowRemoved && workspace.windowRemoved.connect) {
        workspace.windowRemoved.connect(function () {
            pushAllTracked();
        });
    }

    // Re-sync visibility/placement when KWin stacking order changes.
    if (workspace.stackingOrderChanged && workspace.stackingOrderChanged.connect) {
        workspace.stackingOrderChanged.connect(pushAllTracked);
    }

    // Update workspace visibility when switching virtual desktops.
    if (workspace.currentDesktopChanged && workspace.currentDesktopChanged.connect) {
        workspace.currentDesktopChanged.connect(pushAllTracked);
    }

    // Update overview / showingDesktop transitions.
    if (workspace.showingDesktopChanged && workspace.showingDesktopChanged.connect) {
        workspace.showingDesktopChanged.connect(pushAllTracked);
    }

    // Track active window changes for focus synchronization.
    if (workspace.windowActivated && workspace.windowActivated.connect) {
        workspace.windowActivated.connect(function (win) {
            if (win) {
                var appId = resolveProxyAppId(win);
                if (appId) {
                    attachWindow(win);
                }
            }
            pushAllTracked();
            sendActiveWindow(win);
        });
    }

    // Push initial active window once on script load (0 timers).
    if (typeof workspace.activeWindow !== "undefined") {
        sendActiveWindow(workspace.activeWindow);
    }
})();
