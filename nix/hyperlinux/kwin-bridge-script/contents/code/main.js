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
    var MAX_TRACKED_WINDOWS = 256;
    var INT32_MIN = -2147483648;
    var INT32_MAX = 2147483647;

    var trackedWindows = Object.create(null); // key -> { win, appId, connections: [[sig, fn]] }
    var trackedCount = 0;
    var activateWaiterArmed = false;

    function clampInt32(value) {
        if (typeof value !== "number" || !isFinite(value)) {
            return null;
        }
        var rounded = Math.round(value);
        if (rounded < INT32_MIN) {
            return INT32_MIN;
        }
        if (rounded > INT32_MAX) {
            return INT32_MAX;
        }
        return rounded;
    }

    function isValidWindow(win) {
        if (!win) {
            return false;
        }
        try {
            return !win.deleted;
        } catch (_e) {
            return false;
        }
    }

    function windowKey(win, fallback) {
        try {
            if (win && win.internalId !== undefined && win.internalId !== null) {
                var idStr = String(win.internalId);
                if (idStr.length > 0) {
                    return idStr;
                }
            }
        } catch (_e) {
            // Fall back to appId when internalId cannot be read.
        }
        return fallback ? String(fallback) : "";
    }

    function connectSignal(list, signal, fn) {
        if (!signal || typeof signal.connect !== "function") {
            return;
        }
        try {
            signal.connect(fn);
            list.push([signal, fn]);
        } catch (_e) {
            // Ignore signals absent or unavailable on this window type.
        }
    }

    function disconnectSignals(list) {
        if (!list) {
            return;
        }
        for (var i = 0; i < list.length; i++) {
            var pair = list[i];
            if (pair && pair[0] && typeof pair[0].disconnect === "function") {
                try {
                    pair[0].disconnect(pair[1]);
                } catch (_e) {
                    // Signal target may already be destroyed.
                }
            }
        }
        list.length = 0;
    }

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
        if (!isValidWindow(win)) {
            return null;
        }
        try {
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
        } catch (_e) {
            return null;
        }
        return null;
    }

    function isOnCurrentWorkspace(win) {
        if (!isValidWindow(win)) {
            return false;
        }
        try {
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
        } catch (_e) {
            return false;
        }
    }

    function isOverviewActive() {
        try {
            if (workspace.showingDesktop) {
                return true;
            }
        } catch (_e) {
            // Ignore transient workspace read errors.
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

    function isValidRect(r) {
        return !!(r
            && typeof r.x === "number" && isFinite(r.x)
            && typeof r.y === "number" && isFinite(r.y)
            && typeof r.width === "number" && isFinite(r.width)
            && typeof r.height === "number" && isFinite(r.height)
            && r.width > 0 && r.height > 0);
    }

    function computeClientRect(win, fg) {
        try {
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
            if (isValidRect(bg)) {
                var x1 = Math.max(fg.x, bg.x);
                var y1 = Math.max(fg.y, bg.y);
                var x2 = Math.min(fg.x + fg.width, bg.x + bg.width);
                var y2 = Math.min(fg.y + fg.height, bg.y + bg.height);
                if (x2 > x1 && y2 > y1) {
                    return { x: x1, y: y1, width: x2 - x1, height: y2 - y1 };
                }
            }
        } catch (_e) {
            // Fall back to frame geometry on error.
        }
        return fg;
    }

    function detachWindow(key, notifyClosed) {
        var entry = trackedWindows[key];
        if (!entry) {
            return;
        }
        delete trackedWindows[key];
        if (trackedCount > 0) {
            trackedCount--;
        }
        disconnectSignals(entry.connections);
        if (notifyClosed) {
            sendClosed(entry.appId);
        }
    }

    function detachWindowByObject(win, notifyClosed) {
        if (!win) {
            return;
        }
        var key = windowKey(win, "");
        if (key && trackedWindows[key]) {
            detachWindow(key, notifyClosed);
            return;
        }
        var keys = Object.keys(trackedWindows);
        for (var i = 0; i < keys.length; i++) {
            var entry = trackedWindows[keys[i]];
            if (entry && entry.win === win) {
                detachWindow(keys[i], notifyClosed);
                return;
            }
        }
    }

    function sendWindowState(win, appId, steppedFrameRect) {
        if (!isValidWindow(win) || typeof appId !== "string" || appId.length === 0) {
            return;
        }
        var fg;
        var active;
        var minimized;
        try {
            fg = win.frameGeometry;
            active = !!win.active;
            minimized = !!win.minimized;
        } catch (_e) {
            return;
        }
        if (!isValidRect(fg)) {
            return;
        }
        var cg = computeClientRect(win, fg);
        var cx = cg.x;
        var cy = cg.y;
        var cw = cg.width;
        var ch = cg.height;
        if (isValidRect(steppedFrameRect)) {
            var dx = cg.x - fg.x;
            var dy = cg.y - fg.y;
            var dw = fg.width - cg.width;
            var dh = fg.height - cg.height;
            cx = steppedFrameRect.x + dx;
            cy = steppedFrameRect.y + dy;
            cw = Math.max(1, steppedFrameRect.width - dw);
            ch = Math.max(1, steppedFrameRect.height - dh);
        }
        cx = clampInt32(cx);
        cy = clampInt32(cy);
        cw = clampInt32(cw);
        ch = clampInt32(ch);
        if (cx === null || cy === null || cw === null || ch === null) {
            return;
        }
        cw = Math.max(1, cw);
        ch = Math.max(1, ch);
        var workspaceVisible = !minimized && isOnCurrentWorkspace(win);
        var overviewActive = isOverviewActive();
        var hidden = minimized || !workspaceVisible || overviewActive;

        try {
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
        } catch (_e) {
            // Bridge service may be restarting or unavailable.
        }
    }

    function pushAllTracked() {
        var keys = Object.keys(trackedWindows);
        for (var i = 0; i < keys.length; i++) {
            var key = keys[i];
            var entry = trackedWindows[key];
            if (!entry) {
                continue;
            }
            if (!isValidWindow(entry.win)) {
                detachWindow(key, true);
                continue;
            }
            try {
                sendWindowState(entry.win, entry.appId, null);
            } catch (_e) {
                // Keep updating other tracked windows.
            }
        }
    }

    function resolveWindowAppId(win, proxyAppId) {
        if (proxyAppId) {
            return proxyAppId;
        }
        if (!isValidWindow(win)) {
            return "";
        }
        try {
            if (typeof win.desktopFileName === "string" && win.desktopFileName.length > 0) {
                return win.desktopFileName;
            }
            if (typeof win.resourceClass === "string" && win.resourceClass.length > 0) {
                return win.resourceClass;
            }
            if (typeof win.resourceName === "string" && win.resourceName.length > 0) {
                return win.resourceName;
            }
        } catch (_e) {
            return "";
        }
        return "";
    }

    function sendActiveWindow(win) {
        var pid = 0;
        var appId = "";
        var caption = "";
        var isMacProxy = false;
        if (isValidWindow(win)) {
            try {
                if (typeof win.pid === "number" && isFinite(win.pid) && win.pid > 0) {
                    var clampedPid = clampInt32(win.pid);
                    pid = (clampedPid !== null && clampedPid > 0) ? clampedPid : 0;
                }
                var proxyId = resolveProxyAppId(win);
                isMacProxy = !!proxyId;
                appId = resolveWindowAppId(win, proxyId);
                if (typeof win.caption === "string") {
                    caption = win.caption;
                }
            } catch (_e) {
                pid = 0;
                appId = "";
                caption = "";
                isMacProxy = false;
            }
        }
        try {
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
        } catch (_e) {
            // Bridge service may be restarting or unavailable.
        }
    }

    function sendClosed(appId) {
        if (typeof appId !== "string" || appId.length === 0) {
            return;
        }
        try {
            callDBus(
                DBUS_SERVICE,
                DBUS_PATH,
                DBUS_INTERFACE,
                "WindowClosed",
                appId
            );
        } catch (_e) {
            // Bridge service may be restarting or unavailable.
        }
    }

    function activateWindow(appId) {
        if (typeof appId !== "string" || appId.length === 0) {
            return false;
        }
        var targetNorm = normalizeProxyId(appId);
        var keys = Object.keys(trackedWindows);
        for (var i = 0; i < keys.length; i++) {
            var key = keys[i];
            var entry = trackedWindows[key];
            if (!entry) {
                continue;
            }
            if (!isValidWindow(entry.win)) {
                detachWindow(key, true);
                continue;
            }
            if (entry.appId === appId || normalizeProxyId(entry.appId) === targetNorm) {
                var win = entry.win;
                try {
                    if (win.minimized) {
                        win.minimized = false;
                    }
                    if (!win.onAllDesktops && Array.isArray(win.desktops) && win.desktops.length > 0) {
                        workspace.currentDesktop = win.desktops[0];
                    }
                    workspace.activeWindow = win;
                    sendWindowState(win, entry.appId, null);
                    return true;
                } catch (_e) {
                    detachWindow(key, true);
                }
            }
        }
        return false;
    }

    function armActivateWaiter() {
        if (activateWaiterArmed) {
            return;
        }
        activateWaiterArmed = true;
        try {
            callDBus(
                DBUS_SERVICE,
                DBUS_PATH,
                DBUS_INTERFACE,
                "WaitActivateWindow",
                function (appId) {
                    activateWaiterArmed = false;
                    if (typeof appId === "string" && appId.length > 0) {
                        try {
                            activateWindow(appId);
                        } catch (_e) {
                            // Keep the waiter alive even if activation fails.
                        }
                        armActivateWaiter();
                    }
                }
            );
        } catch (_e) {
            activateWaiterArmed = false;
        }
    }

    function attachWindow(win) {
        var appId = resolveProxyAppId(win);
        if (!appId) {
            return false;
        }
        var key = windowKey(win, appId);
        if (!key) {
            return false;
        }
        if (trackedWindows[key]) {
            return true;
        }
        if (trackedCount >= MAX_TRACKED_WINDOWS) {
            return false;
        }

        var connections = [];
        trackedWindows[key] = { win: win, appId: appId, connections: connections };
        trackedCount++;

        var push = function () {
            if (!trackedWindows[key]) {
                return;
            }
            sendWindowState(win, appId, null);
        };
        var pushStepped = function (a, b) {
            if (!trackedWindows[key]) {
                return;
            }
            var rect = (b && typeof b.x === "number")
                ? b
                : (a && typeof a.x === "number")
                    ? a
                    : null;
            sendWindowState(win, appId, rect);
        };

        connectSignal(connections, win.frameGeometryChanged, push);
        connectSignal(connections, win.bufferGeometryChanged, push);
        connectSignal(connections, win.moveResizedChanged, push);
        connectSignal(connections, win.interactiveMoveResizeStarted, push);
        connectSignal(connections, win.interactiveMoveResizeStepped, pushStepped);
        connectSignal(connections, win.interactiveMoveResizeFinished, push);
        connectSignal(connections, win.maximizedChanged, push);
        connectSignal(connections, win.fullScreenChanged, push);
        connectSignal(connections, win.tileChanged, push);
        connectSignal(connections, win.minimizedChanged, push);
        connectSignal(connections, win.activeChanged, push);
        connectSignal(connections, win.desktopsChanged, push);
        connectSignal(connections, win.closed, function () {
            detachWindow(key, true);
        });

        armActivateWaiter();
        // Push initial placement immediately so macOS aligns with KWin.
        sendWindowState(win, appId, null);
        return true;
    }

    function watchLateProxyIdentity(win) {
        if (!isValidWindow(win)) {
            return;
        }
        var watchConns = [];
        var stopWatching = function () {
            disconnectSignals(watchConns);
        };
        var retry = function () {
            if (!isValidWindow(win)) {
                stopWatching();
                return;
            }
            if (resolveProxyAppId(win) && attachWindow(win)) {
                stopWatching();
            }
        };
        connectSignal(watchConns, win.desktopFileNameChanged, retry);
        connectSignal(watchConns, win.windowClassChanged, retry);
        connectSignal(watchConns, win.closed, stopWatching);
    }

    // Attach to any proxy windows already present when the script loads.
    if (typeof workspace.windowList === "function") {
        try {
            var existing = workspace.windowList();
            for (var i = 0; i < existing.length; i++) {
                if (resolveProxyAppId(existing[i])) {
                    attachWindow(existing[i]);
                } else {
                    watchLateProxyIdentity(existing[i]);
                }
            }
        } catch (_e) {
            // Ignore transient startup enumeration errors.
        }
    }

    // Watch newly created windows (proxy windows AND potential occluders).
    if (workspace.windowAdded && workspace.windowAdded.connect) {
        workspace.windowAdded.connect(function (win) {
            try {
                if (resolveProxyAppId(win)) {
                    attachWindow(win);
                } else {
                    watchLateProxyIdentity(win);
                    pushAllTracked();
                }
            } catch (_e) {
                // Never abort KWin script on transient window errors.
            }
        });
    }

    if (workspace.windowRemoved && workspace.windowRemoved.connect) {
        workspace.windowRemoved.connect(function (win) {
            try {
                detachWindowByObject(win, true);
                pushAllTracked();
            } catch (_e) {
                // Never abort KWin script on teardown errors.
            }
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
            try {
                if (win) {
                    var appId = resolveProxyAppId(win);
                    if (appId) {
                        attachWindow(win);
                    }
                }
                pushAllTracked();
                sendActiveWindow(win);
            } catch (_e) {
                // Never abort KWin script on focus transition errors.
            }
        });
    }

    // Push initial active window once on script load (0 timers).
    if (typeof workspace.activeWindow !== "undefined") {
        sendActiveWindow(workspace.activeWindow);
    }
})();
