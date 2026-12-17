// Unmodified KWin 6 JavaScript bridge plugin (`waycompose-window-bridge`).
//
// 100% signal-driven (0 timers). Watches Wayland proxy windows belonging to
// native macOS applications (`macos-<sanitized_bundle_id>` or legacy
// `macos.<bundle_id>`) and forwards frameGeometry, clientGeometry, occluders
// (all windows/panels stacked above the proxy in `workspace.stackingOrder`),
// workspaceVisible, overviewActive, focus, minimize, and close events over
// D-Bus to `org.waycompose.MacWindowBridge`, while exposing `ActivateWindow`
// via an event-driven async D-Bus waiter.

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

    function intersectRect(a, b) {
        var x1 = Math.max(a.x, b.x);
        var y1 = Math.max(a.y, b.y);
        var x2 = Math.min(a.x + a.width, b.x + b.width);
        var y2 = Math.min(a.y + a.height, b.y + b.height);
        var w = Math.round(x2 - x1);
        var h = Math.round(y2 - y1);
        if (w <= 0 || h <= 0) {
            return null;
        }
        return [Math.round(x1), Math.round(y1), w, h];
    }

    function computeOccluders(win, clipRect) {
        var occluders = [];
        var order = workspace.stackingOrder;
        if (!order || typeof order.length !== "number") {
            return occluders;
        }
        var foundSelf = false;
        for (var i = 0; i < order.length; i++) {
            var other = order[i];
            if (!other) {
                continue;
            }
            if (other === win || (win.internalId && other.internalId === win.internalId)) {
                foundSelf = true;
                continue;
            }
            if (!foundSelf) {
                continue;
            }
            if (other.minimized || other.hidden || other.deleted) {
                continue;
            }
            if (other.desktopWindow || other.skipSwitcher && !other.dock && !other.popupWindow && !other.notification && !other.dialog && !other.normalWindow) {
                continue;
            }
            if (!other.dock && !other.notification && !isOnCurrentWorkspace(other)) {
                continue;
            }
            var og = other.frameGeometry;
            if (!og) {
                continue;
            }
            var hit = intersectRect(clipRect, og);
            if (hit) {
                occluders.push(hit);
            }
        }
        return occluders;
    }

    function sendWindowState(win, appId) {
        if (!win || !appId) {
            return;
        }
        var fg = win.frameGeometry;
        if (!fg) {
            return;
        }
        var cg = win.clientGeometry || fg;
        var fx = Math.round(fg.x);
        var fy = Math.round(fg.y);
        var fw = Math.max(1, Math.round(fg.width));
        var fh = Math.max(1, Math.round(fg.height));
        var cx = Math.round(cg.x);
        var cy = Math.round(cg.y);
        var cw = Math.max(1, Math.round(cg.width));
        var ch = Math.max(1, Math.round(cg.height));
        var active = !!win.active;
        var minimized = !!win.minimized;
        var workspaceVisible = !minimized && isOnCurrentWorkspace(win);
        var overviewActive = isOverviewActive();
        var occluders = workspaceVisible && !overviewActive
            ? computeOccluders(win, { x: cx, y: cy, width: cw, height: ch })
            : [];

        callDBus(
            DBUS_SERVICE,
            DBUS_PATH,
            DBUS_INTERFACE,
            "WindowState",
            appId,
            fx,
            fy,
            fw,
            fh,
            cx,
            cy,
            cw,
            ch,
            active,
            minimized,
            workspaceVisible,
            overviewActive,
            JSON.stringify(occluders)
        );
    }

    function pushAllTracked() {
        for (var key in trackedWindows) {
            if (Object.prototype.hasOwnProperty.call(trackedWindows, key)) {
                var entry = trackedWindows[key];
                sendWindowState(entry.win, entry.appId);
            }
        }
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
                sendWindowState(win, entry.appId);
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
            sendWindowState(win, appId);
        };

        if (win.frameGeometryChanged && win.frameGeometryChanged.connect) {
            win.frameGeometryChanged.connect(push);
        }
        if (win.clientGeometryChanged && win.clientGeometryChanged.connect) {
            win.clientGeometryChanged.connect(push);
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
        if (win.interactiveMoveResizeFinished && win.interactiveMoveResizeFinished.connect) {
            win.interactiveMoveResizeFinished.connect(push);
        }
        if (win.closed && win.closed.connect) {
            win.closed.connect(function () {
                delete trackedWindows[key];
                sendClosed(appId);
            });
        }

        armActivateWaiter();
        // Push initial placement and occluders immediately so macOS aligns with KWin.
        sendWindowState(win, appId);
    }

    // Attach to any proxy windows already present when the script loads.
    if (typeof workspace.windowList === "function") {
        var existing = workspace.windowList();
        for (var i = 0; i < existing.length; i++) {
            attachWindow(existing[i]);
        }
    }

    // Watch newly created windows (proxy windows AND potential occluders).
    if (workspace.windowAdded && workspace.windowAdded.connect) {
        workspace.windowAdded.connect(function (win) {
            if (resolveProxyAppId(win)) {
                attachWindow(win);
            } else {
                pushAllTracked();
            }
        });
    }

    if (workspace.windowRemoved && workspace.windowRemoved.connect) {
        workspace.windowRemoved.connect(function () {
            pushAllTracked();
        });
    }

    // Recompute occluders whenever KWin stacking order changes.
    if (workspace.stackingOrderChanged && workspace.stackingOrderChanged.connect) {
        workspace.stackingOrderChanged.connect(pushAllTracked);
    }

    // Update workspaceVisible when switching virtual desktops.
    if (workspace.currentDesktopChanged && workspace.currentDesktopChanged.connect) {
        workspace.currentDesktopChanged.connect(pushAllTracked);
    }

    // Update overviewActive / showingDesktop transitions.
    if (workspace.showingDesktopChanged && workspace.showingDesktopChanged.connect) {
        workspace.showingDesktopChanged.connect(pushAllTracked);
    }

    // Also track active window changes for focus synchronization and occluder updates.
    if (workspace.windowActivated && workspace.windowActivated.connect) {
        workspace.windowActivated.connect(function (win) {
            if (win) {
                var appId = resolveProxyAppId(win);
                if (appId) {
                    attachWindow(win);
                }
            }
            pushAllTracked();
        });
    }
})();
