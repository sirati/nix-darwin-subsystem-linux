// GNOME Shell 50 ESM extension (`waycompose-macos-bridge@waycompose.org`).
//
// 100% signal-driven (0 timers). Watches native macOS Wayland proxy windows
// (`macos-<sanitized_bundle_id>` or legacy `macos.<bundle_id>`) and speaks the
// `org.waycompose.MacWindowBridge` D-Bus protocol (WindowState, WindowClosed,
// and ActivateWindow) identically to the KWin 6 bridge script.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import { Extension } from 'resource:///org/gnome/shell/extensions/extension.js';

const DBUS_SERVICE = 'org.waycompose.MacWindowBridge';
const DBUS_PATH = '/org/waycompose/MacWindowBridge';
const DBUS_INTERFACE = 'org.waycompose.MacWindowBridge';

const WM_DBUS_NAME = 'org.waycompose.MacWindowBridge.WM';
const WM_DBUS_PATH = '/org/waycompose/MacWindowBridge/WM';
const WM_DBUS_XML = `
<node>
  <interface name="org.waycompose.MacWindowBridge.WM">
    <method name="ActivateWindow">
      <arg type="s" name="app_id" direction="in"/>
      <arg type="b" name="ok" direction="out"/>
    </method>
  </interface>
</node>`;

const PROXY_PREFIXES = ['macos-', 'macos.'];
const MAX_TRACKED_WINDOWS = 256;
const MAX_OCCLUDERS = 256;
const INT32_MIN = -2147483648;
const INT32_MAX = 2147483647;

function clampInt32(value) {
    if (typeof value !== 'number' || !Number.isFinite(value))
        return null;
    const rounded = Math.round(value);
    if (rounded < INT32_MIN)
        return INT32_MIN;
    if (rounded > INT32_MAX)
        return INT32_MAX;
    return rounded;
}

function normalizeProxyId(id) {
    if (typeof id !== 'string')
        return '';
    if (id.startsWith('macos.'))
        return `macos-${id.slice('macos.'.length)}`;
    return id;
}

function resolveProxyAppId(win) {
    if (!win)
        return null;
    try {
        const candidates = [
            win.get_gtk_application_id?.(),
            win.get_wm_class?.(),
            win.get_wm_class_instance?.(),
        ];
        for (const id of candidates) {
            if (typeof id !== 'string' || id.length === 0)
                continue;
            for (const prefix of PROXY_PREFIXES) {
                if (id.startsWith(prefix))
                    return id;
            }
        }
    } catch (_e) {
        return null;
    }
    return null;
}

function intersectRect(a, b) {
    if (!a || !b)
        return null;
    if (!Number.isFinite(a.x) || !Number.isFinite(a.y)
        || !Number.isFinite(a.width) || !Number.isFinite(a.height)
        || !Number.isFinite(b.x) || !Number.isFinite(b.y)
        || !Number.isFinite(b.width) || !Number.isFinite(b.height)) {
        return null;
    }
    const x1 = Math.max(a.x, b.x);
    const y1 = Math.max(a.y, b.y);
    const x2 = Math.min(a.x + a.width, b.x + b.width);
    const y2 = Math.min(a.y + a.height, b.y + b.height);
    const rx = clampInt32(x1);
    const ry = clampInt32(y1);
    const rw = clampInt32(x2 - x1);
    const rh = clampInt32(y2 - y1);
    if (rx === null || ry === null || rw === null || rh === null || rw <= 0 || rh <= 0)
        return null;
    return [rx, ry, rw, rh];
}

function safeDisconnect(obj, id) {
    if (!obj || !id)
        return;
    try {
        obj.disconnect(id);
    } catch (_e) {
        // Object may already be disposed during Shell teardown.
    }
}

export default class WaycomposeMacWindowBridgeExtension extends Extension {
    enable() {
        this._enabled = true;
        this._tracked = new Map(); // Meta.Window -> { appId, signalIds: number[] }
        this._displaySignals = [];
        this._wsSignals = [];
        this._overviewSignals = [];
        this._dbusSubId = 0;
        this._wmExport = null;
        this._wmNameId = 0;

        try {
            this._displaySignals.push(
                global.display.connect('window-created', (_display, win) => {
                    if (!this._enabled || !win)
                        return;
                    try {
                        if (resolveProxyAppId(win))
                            this._attachWindow(win);
                        else
                            this._pushAllTracked();
                    } catch (_e) {
                        // Never allow extension errors to crash GNOME Shell.
                    }
                }),
                global.display.connect('restacked', () => {
                    if (this._enabled)
                        this._pushAllTracked();
                }),
            );

            this._wsSignals.push(
                global.workspace_manager.connect('active-workspace-changed', () => {
                    if (this._enabled)
                        this._pushAllTracked();
                }),
            );

            this._overviewSignals.push(
                Main.overview.connect('showing', () => {
                    if (this._enabled)
                        this._pushAllTracked();
                }),
                Main.overview.connect('hiding', () => {
                    if (this._enabled)
                        this._pushAllTracked();
                }),
                Main.overview.connect('hidden', () => {
                    if (this._enabled)
                        this._pushAllTracked();
                }),
            );

            // Export ActivateWindow(app_id) over session D-Bus for native macOS -> GNOME focus.
            this._wmExport = Gio.DBusExportedObject.wrapJSObject(WM_DBUS_XML, {
                ActivateWindow: appId => {
                    try {
                        return this._activateWindow(appId);
                    } catch (_e) {
                        return false;
                    }
                },
            });
            this._wmExport.export(Gio.DBus.session, WM_DBUS_PATH);
            this._wmNameId = Gio.bus_own_name_on_connection(
                Gio.DBus.session,
                WM_DBUS_NAME,
                Gio.BusNameOwnerFlags.NONE,
                null,
                null,
            );

            // Also listen for ActivateWindow(s) signals from org.waycompose.MacWindowBridge.
            this._dbusSubId = Gio.DBus.session.signal_subscribe(
                DBUS_SERVICE,
                DBUS_INTERFACE,
                'ActivateWindow',
                DBUS_PATH,
                null,
                Gio.DBusSignalFlags.NONE,
                (_conn, _sender, _path, _iface, _signal, params) => {
                    if (!this._enabled || !params)
                        return;
                    try {
                        const unpacked = params.deepUnpack();
                        if (Array.isArray(unpacked) && typeof unpacked[0] === 'string')
                            this._activateWindow(unpacked[0]);
                    } catch (_e) {
                        // Ignore malformed D-Bus signal payloads.
                    }
                },
            );

            for (const actor of global.get_window_actors()) {
                const win = actor?.meta_window;
                if (win)
                    this._attachWindow(win);
            }
        } catch (e) {
            this.disable();
            throw e;
        }
    }

    disable() {
        this._enabled = false;

        if (this._tracked) {
            for (const [win, entry] of Array.from(this._tracked.entries())) {
                for (const id of entry.signalIds)
                    safeDisconnect(win, id);
            }
            this._tracked.clear();
        }

        if (this._displaySignals) {
            for (const id of this._displaySignals)
                safeDisconnect(global.display, id);
            this._displaySignals = [];
        }

        if (this._wsSignals) {
            for (const id of this._wsSignals)
                safeDisconnect(global.workspace_manager, id);
            this._wsSignals = [];
        }

        if (this._overviewSignals) {
            for (const id of this._overviewSignals)
                safeDisconnect(Main.overview, id);
            this._overviewSignals = [];
        }

        if (this._dbusSubId) {
            try {
                Gio.DBus.session.signal_unsubscribe(this._dbusSubId);
            } catch (_e) {
                // Ignore teardown error.
            }
            this._dbusSubId = 0;
        }
        if (this._wmNameId) {
            try {
                Gio.bus_unown_name(this._wmNameId);
            } catch (_e) {
                // Ignore teardown error.
            }
            this._wmNameId = 0;
        }
        if (this._wmExport) {
            try {
                this._wmExport.unexport();
            } catch (_e) {
                // Ignore teardown error.
            }
            this._wmExport = null;
        }
    }

    _attachWindow(win) {
        if (!this._enabled || !this._tracked || !win)
            return;
        const appId = resolveProxyAppId(win);
        if (!appId || this._tracked.has(win))
            return;
        if (this._tracked.size >= MAX_TRACKED_WINDOWS)
            return;

        const push = () => {
            if (this._enabled)
                this._sendWindowState(win, appId);
        };
        const signalIds = [];
        try {
            signalIds.push(
                win.connect('position-changed', push),
                win.connect('size-changed', push),
                win.connect('notify::minimized', push),
                win.connect('notify::appears-focused', push),
                win.connect('workspace-changed', push),
                win.connect('unmanaged', () => {
                    this._detachWindow(win);
                    if (this._enabled)
                        this._sendClosed(appId);
                }),
            );
        } catch (_e) {
            for (const id of signalIds)
                safeDisconnect(win, id);
            return;
        }

        this._tracked.set(win, { appId, signalIds });
        push();
    }

    _detachWindow(win) {
        if (!this._tracked)
            return;
        const entry = this._tracked.get(win);
        if (!entry)
            return;
        this._tracked.delete(win);
        for (const id of entry.signalIds)
            safeDisconnect(win, id);
    }

    _isWorkspaceVisible(win) {
        if (!win)
            return false;
        try {
            if (win.minimized)
                return false;
            if (win.is_on_all_workspaces())
                return true;
            const activeWs = global.workspace_manager.get_active_workspace();
            return activeWs ? win.located_on_workspace(activeWs) : true;
        } catch (_e) {
            return false;
        }
    }

    _computeOccluders(win, clipRect) {
        const occluders = [];
        let ordered = [];
        let activeWs = null;
        try {
            activeWs = global.workspace_manager.get_active_workspace();
            const allWindows = global.display.list_all_windows();
            ordered = global.display.sort_windows_by_stacking(allWindows);
        } catch (_e) {
            return occluders;
        }

        let foundSelf = false;
        for (const other of ordered) {
            if (!other)
                continue;
            if (other === win) {
                foundSelf = true;
                continue;
            }
            if (!foundSelf)
                continue;
            if (occluders.length >= MAX_OCCLUDERS)
                break;
            try {
                if (other.minimized || other.is_hidden?.())
                    continue;
                const wt = other.get_window_type();
                if (wt === Meta.WindowType.DESKTOP)
                    continue;
                if (!other.is_on_all_workspaces() && activeWs && !other.located_on_workspace(activeWs))
                    continue;
                const rect = other.get_frame_rect();
                const hit = intersectRect(clipRect, rect);
                if (hit)
                    occluders.push(hit);
            } catch (_e) {
                // Skip disposed or transient windows.
            }
        }

        // Include GNOME top panel if visible and overlapping the proxy window.
        if (occluders.length < MAX_OCCLUDERS && Main.panel?.visible) {
            try {
                const [px, py] = Main.panel.get_transformed_position();
                const [pw, ph] = Main.panel.get_transformed_size();
                const hit = intersectRect(clipRect, { x: px, y: py, width: pw, height: ph });
                if (hit)
                    occluders.push(hit);
            } catch (_e) {
                // Panel may be unallocated during lock/unlock or teardown.
            }
        }

        return occluders;
    }

    _sendWindowState(win, appId) {
        if (!this._enabled || !win || typeof appId !== 'string' || appId.length === 0)
            return;

        let frame;
        let active;
        let minimized;
        try {
            frame = win.get_frame_rect();
            active = !!win.appears_focused;
            minimized = !!win.minimized;
        } catch (_e) {
            this._detachWindow(win);
            return;
        }

        if (!frame)
            return;
        const fx = clampInt32(frame.x);
        const fy = clampInt32(frame.y);
        const rawFw = clampInt32(frame.width);
        const rawFh = clampInt32(frame.height);
        if (fx === null || fy === null || rawFw === null || rawFh === null || rawFw <= 0 || rawFh <= 0)
            return;

        const fw = Math.max(1, rawFw);
        const fh = Math.max(1, rawFh);
        const workspaceVisible = this._isWorkspaceVisible(win);
        const overviewActive = !!(Main.overview?.visible);
        const occluders = workspaceVisible && !overviewActive
            ? this._computeOccluders(win, { x: fx, y: fy, width: fw, height: fh })
            : [];

        try {
            Gio.DBus.session.call(
                DBUS_SERVICE,
                DBUS_PATH,
                DBUS_INTERFACE,
                'WindowState',
                new GLib.Variant('(siiiiiiiibbbbs)', [
                    appId,
                    fx, fy, fw, fh,
                    fx, fy, fw, fh,
                    active,
                    minimized,
                    workspaceVisible,
                    overviewActive,
                    JSON.stringify(occluders),
                ]),
                null,
                Gio.DBusCallFlags.NO_AUTO_START,
                -1,
                null,
                null,
            );
        } catch (_e) {
            // Session bus may be unavailable during shutdown.
        }
    }

    _sendClosed(appId) {
        if (typeof appId !== 'string' || appId.length === 0)
            return;
        try {
            Gio.DBus.session.call(
                DBUS_SERVICE,
                DBUS_PATH,
                DBUS_INTERFACE,
                'WindowClosed',
                new GLib.Variant('(s)', [appId]),
                null,
                Gio.DBusCallFlags.NO_AUTO_START,
                -1,
                null,
                null,
            );
        } catch (_e) {
            // Session bus may be unavailable during shutdown.
        }
    }

    _pushAllTracked() {
        if (!this._enabled || !this._tracked)
            return;
        for (const [win, entry] of Array.from(this._tracked.entries())) {
            try {
                this._sendWindowState(win, entry.appId);
            } catch (_e) {
                this._detachWindow(win);
            }
        }
    }

    _activateWindow(appId) {
        if (!this._enabled || !this._tracked || typeof appId !== 'string' || appId.length === 0)
            return false;
        const targetNorm = normalizeProxyId(appId);
        for (const [win, entry] of Array.from(this._tracked.entries())) {
            if (entry.appId === appId || normalizeProxyId(entry.appId) === targetNorm) {
                try {
                    const now = global.get_current_time();
                    if (win.minimized)
                        win.unminimize();
                    const ws = win.get_workspace();
                    if (ws)
                        ws.activate(now);
                    Main.activateWindow(win, now);
                    this._sendWindowState(win, entry.appId);
                    return true;
                } catch (_e) {
                    this._detachWindow(win);
                }
            }
        }
        return false;
    }
}
