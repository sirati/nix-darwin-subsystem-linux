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
    return null;
}

function intersectRect(a, b) {
    const x1 = Math.max(a.x, b.x);
    const y1 = Math.max(a.y, b.y);
    const x2 = Math.min(a.x + a.width, b.x + b.width);
    const y2 = Math.min(a.y + a.height, b.y + b.height);
    const w = Math.round(x2 - x1);
    const h = Math.round(y2 - y1);
    if (w <= 0 || h <= 0)
        return null;
    return [Math.round(x1), Math.round(y1), w, h];
}

export default class WaycomposeMacWindowBridgeExtension extends Extension {
    enable() {
        this._tracked = new Map(); // Meta.Window -> { appId, signalIds: number[] }
        this._displaySignals = [];
        this._wsSignals = [];
        this._overviewSignals = [];
        this._dbusSubId = 0;
        this._wmExport = null;
        this._wmNameId = 0;

        this._displaySignals.push(
            global.display.connect('window-created', (_display, win) => {
                if (resolveProxyAppId(win))
                    this._attachWindow(win);
                else
                    this._pushAllTracked();
            }),
            global.display.connect('restacked', () => this._pushAllTracked()),
        );

        this._wsSignals.push(
            global.workspace_manager.connect('active-workspace-changed', () => {
                this._pushAllTracked();
            }),
        );

        this._overviewSignals.push(
            Main.overview.connect('showing', () => this._pushAllTracked()),
            Main.overview.connect('hiding', () => this._pushAllTracked()),
            Main.overview.connect('hidden', () => this._pushAllTracked()),
        );

        // Export ActivateWindow(app_id) over session D-Bus for native macOS -> GNOME focus.
        this._wmExport = Gio.DBusExportedObject.wrapJSObject(WM_DBUS_XML, {
            ActivateWindow: appId => this._activateWindow(appId),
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
                const [appId] = params.deepUnpack();
                this._activateWindow(appId);
            },
        );

        for (const actor of global.get_window_actors()) {
            const win = actor.meta_window;
            if (win)
                this._attachWindow(win);
        }
    }

    disable() {
        for (const [win, entry] of this._tracked.entries()) {
            for (const id of entry.signalIds)
                win.disconnect(id);
        }
        this._tracked.clear();

        for (const id of this._displaySignals)
            global.display.disconnect(id);
        this._displaySignals = [];

        for (const id of this._wsSignals)
            global.workspace_manager.disconnect(id);
        this._wsSignals = [];

        for (const id of this._overviewSignals)
            Main.overview.disconnect(id);
        this._overviewSignals = [];

        if (this._dbusSubId) {
            Gio.DBus.session.signal_unsubscribe(this._dbusSubId);
            this._dbusSubId = 0;
        }
        if (this._wmNameId) {
            Gio.bus_unown_name(this._wmNameId);
            this._wmNameId = 0;
        }
        if (this._wmExport) {
            this._wmExport.unexport();
            this._wmExport = null;
        }
    }

    _attachWindow(win) {
        const appId = resolveProxyAppId(win);
        if (!appId || this._tracked.has(win))
            return;

        const push = () => this._sendWindowState(win, appId);
        const signalIds = [
            win.connect('position-changed', push),
            win.connect('size-changed', push),
            win.connect('notify::minimized', push),
            win.connect('notify::appears-focused', push),
            win.connect('workspace-changed', push),
            win.connect('unmanaged', () => {
                this._detachWindow(win);
                this._sendClosed(appId);
            }),
        ];

        this._tracked.set(win, { appId, signalIds });
        push();
    }

    _detachWindow(win) {
        const entry = this._tracked.get(win);
        if (!entry)
            return;
        for (const id of entry.signalIds)
            win.disconnect(id);
        this._tracked.delete(win);
    }

    _isWorkspaceVisible(win) {
        if (!win || win.minimized)
            return false;
        if (win.is_on_all_workspaces())
            return true;
        const activeWs = global.workspace_manager.get_active_workspace();
        return activeWs ? win.located_on_workspace(activeWs) : true;
    }

    _computeOccluders(win, clipRect) {
        const occluders = [];
        const activeWs = global.workspace_manager.get_active_workspace();
        const allWindows = global.display.list_all_windows();
        const ordered = global.display.sort_windows_by_stacking(allWindows);

        let foundSelf = false;
        for (const other of ordered) {
            if (other === win) {
                foundSelf = true;
                continue;
            }
            if (!foundSelf || other.minimized || other.is_hidden?.())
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
        }

        // Include GNOME top panel if visible and overlapping the proxy window.
        if (Main.panel?.visible) {
            const [px, py] = Main.panel.get_transformed_position();
            const [pw, ph] = Main.panel.get_transformed_size();
            const hit = intersectRect(clipRect, { x: px, y: py, width: pw, height: ph });
            if (hit)
                occluders.push(hit);
        }

        return occluders;
    }

    _sendWindowState(win, appId) {
        if (!win || !appId)
            return;
        const frame = win.get_frame_rect();
        if (!frame || frame.width <= 0 || frame.height <= 0)
            return;

        const fx = Math.round(frame.x);
        const fy = Math.round(frame.y);
        const fw = Math.max(1, Math.round(frame.width));
        const fh = Math.max(1, Math.round(frame.height));
        const active = !!win.appears_focused;
        const minimized = !!win.minimized;
        const workspaceVisible = this._isWorkspaceVisible(win);
        const overviewActive = !!Main.overview.visible;
        const occluders = workspaceVisible && !overviewActive
            ? this._computeOccluders(win, { x: fx, y: fy, width: fw, height: fh })
            : [];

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
    }

    _sendClosed(appId) {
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
    }

    _pushAllTracked() {
        for (const [win, entry] of this._tracked.entries())
            this._sendWindowState(win, entry.appId);
    }

    _activateWindow(appId) {
        if (typeof appId !== 'string' || appId.length === 0)
            return false;
        const targetNorm = normalizeProxyId(appId);
        for (const [win, entry] of this._tracked.entries()) {
            if (entry.appId === appId || normalizeProxyId(entry.appId) === targetNorm) {
                const now = global.get_current_time();
                if (win.minimized)
                    win.unminimize();
                const ws = win.get_workspace();
                if (ws)
                    ws.activate(now);
                Main.activateWindow(win, now);
                this._sendWindowState(win, entry.appId);
                return true;
            }
        }
        return false;
    }
}
