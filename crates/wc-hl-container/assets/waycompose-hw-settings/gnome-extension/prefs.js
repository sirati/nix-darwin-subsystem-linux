// GNOME Shell 48-50 ESM Extension Preferences (`waycompose-macos-bridge@waycompose.org`).
//
// Native GTK4 / libadwaita preferences window controlling Apple hardware features
// over `org.waycompose.Hardware` (system bus) and window-bridge options over
// `org.waycompose.MacWindowBridge` (session bus).

import Adw from 'gi://Adw';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Gtk from 'gi://Gtk';
import { ExtensionPreferences } from 'resource:///org/gnome/Shell/Extensions/js/extensions/prefs.js';

const HW_SERVICE = 'org.waycompose.Hardware';
const HW_PATH = '/org/waycompose/Hardware';
const HW_IFACE = 'org.waycompose.Hardware.Display';
const HW_POWER_IFACE = 'org.waycompose.Hardware.Power';

const BRIDGE_SERVICE = 'org.waycompose.MacWindowBridge';
const BRIDGE_PATH = '/org/waycompose/MacWindowBridge';
const BRIDGE_IFACE = 'org.waycompose.MacWindowBridge';

function clampUnit(value) {
    const num = Number(value);
    if (!Number.isFinite(num) || num <= 0.0)
        return 0.0;
    if (num >= 1.0)
        return 1.0;
    return num;
}

function callSystemHardwareIface(iface, method, params, onSuccess, onError) {
    Gio.DBus.system.call(
        HW_SERVICE,
        HW_PATH,
        iface,
        method,
        params,
        null,
        Gio.DBusCallFlags.NONE,
        3000,
        null,
        (conn, res) => {
            try {
                const reply = conn.call_finish(res);
                if (onSuccess)
                    onSuccess(reply ? reply.deepUnpack() : []);
            } catch (err) {
                if (onError)
                    onError(err);
            }
        },
    );
}

function callSystemHardware(method, params, onSuccess, onError) {
    callSystemHardwareIface(HW_IFACE, method, params, onSuccess, onError);
}

function callSessionBridge(method, params, onSuccess, onError) {
    Gio.DBus.session.call(
        BRIDGE_SERVICE,
        BRIDGE_PATH,
        BRIDGE_IFACE,
        method,
        params,
        null,
        Gio.DBusCallFlags.NO_AUTO_START,
        2000,
        null,
        (conn, res) => {
            try {
                const reply = conn.call_finish(res);
                if (onSuccess)
                    onSuccess(reply ? reply.deepUnpack() : []);
            } catch (err) {
                if (onError)
                    onError(err);
            }
        },
    );
}

export default class WaycomposeHardwarePrefs extends ExtensionPreferences {
    fillPreferencesWindow(window) {
        window.set_title('macOS Hardware (Waycompose)');
        window.set_default_size(600, 560);

        let syncing = false;
        let nsTimeoutId = 0;
        let kbdTimeoutId = 0;

        const page = new Adw.PreferencesPage({
            title: 'macOS Hardware',
            icon_name: 'preferences-desktop-display-symbolic',
        });

        const displayGroup = new Adw.PreferencesGroup({
            title: 'Display',
            description: 'Native Apple CoreBrightness controls',
        });

        const ttRow = new Adw.SwitchRow({
            title: 'True Tone',
            subtitle: 'Automatically adapt display color balance to ambient lighting',
        });
        displayGroup.add(ttRow);

        const nsRow = new Adw.SwitchRow({
            title: 'Night Shift',
            subtitle: 'Shift display colors toward warmer tones',
        });
        displayGroup.add(nsRow);

        const nsScale = Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL, 0, 100, 1);
        nsScale.set_draw_value(false);
        nsScale.set_size_request(180, -1);
        nsScale.set_valign(Gtk.Align.CENTER);
        const nsValLabel = new Gtk.Label({ label: '50%', width_chars: 4, xalign: 1.0 });
        const nsStrengthRow = new Adw.ActionRow({
            title: 'Night Shift Warmth',
            subtitle: 'Color temperature strength',
        });
        nsStrengthRow.add_suffix(nsScale);
        nsStrengthRow.add_suffix(nsValLabel);
        displayGroup.add(nsStrengthRow);

        const abRow = new Adw.SwitchRow({
            title: 'Auto-Brightness',
            subtitle: 'Automatically adjust display brightness using ambient light',
        });
        displayGroup.add(abRow);
        page.add(displayGroup);

        const kbdGroup = new Adw.PreferencesGroup({
            title: 'Keyboard',
        });
        const kbdScale = Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL, 0, 100, 1);
        kbdScale.set_draw_value(false);
        kbdScale.set_size_request(180, -1);
        kbdScale.set_valign(Gtk.Align.CENTER);
        const kbdValLabel = new Gtk.Label({ label: '0%', width_chars: 4, xalign: 1.0 });
        const kbdRow = new Adw.ActionRow({
            title: 'Keyboard Backlight',
            subtitle: 'Built-in Apple keyboard backlight brightness',
        });
        kbdRow.add_suffix(kbdScale);
        kbdRow.add_suffix(kbdValLabel);
        kbdGroup.add(kbdRow);
        page.add(kbdGroup);

        const sessionGroup = new Adw.PreferencesGroup({
            title: GLib.markup_escape_text('Session & Window Bridge', -1),
        });
        const scopeLabel = new Gtk.Label({ label: 'Session-Only', valign: Gtk.Align.CENTER });
        const scopeRow = new Adw.ActionRow({
            title: 'Display Configuration Persistence',
            subtitle: 'Display changes revert when the session ends (kCGConfigureForSession)',
        });
        scopeRow.add_suffix(scopeLabel);
        sessionGroup.add(scopeRow);

        const hostPowerLabel = new Gtk.Label({ label: 'Unavailable', valign: Gtk.Align.CENTER });
        const hostPowerRow = new Adw.ActionRow({
            title: 'Host Power Control',
            subtitle: 'Host shutdown, reboot, and sleep forwarding policy',
        });
        hostPowerRow.add_suffix(hostPowerLabel);
        sessionGroup.add(hostPowerRow);

        const decoRow = new Adw.SwitchRow({
            title: 'Extra Window Decorations',
            subtitle: 'Show extra Linux compositor frame around macOS apps',
        });
        sessionGroup.add(decoRow);

        const permBtn = new Gtk.Button({
            label: 'Open Permissions',
            valign: Gtk.Align.CENTER,
        });
        permBtn.connect('clicked', () => {
            try {
                const exe = GLib.find_program_in_path('waycompose-macos-apps-manager')
                    || '/usr/bin/waycompose-macos-apps-manager';
                Gio.Subprocess.new(
                    [exe, '--tab', 'permissions'],
                    Gio.SubprocessFlags.NONE,
                );
            } catch (_err) {
                // Ignore if apps manager is not installed.
            }
        });
        const permRow = new Adw.ActionRow({
            title: 'macOS Permissions Checklist',
            subtitle: 'Review Accessibility, Screen Recording, Camera, Bluetooth, Location, and Touch ID',
        });
        permRow.add_suffix(permBtn);
        sessionGroup.add(permRow);
        page.add(sessionGroup);

        window.add(page);

        ttRow.connect('notify::active', () => {
            if (syncing)
                return;
            callSystemHardware('SetTrueTone', new GLib.Variant('(b)', [ttRow.active]));
        });

        nsRow.connect('notify::active', () => {
            if (syncing)
                return;
            const strength = clampUnit(nsScale.get_value() / 100.0);
            callSystemHardware('SetNightShift', new GLib.Variant('(bd)', [nsRow.active, strength]));
        });

        nsScale.connect('value-changed', () => {
            const pct = Math.round(nsScale.get_value());
            nsValLabel.set_label(`${pct}%`);
            if (syncing)
                return;
            if (nsTimeoutId)
                GLib.Source.remove(nsTimeoutId);
            nsTimeoutId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 120, () => {
                nsTimeoutId = 0;
                const strength = clampUnit(nsScale.get_value() / 100.0);
                callSystemHardware('SetNightShift', new GLib.Variant('(bd)', [nsRow.active, strength]));
                return GLib.SOURCE_REMOVE;
            });
        });

        abRow.connect('notify::active', () => {
            if (syncing)
                return;
            callSystemHardware('SetAutoBrightness', new GLib.Variant('(b)', [abRow.active]));
        });

        kbdScale.connect('value-changed', () => {
            const pct = Math.round(kbdScale.get_value());
            kbdValLabel.set_label(`${pct}%`);
            if (syncing)
                return;
            if (kbdTimeoutId)
                GLib.Source.remove(kbdTimeoutId);
            kbdTimeoutId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 80, () => {
                kbdTimeoutId = 0;
                const level = clampUnit(kbdScale.get_value() / 100.0);
                callSystemHardware('SetKeyboardBacklight', new GLib.Variant('(d)', [level]));
                return GLib.SOURCE_REMOVE;
            });
        });

        decoRow.connect('notify::active', () => {
            if (syncing)
                return;
            const mode = decoRow.active ? 'on' : 'off';
            callSystemHardwareIface(
            HW_POWER_IFACE,
            'GetPolicy',
            null,
            ([allowed]) => {
                if (allowed) {
                    hostPowerLabel.set_label('Enabled (Host Allowed)');
                    hostPowerRow.set_subtitle('Container shutdown, reboot, and sleep actions forward to macOS');
                } else {
                    hostPowerLabel.set_label('Container-Only (Blocked)');
                    hostPowerRow.set_subtitle('Host shutdown, reboot, and sleep forwarding is disabled');
                }
            },
            () => {
                hostPowerLabel.set_label('Unavailable');
                hostPowerRow.set_sensitive(false);
            },
        );

        callSessionBridge('SetMacosDecorations', new GLib.Variant('(s)', [mode]));
        });

        window.connect('close-request', () => {
            if (nsTimeoutId) {
                GLib.Source.remove(nsTimeoutId);
                nsTimeoutId = 0;
            }
            if (kbdTimeoutId) {
                GLib.Source.remove(kbdTimeoutId);
                kbdTimeoutId = 0;
            }
            return false;
        });

        // Initial capability fetch.
        callSystemHardware(
            'GetHardwareCapabilities',
            null,
            ([rawJson]) => {
                let caps = {};
                try {
                    caps = JSON.parse(rawJson || '{}');
                } catch (_err) {
                    caps = {};
                }
                syncing = true;
                try {
                    const ttSup = !!caps.true_tone_supported;
                    ttRow.set_sensitive(ttSup);
                    ttRow.set_active(!!caps.true_tone_enabled);
                    if (!ttSup)
                        ttRow.set_subtitle('Unavailable on this display or macOS version');

                    const nsSup = !!caps.night_shift_supported;
                    nsRow.set_sensitive(nsSup);
                    nsRow.set_active(!!caps.night_shift_enabled);
                    nsStrengthRow.set_sensitive(nsSup);
                    const nsPct = Math.round(clampUnit(caps.night_shift_strength ?? 0.5) * 100);
                    nsScale.set_value(nsPct);
                    nsValLabel.set_label(`${nsPct}%`);
                    if (!nsSup)
                        nsRow.set_subtitle('Unavailable on this display or macOS version');

                    const abSup = !!caps.auto_brightness_supported;
                    abRow.set_sensitive(abSup);
                    abRow.set_active(!!caps.auto_brightness_enabled);
                    if (!abSup)
                        abRow.set_subtitle('Unavailable on this display or macOS version');

                    const kbdSup = !!caps.kbd_backlight_supported;
                    kbdRow.set_sensitive(kbdSup);
                    const kbdPct = Math.round(clampUnit(caps.kbd_backlight_level ?? 0.0) * 100);
                    kbdScale.set_value(kbdPct);
                    kbdValLabel.set_label(`${kbdPct}%`);
                    if (!kbdSup)
                        kbdRow.set_subtitle('Unavailable on this display or macOS version');

                    if (caps.display_config_scope === 'permanent' || caps.sole_wm_mode) {
                        scopeLabel.set_label('Permanent (Sole-WM)');
                        scopeRow.set_subtitle('Display changes persist across logins (kCGConfigurePermanently)');
                    } else {
                        scopeLabel.set_label('Session-Only');
                        scopeRow.set_subtitle('Display changes revert when the session ends (kCGConfigureForSession)');
                    }
                } finally {
                    syncing = false;
                }
            },
            () => {
                ttRow.set_sensitive(false);
                nsRow.set_sensitive(false);
                nsStrengthRow.set_sensitive(false);
                abRow.set_sensitive(false);
                kbdRow.set_sensitive(false);
            },
        );

        callSystemHardwareIface(
            HW_POWER_IFACE,
            'GetPolicy',
            null,
            ([allowed]) => {
                if (allowed) {
                    hostPowerLabel.set_label('Enabled (Host Allowed)');
                    hostPowerRow.set_subtitle('Container shutdown, reboot, and sleep actions forward to macOS');
                } else {
                    hostPowerLabel.set_label('Container-Only (Blocked)');
                    hostPowerRow.set_subtitle('Host shutdown, reboot, and sleep forwarding is disabled');
                }
            },
            () => {
                hostPowerLabel.set_label('Unavailable');
                hostPowerRow.set_sensitive(false);
            },
        );

        callSessionBridge(
            'GetMacosDecorations',
            null,
            ([enabled]) => {
                syncing = true;
                try {
                    decoRow.set_sensitive(true);
                    decoRow.set_active(!!enabled);
                } finally {
                    syncing = false;
                }
            },
            () => {
                decoRow.set_sensitive(false);
            },
        );
    }
}
