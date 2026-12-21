// Plasma 6 Kirigami QML layout for Waycompose macOS Hardware Settings.
// In KDE System Settings, kcm_waycompose_macos.desktop registers under
// plasma/systemsettings/externalmodules (X-KDE-System-Settings-Parent-Category=hardware)
// and launches the native Qt6 Breeze UI (`/usr/bin/waycompose-macos-hw-settings`).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: root
    title: i18n("macOS Hardware (Waycompose)")

    property bool trueToneSupported: false
    property bool trueToneEnabled: false
    property bool nightShiftSupported: false
    property bool nightShiftEnabled: false
    property real nightShiftStrength: 0.5
    property bool autoBrightnessSupported: false
    property bool autoBrightnessEnabled: false
    property bool kbdBacklightSupported: false
    property real kbdBacklightLevel: 0.0
    property string displayConfigScope: "session"

    signal setTrueToneRequested(bool enabled)
    signal setNightShiftRequested(bool enabled, real strength)
    signal setAutoBrightnessRequested(bool enabled)
    signal setKeyboardBacklightRequested(real level)

    Kirigami.FormLayout {
        Kirigami.Separator {
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18n("Display")
        }

        QQC2.Switch {
            Kirigami.FormData.label: i18n("True Tone:")
            enabled: root.trueToneSupported
            checked: root.trueToneEnabled
            onToggled: root.setTrueToneRequested(checked)
        }

        QQC2.Switch {
            id: nightShiftSwitch
            Kirigami.FormData.label: i18n("Night Shift:")
            enabled: root.nightShiftSupported
            checked: root.nightShiftEnabled
            onToggled: root.setNightShiftRequested(checked, nightShiftSlider.value)
        }

        RowLayout {
            Kirigami.FormData.label: i18n("Color Temperature:")
            enabled: root.nightShiftSupported
            QQC2.Slider {
                id: nightShiftSlider
                from: 0.0
                to: 1.0
                value: root.nightShiftStrength
                Layout.fillWidth: true
                onMoved: root.setNightShiftRequested(nightShiftSwitch.checked, value)
            }
            QQC2.Label {
                text: Math.round(nightShiftSlider.value * 100) + "%"
            }
        }

        QQC2.Switch {
            Kirigami.FormData.label: i18n("Auto-Brightness:")
            enabled: root.autoBrightnessSupported
            checked: root.autoBrightnessEnabled
            onToggled: root.setAutoBrightnessRequested(checked)
        }

        Kirigami.Separator {
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18n("Keyboard")
        }

        RowLayout {
            Kirigami.FormData.label: i18n("Keyboard Backlight:")
            enabled: root.kbdBacklightSupported
            QQC2.Slider {
                id: kbdSlider
                from: 0.0
                to: 1.0
                value: root.kbdBacklightLevel
                Layout.fillWidth: true
                onMoved: root.setKeyboardBacklightRequested(value)
            }
            QQC2.Label {
                text: Math.round(kbdSlider.value * 100) + "%"
            }
        }

        Kirigami.Separator {
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18n("Session")
        }

        QQC2.Label {
            Kirigami.FormData.label: i18n("Display Config Persistence:")
            text: root.displayConfigScope === "permanent"
                ? i18n("Permanent (Sole-WM Full Shell)")
                : i18n("Session-Only (Windowed Mode)")
        }
    }
}
