import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kcmutils as KCM
import org.kde.kirigami as Kirigami
import org.kde.kirigamiaddons.formcard as FormCard

KCM.SimpleKCM {
    id: root

    implicitWidth: Kirigami.Units.gridUnit * 34
    implicitHeight: Kirigami.Units.gridUnit * 32

    topPadding: 0
    leftPadding: 0
    rightPadding: 0

    KCM.ConfigModule.buttons: KCM.ConfigModule.NoAdditionalButton

    actions: [
        Kirigami.Action {
            icon.name: "view-refresh"
            text: i18n("Refresh")
            onTriggered: kcm.refresh()
        }
    ]

    ColumnLayout {
        spacing: 0

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.largeSpacing
            type: !kcm.hardwareConnected ? Kirigami.MessageType.Warning : Kirigami.MessageType.Error
            visible: !kcm.hardwareConnected || kcm.errorMessage.length > 0
            text: !kcm.hardwareConnected
                ? (kcm.statusMessage.length > 0
                    ? kcm.statusMessage
                    : i18n("Waiting for org.waycompose.Hardware D-Bus service..."))
                : kcm.errorMessage
            actions: [
                Kirigami.Action {
                    icon.name: "view-refresh"
                    text: i18n("Retry")
                    onTriggered: kcm.refresh()
                }
            ]
        }

        FormCard.FormHeader {
            title: i18n("Display")
        }

        FormCard.FormCard {
            FormCard.FormSwitchDelegate {
                id: trueToneSwitch
                text: i18n("True Tone")
                description: kcm.trueToneSupported
                    ? i18n("Automatically adapt display color balance to ambient lighting")
                    : i18n("Unavailable on this display or macOS version")
                enabled: kcm.hardwareConnected && kcm.trueToneSupported
                onToggled: kcm.setTrueTone(checked)

                Binding {
                    target: trueToneSwitch
                    property: "checked"
                    value: kcm.trueToneEnabled
                }
            }

            FormCard.FormDelegateSeparator {
                above: trueToneSwitch
                below: nightShiftSwitch
            }

            FormCard.FormSwitchDelegate {
                id: nightShiftSwitch
                text: i18n("Night Shift")
                description: kcm.nightShiftSupported
                    ? i18n("Shift display colors toward the warmer end of the spectrum")
                    : i18n("Unavailable on this display or macOS version")
                enabled: kcm.hardwareConnected && kcm.nightShiftSupported
                onToggled: kcm.setNightShift(checked, nightShiftSlider.value)

                Binding {
                    target: nightShiftSwitch
                    property: "checked"
                    value: kcm.nightShiftEnabled
                }
            }

            FormCard.FormDelegateSeparator {
                above: nightShiftSwitch
                below: nightShiftStrengthDelegate
            }

            FormCard.AbstractFormDelegate {
                id: nightShiftStrengthDelegate
                background: null
                focusPolicy: Qt.NoFocus
                enabled: kcm.hardwareConnected && kcm.nightShiftSupported

                contentItem: ColumnLayout {
                    spacing: Kirigami.Units.smallSpacing

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.Label {
                            Layout.fillWidth: true
                            text: i18n("Color Temperature (Warmth)")
                            elide: Text.ElideRight
                            color: nightShiftStrengthDelegate.enabled
                                ? Kirigami.Theme.textColor
                                : Kirigami.Theme.disabledTextColor
                        }

                        QQC2.Label {
                            text: Math.round(nightShiftSlider.value * 100) + "%"
                            color: nightShiftStrengthDelegate.enabled
                                ? Kirigami.Theme.textColor
                                : Kirigami.Theme.disabledTextColor
                        }
                    }

                    QQC2.Slider {
                        id: nightShiftSlider
                        Layout.fillWidth: true
                        from: 0.0
                        to: 1.0
                        stepSize: 0.01
                        onMoved: kcm.scheduleNightShiftStrength(value)

                        Binding {
                            target: nightShiftSlider
                            property: "value"
                            value: kcm.nightShiftStrength
                            when: !nightShiftSlider.pressed
                        }
                    }
                }
            }

            FormCard.FormDelegateSeparator {
                above: nightShiftStrengthDelegate
                below: autoBrightnessSwitch
            }

            FormCard.FormSwitchDelegate {
                id: autoBrightnessSwitch
                text: i18n("Auto-Brightness")
                description: kcm.autoBrightnessSupported
                    ? i18n("Automatically adjust display brightness using the ambient light sensor")
                    : i18n("Unavailable on this display or macOS version")
                enabled: kcm.hardwareConnected && kcm.autoBrightnessSupported
                onToggled: kcm.setAutoBrightness(checked)

                Binding {
                    target: autoBrightnessSwitch
                    property: "checked"
                    value: kcm.autoBrightnessEnabled
                }
            }
        }

        FormCard.FormHeader {
            title: i18n("Keyboard")
        }

        FormCard.FormCard {
            FormCard.AbstractFormDelegate {
                id: kbdBacklightDelegate
                background: null
                focusPolicy: Qt.NoFocus
                enabled: kcm.hardwareConnected && kcm.keyboardBacklightSupported

                contentItem: ColumnLayout {
                    spacing: Kirigami.Units.smallSpacing

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.Label {
                            Layout.fillWidth: true
                            text: i18n("Keyboard Backlight")
                            elide: Text.ElideRight
                            color: kbdBacklightDelegate.enabled
                                ? Kirigami.Theme.textColor
                                : Kirigami.Theme.disabledTextColor
                        }

                        QQC2.Label {
                            text: Math.round(kbdBacklightSlider.value * 100) + "%"
                            color: kbdBacklightDelegate.enabled
                                ? Kirigami.Theme.textColor
                                : Kirigami.Theme.disabledTextColor
                        }
                    }

                    QQC2.Slider {
                        id: kbdBacklightSlider
                        Layout.fillWidth: true
                        from: 0.0
                        to: 1.0
                        stepSize: 0.01
                        onMoved: kcm.scheduleKeyboardBacklightLevel(value)

                        Binding {
                            target: kbdBacklightSlider
                            property: "value"
                            value: kcm.keyboardBacklightLevel
                            when: !kbdBacklightSlider.pressed
                        }
                    }

                    QQC2.Label {
                        Layout.fillWidth: true
                        wrapMode: Text.Wrap
                        text: kcm.keyboardBacklightSupported
                            ? i18n("Adjust built-in Apple keyboard backlight brightness")
                            : i18n("Unavailable on this display or macOS version")
                        color: Kirigami.Theme.disabledTextColor
                    }
                }
            }
        }

        FormCard.FormHeader {
            title: i18n("Session & Integration")
        }

        FormCard.FormCard {
            FormCard.FormTextDelegate {
                id: scopeDelegate
                text: i18n("Display Configuration Persistence")
                description: kcm.displayPersistencePermanent
                    ? i18n("Permanent (Sole-WM Full Shell): display changes persist across logins (kCGConfigurePermanently)")
                    : i18n("Session-Only (Windowed Mode): display changes revert when the session ends (kCGConfigureForSession)")
            }

            FormCard.FormDelegateSeparator {
                above: scopeDelegate
                below: decorationsSwitch
            }

            FormCard.FormSwitchDelegate {
                id: decorationsSwitch
                text: i18n("Extra Window Decorations")
                description: i18n("Show extra Linux compositor window frame around macOS apps")
                enabled: kcm.bridgeConnected && kcm.decorationsAvailable
                onToggled: kcm.setExtraDecorations(checked)

                Binding {
                    target: decorationsSwitch
                    property: "checked"
                    value: kcm.extraDecorationsEnabled
                }
            }

            FormCard.FormDelegateSeparator {
                above: decorationsSwitch
                below: soleWmSwitch
            }

            FormCard.FormSwitchDelegate {
                id: soleWmSwitch
                text: i18n("Full-Shell Mode")
                description: i18n("Run Plasma as the sole window manager with persistent macOS display configuration")
                enabled: kcm.bridgeConnected && kcm.soleWmAvailable
                onToggled: kcm.setSoleWmMode(checked)

                Binding {
                    target: soleWmSwitch
                    property: "checked"
                    value: kcm.soleWmModeEnabled
                }
            }

            FormCard.FormDelegateSeparator {
                above: soleWmSwitch
                below: permissionsButton
            }

            FormCard.FormButtonDelegate {
                id: permissionsButton
                icon.name: "security-high"
                text: i18n("Open Permissions")
                description: i18n("Review Accessibility, Screen Recording, Camera, Bluetooth, Location, and Touch ID")
                onClicked: kcm.openPermissions()
            }
        }

        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: Kirigami.Units.largeSpacing
        }
    }
}
