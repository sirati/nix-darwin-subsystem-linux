#ifndef KCM_WAYCOMPOSE_HARDWARE_H
#define KCM_WAYCOMPOSE_HARDWARE_H

#include <KQuickConfigModule>

#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVariantMap>

#include <cstdint>

class WaycomposeHardwareKcm : public KQuickConfigModule
{
    Q_OBJECT

    Q_PROPERTY(bool hardwareConnected READ hardwareConnected NOTIFY hardwareConnectedChanged)
    Q_PROPERTY(bool bridgeConnected READ bridgeConnected NOTIFY bridgeConnectedChanged)
    Q_PROPERTY(QString statusMessage READ statusMessage NOTIFY statusMessageChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)

    Q_PROPERTY(bool trueToneSupported READ trueToneSupported NOTIFY capabilitiesChanged)
    Q_PROPERTY(bool trueToneEnabled READ trueToneEnabled NOTIFY capabilitiesChanged)
    Q_PROPERTY(bool nightShiftSupported READ nightShiftSupported NOTIFY capabilitiesChanged)
    Q_PROPERTY(bool nightShiftEnabled READ nightShiftEnabled NOTIFY capabilitiesChanged)
    Q_PROPERTY(double nightShiftStrength READ nightShiftStrength NOTIFY capabilitiesChanged)
    Q_PROPERTY(bool autoBrightnessSupported READ autoBrightnessSupported NOTIFY capabilitiesChanged)
    Q_PROPERTY(bool autoBrightnessEnabled READ autoBrightnessEnabled NOTIFY capabilitiesChanged)
    Q_PROPERTY(bool keyboardBacklightSupported READ keyboardBacklightSupported NOTIFY capabilitiesChanged)
    Q_PROPERTY(double keyboardBacklightLevel READ keyboardBacklightLevel NOTIFY capabilitiesChanged)
    Q_PROPERTY(bool displayPersistencePermanent READ displayPersistencePermanent NOTIFY capabilitiesChanged)
    Q_PROPERTY(QString displayConfigScope READ displayConfigScope NOTIFY capabilitiesChanged)

    Q_PROPERTY(bool decorationsAvailable READ decorationsAvailable NOTIFY bridgeStateChanged)
    Q_PROPERTY(bool extraDecorationsEnabled READ extraDecorationsEnabled NOTIFY bridgeStateChanged)
    Q_PROPERTY(bool soleWmAvailable READ soleWmAvailable NOTIFY bridgeStateChanged)
    Q_PROPERTY(bool soleWmModeEnabled READ soleWmModeEnabled NOTIFY bridgeStateChanged)

public:
    explicit WaycomposeHardwareKcm(QObject *parent, const KPluginMetaData &metaData);
    ~WaycomposeHardwareKcm() override = default;

    void load() override;

    bool hardwareConnected() const { return m_hardwareConnected; }
    bool bridgeConnected() const { return m_bridgeConnected; }
    QString statusMessage() const { return m_statusMessage; }
    QString errorMessage() const { return m_errorMessage; }

    bool trueToneSupported() const { return m_trueToneSupported; }
    bool trueToneEnabled() const { return m_trueToneEnabled; }
    bool nightShiftSupported() const { return m_nightShiftSupported; }
    bool nightShiftEnabled() const { return m_nightShiftEnabled; }
    double nightShiftStrength() const { return m_nightShiftStrength; }
    bool autoBrightnessSupported() const { return m_autoBrightnessSupported; }
    bool autoBrightnessEnabled() const { return m_autoBrightnessEnabled; }
    bool keyboardBacklightSupported() const { return m_keyboardBacklightSupported; }
    double keyboardBacklightLevel() const { return m_keyboardBacklightLevel; }
    bool displayPersistencePermanent() const { return m_displayPersistencePermanent; }
    QString displayConfigScope() const { return m_displayConfigScope; }

    bool decorationsAvailable() const { return m_decorationsAvailable; }
    bool extraDecorationsEnabled() const { return m_extraDecorationsEnabled; }
    bool soleWmAvailable() const { return m_soleWmAvailable; }
    bool soleWmModeEnabled() const { return m_soleWmModeEnabled; }

public Q_SLOTS:
    Q_INVOKABLE void refresh();
    Q_INVOKABLE void setTrueTone(bool enabled);
    Q_INVOKABLE void setNightShift(bool enabled, double strength);
    Q_INVOKABLE void scheduleNightShiftStrength(double strength);
    Q_INVOKABLE void setAutoBrightness(bool enabled);
    Q_INVOKABLE void scheduleKeyboardBacklightLevel(double level);
    Q_INVOKABLE void setKeyboardBacklightLevel(double level);
    Q_INVOKABLE void setExtraDecorations(bool enabled);
    Q_INVOKABLE void setSoleWmMode(bool enabled);
    Q_INVOKABLE void openPermissions();

Q_SIGNALS:
    void hardwareConnectedChanged();
    void bridgeConnectedChanged();
    void statusMessageChanged();
    void errorMessageChanged();
    void capabilitiesChanged();
    void bridgeStateChanged();

private Q_SLOTS:
    void onHardwarePropertiesChanged(const QString &interfaceName,
                                     const QVariantMap &changedProperties,
                                     const QStringList &invalidatedProperties);
    void commitPendingNightShiftStrength();
    void commitPendingKeyboardBacklight();

private:
    void refreshHardwareCapabilities();
    void refreshBridgeState();
    bool applyCapabilitiesJson(const QString &rawJson);
    void setHardwareConnected(bool connected);
    void setBridgeConnected(bool connected);
    void setStatusMessage(const QString &msg);
    void setErrorMessage(const QString &msg);
    static double clampUnit(double value);
    static bool parseScopeIsPermanent(const QString &raw, bool soleWmFallback);
    void launchPermissionsFallback();

    bool m_hardwareConnected = false;
    bool m_bridgeConnected = false;
    QString m_statusMessage;
    QString m_errorMessage;

    bool m_trueToneSupported = false;
    bool m_trueToneEnabled = false;
    bool m_nightShiftSupported = false;
    bool m_nightShiftEnabled = false;
    double m_nightShiftStrength = 0.5;
    bool m_autoBrightnessSupported = false;
    bool m_autoBrightnessEnabled = false;
    bool m_keyboardBacklightSupported = false;
    double m_keyboardBacklightLevel = 0.0;
    bool m_displayPersistencePermanent = false;
    QString m_displayConfigScope = QStringLiteral("session");

    bool m_decorationsAvailable = false;
    bool m_extraDecorationsEnabled = false;
    bool m_soleWmAvailable = false;
    bool m_soleWmModeEnabled = false;

    double m_pendingNightShiftStrength = 0.5;
    double m_pendingKeyboardBacklightLevel = 0.0;
    QTimer m_nightShiftDebounce;
    QTimer m_keyboardBacklightDebounce;

    std::uint64_t m_hardwareRefreshSeq = 0;
    std::uint64_t m_trueToneSeq = 0;
    std::uint64_t m_nightShiftSeq = 0;
    std::uint64_t m_autoBrightnessSeq = 0;
    std::uint64_t m_kbdBacklightSeq = 0;
    std::uint64_t m_decorationsSeq = 0;
    std::uint64_t m_soleWmSeq = 0;
};

#endif // KCM_WAYCOMPOSE_HARDWARE_H
