#define TRANSLATION_DOMAIN "kcm_waycompose_hardware"

#include "kcm_waycompose_hardware.h"

#include <KLocalizedString>
#include <KPluginFactory>

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCall>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QProcess>
#include <QStandardPaths>

#include <cmath>

namespace
{

constexpr int HARDWARE_TIMEOUT_MS = 3000;
constexpr int BRIDGE_TIMEOUT_MS = 1500;
constexpr int NIGHT_SHIFT_DEBOUNCE_MS = 120;
constexpr int KEYBOARD_BACKLIGHT_DEBOUNCE_MS = 80;

const QString HARDWARE_SERVICE = QStringLiteral("org.waycompose.Hardware");
const QString HARDWARE_PATH = QStringLiteral("/org/waycompose/Hardware");
const QString HARDWARE_DISPLAY_IFACE = QStringLiteral("org.waycompose.Hardware.Display");

const QString BRIDGE_SERVICE = QStringLiteral("org.waycompose.MacWindowBridge");
const QString BRIDGE_PATH = QStringLiteral("/org/waycompose/MacWindowBridge");
const QString BRIDGE_IFACE = QStringLiteral("org.waycompose.MacWindowBridge");

const QString DBUS_PROPERTIES_IFACE = QStringLiteral("org.freedesktop.DBus.Properties");

bool readBoolWithFallback(const QJsonObject &obj, const QString &primary, const QString &secondary, bool defaultValue = false)
{
    const QJsonValue v1 = obj.value(primary);
    if (v1.isBool()) {
        return v1.toBool();
    }
    if (!secondary.isEmpty()) {
        const QJsonValue v2 = obj.value(secondary);
        if (v2.isBool()) {
            return v2.toBool();
        }
    }
    return defaultValue;
}

double readDoubleWithFallback(const QJsonObject &obj, const QString &primary, const QString &secondary, double defaultValue = 0.0)
{
    const QJsonValue v1 = obj.value(primary);
    if (v1.isDouble()) {
        const double d = v1.toDouble();
        if (std::isfinite(d)) {
            return d;
        }
    }
    if (!secondary.isEmpty()) {
        const QJsonValue v2 = obj.value(secondary);
        if (v2.isDouble()) {
            const double d = v2.toDouble();
            if (std::isfinite(d)) {
                return d;
            }
        }
    }
    return defaultValue;
}

QString readStringWithFallback(const QJsonObject &obj, const QString &primary, const QString &secondary)
{
    const QJsonValue v1 = obj.value(primary);
    if (v1.isString()) {
        return v1.toString();
    }
    if (!secondary.isEmpty()) {
        const QJsonValue v2 = obj.value(secondary);
        if (v2.isString()) {
            return v2.toString();
        }
    }
    return {};
}

} // namespace

WaycomposeHardwareKcm::WaycomposeHardwareKcm(QObject *parent, const KPluginMetaData &metaData)
    : KQuickConfigModule(parent, metaData)
{
    setButtons(KAbstractConfigModule::NoAdditionalButton);

    m_nightShiftDebounce.setSingleShot(true);
    m_nightShiftDebounce.setInterval(NIGHT_SHIFT_DEBOUNCE_MS);
    connect(&m_nightShiftDebounce, &QTimer::timeout, this, &WaycomposeHardwareKcm::commitPendingNightShiftStrength);

    m_keyboardBacklightDebounce.setSingleShot(true);
    m_keyboardBacklightDebounce.setInterval(KEYBOARD_BACKLIGHT_DEBOUNCE_MS);
    connect(&m_keyboardBacklightDebounce, &QTimer::timeout, this, &WaycomposeHardwareKcm::commitPendingKeyboardBacklight);

    // Event-driven updates when org.waycompose.Hardware emits PropertiesChanged (0% idle CPU).
    QDBusConnection sysBus = QDBusConnection::systemBus();
    if (sysBus.isConnected()) {
        sysBus.connect(HARDWARE_SERVICE,
                       HARDWARE_PATH,
                       DBUS_PROPERTIES_IFACE,
                       QStringLiteral("PropertiesChanged"),
                       this,
                       SLOT(onHardwarePropertiesChanged(QString, QVariantMap, QStringList)));
    }
}

void WaycomposeHardwareKcm::load()
{
    KQuickConfigModule::load();
    refresh();
}

double WaycomposeHardwareKcm::clampUnit(double value)
{
    if (!std::isfinite(value) || value <= 0.0) {
        return 0.0;
    }
    if (value >= 1.0) {
        return 1.0;
    }
    return value;
}

bool WaycomposeHardwareKcm::parseScopeIsPermanent(const QString &raw, bool soleWmFallback)
{
    const QString norm = raw.trimmed().toLower();
    if (norm == QStringLiteral("permanent")
        || norm == QStringLiteral("permanently")
        || norm == QStringLiteral("kcgconfigurepermanently")) {
        return true;
    }
    if (norm == QStringLiteral("session")
        || norm == QStringLiteral("for_session")
        || norm == QStringLiteral("kcgconfigureforsession")) {
        return false;
    }
    return soleWmFallback;
}

void WaycomposeHardwareKcm::setHardwareConnected(bool connected)
{
    if (m_hardwareConnected != connected) {
        m_hardwareConnected = connected;
        Q_EMIT hardwareConnectedChanged();
    }
}

void WaycomposeHardwareKcm::setBridgeConnected(bool connected)
{
    if (m_bridgeConnected != connected) {
        m_bridgeConnected = connected;
        Q_EMIT bridgeConnectedChanged();
    }
}

void WaycomposeHardwareKcm::setStatusMessage(const QString &msg)
{
    if (m_statusMessage != msg) {
        m_statusMessage = msg;
        Q_EMIT statusMessageChanged();
    }
}

void WaycomposeHardwareKcm::setErrorMessage(const QString &msg)
{
    if (m_errorMessage != msg) {
        m_errorMessage = msg;
        Q_EMIT errorMessageChanged();
    }
}

void WaycomposeHardwareKcm::refresh()
{
    setErrorMessage({});
    refreshHardwareCapabilities();
    refreshBridgeState();
}

void WaycomposeHardwareKcm::refreshHardwareCapabilities()
{
    QDBusConnection bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) {
        setHardwareConnected(false);
        setStatusMessage(i18n("Waiting for org.waycompose.Hardware D-Bus service..."));
        return;
    }

    const std::uint64_t seq = ++m_hardwareRefreshSeq;
    QDBusMessage call = QDBusMessage::createMethodCall(
        HARDWARE_SERVICE, HARDWARE_PATH, HARDWARE_DISPLAY_IFACE, QStringLiteral("GetHardwareCapabilities"));
    QDBusPendingCall pending = bus.asyncCall(call, HARDWARE_TIMEOUT_MS);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        if (seq != m_hardwareRefreshSeq) {
            return;
        }
        QDBusPendingReply<QString> reply = *w;
        if (reply.isError()) {
            setHardwareConnected(false);
            setStatusMessage(i18n("Waiting for org.waycompose.Hardware D-Bus service..."));
            setErrorMessage(reply.error().message());
            return;
        }
        if (!applyCapabilitiesJson(reply.value())) {
            setHardwareConnected(false);
            setStatusMessage(i18n("Waiting for org.waycompose.Hardware D-Bus service..."));
            setErrorMessage(i18n("Received malformed hardware capabilities payload"));
            return;
        }
        setHardwareConnected(true);
        setErrorMessage({});
        setStatusMessage(i18n("Connected to Apple CoreBrightness bridge"));
    });
}

bool WaycomposeHardwareKcm::applyCapabilitiesJson(const QString &rawJson)
{
    const QJsonDocument doc = QJsonDocument::fromJson(rawJson.toUtf8());
    if (!doc.isObject()) {
        return false;
    }
    const QJsonObject obj = doc.object();

    m_trueToneSupported = readBoolWithFallback(obj, QStringLiteral("true_tone_supported"), {});
    m_trueToneEnabled = readBoolWithFallback(obj, QStringLiteral("true_tone_enabled"), {});
    m_nightShiftSupported = readBoolWithFallback(obj, QStringLiteral("night_shift_supported"), {});
    m_nightShiftEnabled = readBoolWithFallback(obj, QStringLiteral("night_shift_enabled"), {});
    m_nightShiftStrength = clampUnit(readDoubleWithFallback(obj, QStringLiteral("night_shift_strength"), {}, 0.5));
    m_autoBrightnessSupported = readBoolWithFallback(obj, QStringLiteral("auto_brightness_supported"), {});
    m_autoBrightnessEnabled = readBoolWithFallback(obj, QStringLiteral("auto_brightness_enabled"), {});
    m_keyboardBacklightSupported = readBoolWithFallback(
        obj, QStringLiteral("kbd_backlight_supported"), QStringLiteral("keyboard_backlight_supported"));
    m_keyboardBacklightLevel = clampUnit(readDoubleWithFallback(
        obj, QStringLiteral("kbd_backlight_level"), QStringLiteral("keyboard_backlight_level"), 0.0));

    const bool soleWm = readBoolWithFallback(obj, QStringLiteral("sole_wm_mode"), {});
    const QString scopeRaw = readStringWithFallback(
        obj, QStringLiteral("display_config_scope"), QStringLiteral("display_persistence_mode"));
    m_displayPersistencePermanent = parseScopeIsPermanent(scopeRaw, soleWm);
    m_displayConfigScope = m_displayPersistencePermanent ? QStringLiteral("permanent") : QStringLiteral("session");

    if (!m_soleWmAvailable) {
        m_soleWmModeEnabled = soleWm;
        Q_EMIT bridgeStateChanged();
    }

    Q_EMIT capabilitiesChanged();
    return true;
}

void WaycomposeHardwareKcm::refreshBridgeState()
{
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        setBridgeConnected(false);
        m_decorationsAvailable = false;
        m_soleWmAvailable = false;
        Q_EMIT bridgeStateChanged();
        return;
    }

    {
        const std::uint64_t seq = ++m_decorationsSeq;
        QDBusMessage call = QDBusMessage::createMethodCall(
            BRIDGE_SERVICE, BRIDGE_PATH, BRIDGE_IFACE, QStringLiteral("GetMacosDecorations"));
        QDBusPendingCall pending = bus.asyncCall(call, BRIDGE_TIMEOUT_MS);
        auto *watcher = new QDBusPendingCallWatcher(pending, this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq](QDBusPendingCallWatcher *w) {
            w->deleteLater();
            if (seq != m_decorationsSeq) {
                return;
            }
            QDBusPendingReply<bool> reply = *w;
            if (reply.isError()) {
                m_decorationsAvailable = false;
                if (!m_soleWmAvailable) {
                    setBridgeConnected(false);
                }
            } else {
                m_decorationsAvailable = true;
                m_extraDecorationsEnabled = reply.value();
                setBridgeConnected(true);
            }
            Q_EMIT bridgeStateChanged();
        });
    }

    {
        const std::uint64_t seq = ++m_soleWmSeq;
        QDBusMessage call = QDBusMessage::createMethodCall(
            BRIDGE_SERVICE, BRIDGE_PATH, BRIDGE_IFACE, QStringLiteral("GetSoleWmMode"));
        QDBusPendingCall pending = bus.asyncCall(call, BRIDGE_TIMEOUT_MS);
        auto *watcher = new QDBusPendingCallWatcher(pending, this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq](QDBusPendingCallWatcher *w) {
            w->deleteLater();
            if (seq != m_soleWmSeq) {
                return;
            }
            QDBusPendingReply<bool> reply = *w;
            if (reply.isError()) {
                m_soleWmAvailable = false;
                if (!m_decorationsAvailable) {
                    setBridgeConnected(false);
                }
            } else {
                m_soleWmAvailable = true;
                m_soleWmModeEnabled = reply.value();
                setBridgeConnected(true);
            }
            Q_EMIT bridgeStateChanged();
        });
    }
}

void WaycomposeHardwareKcm::onHardwarePropertiesChanged(const QString &interfaceName,
                                                        const QVariantMap &changedProperties,
                                                        const QStringList &invalidatedProperties)
{
    if (interfaceName != HARDWARE_DISPLAY_IFACE) {
        return;
    }
    if (!invalidatedProperties.isEmpty()) {
        refreshHardwareCapabilities();
        return;
    }

    bool changed = false;
    auto updateBool = [&](const QString &key, bool &target) {
        const auto it = changedProperties.constFind(key);
        if (it != changedProperties.constEnd()) {
            const bool val = it.value().toBool();
            if (target != val) {
                target = val;
                changed = true;
            }
        }
    };
    auto updateDouble = [&](const QString &key, double &target) {
        const auto it = changedProperties.constFind(key);
        if (it != changedProperties.constEnd()) {
            bool ok = false;
            const double raw = it.value().toDouble(&ok);
            if (!ok || !std::isfinite(raw)) {
                return;
            }
            const double val = clampUnit(raw);
            if (std::abs(target - val) > 1e-6) {
                target = val;
                changed = true;
            }
        }
    };

    updateBool(QStringLiteral("TrueToneSupported"), m_trueToneSupported);
    updateBool(QStringLiteral("TrueToneEnabled"), m_trueToneEnabled);
    updateBool(QStringLiteral("NightShiftSupported"), m_nightShiftSupported);
    updateBool(QStringLiteral("NightShiftEnabled"), m_nightShiftEnabled);
    updateDouble(QStringLiteral("NightShiftStrength"), m_nightShiftStrength);
    updateBool(QStringLiteral("AutoBrightnessSupported"), m_autoBrightnessSupported);
    updateBool(QStringLiteral("AutoBrightnessEnabled"), m_autoBrightnessEnabled);
    updateBool(QStringLiteral("KeyboardBacklightSupported"), m_keyboardBacklightSupported);
    updateDouble(QStringLiteral("KeyboardBacklightLevel"), m_keyboardBacklightLevel);

    const auto scopeIt = changedProperties.constFind(QStringLiteral("DisplayConfigScope"));
    if (scopeIt != changedProperties.constEnd()) {
        const bool permanent = parseScopeIsPermanent(scopeIt.value().toString(), m_soleWmModeEnabled);
        if (m_displayPersistencePermanent != permanent) {
            m_displayPersistencePermanent = permanent;
            m_displayConfigScope = permanent ? QStringLiteral("permanent") : QStringLiteral("session");
            changed = true;
        }
    }

    if (changed) {
        setHardwareConnected(true);
        Q_EMIT capabilitiesChanged();
    }
}

void WaycomposeHardwareKcm::setTrueTone(bool enabled)
{
    QDBusConnection bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) {
        Q_EMIT capabilitiesChanged();
        return;
    }

    const std::uint64_t seq = ++m_trueToneSeq;
    QDBusMessage call = QDBusMessage::createMethodCall(
        HARDWARE_SERVICE, HARDWARE_PATH, HARDWARE_DISPLAY_IFACE, QStringLiteral("SetTrueTone"));
    call.setArguments({enabled});
    QDBusPendingCall pending = bus.asyncCall(call, HARDWARE_TIMEOUT_MS);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        if (seq != m_trueToneSeq) {
            return;
        }
        QDBusPendingReply<bool> reply = *w;
        if (reply.isError()) {
            setErrorMessage(reply.error().message());
            Q_EMIT capabilitiesChanged();
            return;
        }
        m_trueToneEnabled = reply.value();
        setErrorMessage({});
        setStatusMessage(i18n("Hardware setting updated"));
        Q_EMIT capabilitiesChanged();
    });
}

void WaycomposeHardwareKcm::setNightShift(bool enabled, double strength)
{
    m_nightShiftDebounce.stop();
    const double clamped = clampUnit(strength);

    QDBusConnection bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) {
        Q_EMIT capabilitiesChanged();
        return;
    }

    const std::uint64_t seq = ++m_nightShiftSeq;
    QDBusMessage call = QDBusMessage::createMethodCall(
        HARDWARE_SERVICE, HARDWARE_PATH, HARDWARE_DISPLAY_IFACE, QStringLiteral("SetNightShift"));
    call.setArguments({enabled, clamped});
    QDBusPendingCall pending = bus.asyncCall(call, HARDWARE_TIMEOUT_MS);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq, clamped](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        if (seq != m_nightShiftSeq) {
            return;
        }
        QDBusPendingReply<bool> reply = *w;
        if (reply.isError()) {
            setErrorMessage(reply.error().message());
            Q_EMIT capabilitiesChanged();
            return;
        }
        m_nightShiftEnabled = reply.value();
        m_nightShiftStrength = clamped;
        setErrorMessage({});
        setStatusMessage(i18n("Hardware setting updated"));
        Q_EMIT capabilitiesChanged();
    });
}

void WaycomposeHardwareKcm::scheduleNightShiftStrength(double strength)
{
    m_pendingNightShiftStrength = clampUnit(strength);
    m_nightShiftStrength = m_pendingNightShiftStrength;
    m_nightShiftDebounce.start();
}

void WaycomposeHardwareKcm::commitPendingNightShiftStrength()
{
    setNightShift(m_nightShiftEnabled, m_pendingNightShiftStrength);
}

void WaycomposeHardwareKcm::setAutoBrightness(bool enabled)
{
    QDBusConnection bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) {
        Q_EMIT capabilitiesChanged();
        return;
    }

    const std::uint64_t seq = ++m_autoBrightnessSeq;
    QDBusMessage call = QDBusMessage::createMethodCall(
        HARDWARE_SERVICE, HARDWARE_PATH, HARDWARE_DISPLAY_IFACE, QStringLiteral("SetAutoBrightness"));
    call.setArguments({enabled});
    QDBusPendingCall pending = bus.asyncCall(call, HARDWARE_TIMEOUT_MS);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        if (seq != m_autoBrightnessSeq) {
            return;
        }
        QDBusPendingReply<bool> reply = *w;
        if (reply.isError()) {
            setErrorMessage(reply.error().message());
            Q_EMIT capabilitiesChanged();
            return;
        }
        m_autoBrightnessEnabled = reply.value();
        setErrorMessage({});
        setStatusMessage(i18n("Hardware setting updated"));
        Q_EMIT capabilitiesChanged();
    });
}

void WaycomposeHardwareKcm::scheduleKeyboardBacklightLevel(double level)
{
    m_pendingKeyboardBacklightLevel = clampUnit(level);
    m_keyboardBacklightLevel = m_pendingKeyboardBacklightLevel;
    m_keyboardBacklightDebounce.start();
}

void WaycomposeHardwareKcm::commitPendingKeyboardBacklight()
{
    setKeyboardBacklightLevel(m_pendingKeyboardBacklightLevel);
}

void WaycomposeHardwareKcm::setKeyboardBacklightLevel(double level)
{
    m_keyboardBacklightDebounce.stop();
    const double clamped = clampUnit(level);

    QDBusConnection bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) {
        Q_EMIT capabilitiesChanged();
        return;
    }

    const std::uint64_t seq = ++m_kbdBacklightSeq;
    QDBusMessage call = QDBusMessage::createMethodCall(
        HARDWARE_SERVICE, HARDWARE_PATH, HARDWARE_DISPLAY_IFACE, QStringLiteral("SetKeyboardBacklight"));
    call.setArguments({clamped});
    QDBusPendingCall pending = bus.asyncCall(call, HARDWARE_TIMEOUT_MS);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        if (seq != m_kbdBacklightSeq) {
            return;
        }
        QDBusPendingReply<double> reply = *w;
        if (reply.isError()) {
            setErrorMessage(reply.error().message());
            Q_EMIT capabilitiesChanged();
            return;
        }
        m_keyboardBacklightLevel = clampUnit(reply.value());
        setErrorMessage({});
        setStatusMessage(i18n("Hardware setting updated"));
        Q_EMIT capabilitiesChanged();
    });
}

void WaycomposeHardwareKcm::setExtraDecorations(bool enabled)
{
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        Q_EMIT bridgeStateChanged();
        return;
    }

    const std::uint64_t seq = ++m_decorationsSeq;
    QDBusMessage call = QDBusMessage::createMethodCall(
        BRIDGE_SERVICE, BRIDGE_PATH, BRIDGE_IFACE, QStringLiteral("SetMacosDecorations"));
    call.setArguments({enabled ? QStringLiteral("on") : QStringLiteral("off")});
    QDBusPendingCall pending = bus.asyncCall(call, BRIDGE_TIMEOUT_MS);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        if (seq != m_decorationsSeq) {
            return;
        }
        QDBusPendingReply<bool> reply = *w;
        if (reply.isError()) {
            setErrorMessage(reply.error().message());
            Q_EMIT bridgeStateChanged();
            return;
        }
        m_extraDecorationsEnabled = reply.value();
        setErrorMessage({});
        setStatusMessage(i18n("Hardware setting updated"));
        Q_EMIT bridgeStateChanged();
    });
}

void WaycomposeHardwareKcm::setSoleWmMode(bool enabled)
{
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        Q_EMIT bridgeStateChanged();
        return;
    }

    const std::uint64_t seq = ++m_soleWmSeq;
    QDBusMessage call = QDBusMessage::createMethodCall(
        BRIDGE_SERVICE, BRIDGE_PATH, BRIDGE_IFACE, QStringLiteral("SetSoleWmMode"));
    call.setArguments({enabled});
    QDBusPendingCall pending = bus.asyncCall(call, BRIDGE_TIMEOUT_MS);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        if (seq != m_soleWmSeq) {
            return;
        }
        QDBusPendingReply<bool> reply = *w;
        if (reply.isError()) {
            setErrorMessage(reply.error().message());
            Q_EMIT bridgeStateChanged();
            return;
        }
        m_soleWmModeEnabled = reply.value();
        m_displayPersistencePermanent = m_soleWmModeEnabled;
        m_displayConfigScope = m_displayPersistencePermanent ? QStringLiteral("permanent") : QStringLiteral("session");
        setErrorMessage({});
        setStatusMessage(i18n("Hardware setting updated"));
        Q_EMIT bridgeStateChanged();
        Q_EMIT capabilitiesChanged();
    });
}

void WaycomposeHardwareKcm::launchPermissionsFallback()
{
    QString exe = QStandardPaths::findExecutable(QStringLiteral("waycompose-macos-apps-manager"));
    if (exe.isEmpty()) {
        exe = QStringLiteral("/usr/bin/waycompose-macos-apps-manager");
    }
    if (!QProcess::startDetached(exe, {QStringLiteral("--tab"), QStringLiteral("permissions")})) {
        setErrorMessage(i18n("Failed to launch Waycompose permissions manager"));
    }
}

void WaycomposeHardwareKcm::openPermissions()
{
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        launchPermissionsFallback();
        return;
    }

    QDBusMessage call = QDBusMessage::createMethodCall(
        BRIDGE_SERVICE, BRIDGE_PATH, BRIDGE_IFACE, QStringLiteral("OpenPermissionsChecklist"));
    QDBusPendingCall pending = bus.asyncCall(call, BRIDGE_TIMEOUT_MS);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        QDBusPendingReply<> reply = *w;
        if (reply.isError()) {
            launchPermissionsFallback();
        }
    });
}

K_PLUGIN_CLASS_WITH_JSON(WaycomposeHardwareKcm, "kcm_waycompose_hardware.json")

#include "kcm_waycompose_hardware.moc"
