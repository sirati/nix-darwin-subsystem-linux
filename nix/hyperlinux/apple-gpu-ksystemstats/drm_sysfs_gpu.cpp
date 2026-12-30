// Pure Linux ksystemstats SensorPlugin for generic DRM sysfs GPU telemetry.
// Reads standard Linux DRM sysfs attributes under /sys/class/drm/card*/device/:
//   vendor, gpu_busy_percent, mem_info_vram_used, mem_info_vram_total,
//   product_name, uevent.

#include <QDir>
#include <QFile>
#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QVariant>

#include <KPluginFactory>
#include <ksysguard/formatter/Unit.h>
#include <ksysguard/systemstats/SensorContainer.h>
#include <ksysguard/systemstats/SensorObject.h>
#include <ksysguard/systemstats/SensorPlugin.h>
#include <ksysguard/systemstats/SensorProperty.h>

#include <algorithm>
#include <cmath>
#include <limits>

namespace
{

constexpr unsigned int VENDOR_AMD = 0x1002;
constexpr unsigned int VENDOR_INTEL = 0x8086;
constexpr unsigned int VENDOR_NVIDIA = 0x10de;
constexpr qint64 MAX_SYSFS_READ_BYTES = 65536;

qulonglong saturatingAddU64(qulonglong a, qulonglong b)
{
    const qulonglong maxVal = std::numeric_limits<qulonglong>::max();
    return (b > maxVal - a) ? maxVal : (a + b);
}

QString readTrimmedFile(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }
    return QString::fromUtf8(file.read(MAX_SYSFS_READ_BYTES)).trimmed();
}

bool readU64File(const QString &path, qulonglong &out)
{
    const QString text = readTrimmedFile(path);
    if (text.isEmpty()) {
        return false;
    }
    bool ok = false;
    const qulonglong val = text.toULongLong(&ok, 0);
    if (!ok) {
        return false;
    }
    out = val;
    return true;
}

bool readDoubleFile(const QString &path, double &out)
{
    const QString text = readTrimmedFile(path);
    if (text.isEmpty()) {
        return false;
    }
    bool ok = false;
    const double val = text.toDouble(&ok);
    if (!ok || !std::isfinite(val)) {
        return false;
    }
    out = val;
    return true;
}

QString resolveGpuDisplayName(const QString &deviceDir, int index)
{
    const QString productName = readTrimmedFile(deviceDir + QStringLiteral("/product_name"));
    if (!productName.isEmpty()) {
        return productName;
    }

    const QString uevent = readTrimmedFile(deviceDir + QStringLiteral("/uevent"));
    if (!uevent.isEmpty()) {
        QString pciId;
        QString driver;
        const QStringList lines = uevent.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        for (const QString &line : lines) {
            if (line.startsWith(QStringLiteral("PCI_ID="))) {
                pciId = line.mid(7).trimmed();
            } else if (line.startsWith(QStringLiteral("DRIVER="))) {
                driver = line.mid(7).trimmed();
            }
        }
        if (!driver.isEmpty() && !pciId.isEmpty()) {
            return QStringLiteral("%1 (%2)").arg(driver, pciId);
        }
        if (!driver.isEmpty()) {
            return driver;
        }
        if (!pciId.isEmpty()) {
            return QStringLiteral("GPU %1 (%2)").arg(index).arg(pciId);
        }
    }

    return QStringLiteral("GPU %1").arg(index);
}

struct DrmCardEntry {
    int index = 0;
    QString deviceDir;
    QString displayName;
    KSysGuard::SensorObject *object = nullptr;
    KSysGuard::SensorProperty *nameProp = nullptr;
    KSysGuard::SensorProperty *usageProp = nullptr;
    KSysGuard::SensorProperty *usedVramProp = nullptr;
    KSysGuard::SensorProperty *totalVramProp = nullptr;
};

} // namespace

class DrmSysfsGpuPlugin : public KSysGuard::SensorPlugin
{
    Q_OBJECT

public:
    DrmSysfsGpuPlugin(QObject *parent, const QVariantList &args)
        : KSysGuard::SensorPlugin(parent, args)
    {
        discoverCards();
    }

    QString providerName() const override
    {
        return QStringLiteral("drm_sysfs_gpu");
    }

    void update() override
    {
        if (m_cards.isEmpty()) {
            return;
        }

        bool anySubscribed = (m_allUsage && m_allUsage->isSubscribed())
                             || (m_allUsedVram && m_allUsedVram->isSubscribed())
                             || (m_allTotalVram && m_allTotalVram->isSubscribed());
        if (!anySubscribed) {
            for (const DrmCardEntry &card : m_cards) {
                if (card.object && card.object->isSubscribed()) {
                    anySubscribed = true;
                    break;
                }
            }
        }
        if (!anySubscribed) {
            return;
        }

        double totalUsage = 0.0;
        int usageCount = 0;
        qulonglong sumUsedVram = 0;
        int usedCount = 0;
        qulonglong sumTotalVram = 0;
        int totalCount = 0;

        for (const DrmCardEntry &card : m_cards) {
            double busy = 0.0;
            if (readDoubleFile(card.deviceDir + QStringLiteral("/gpu_busy_percent"), busy)) {
                busy = std::clamp(busy, 0.0, 100.0);
                card.usageProp->setValue(busy);
                totalUsage += busy;
                ++usageCount;
            }

            qulonglong usedVram = 0;
            if (readU64File(card.deviceDir + QStringLiteral("/mem_info_vram_used"), usedVram)) {
                card.usedVramProp->setValue(usedVram);
                sumUsedVram = saturatingAddU64(sumUsedVram, usedVram);
                ++usedCount;
            }

            qulonglong totalVram = 0;
            if (readU64File(card.deviceDir + QStringLiteral("/mem_info_vram_total"), totalVram)) {
                card.totalVramProp->setValue(totalVram);
                sumTotalVram = saturatingAddU64(sumTotalVram, totalVram);
                ++totalCount;
            }
        }

        if (m_allUsage && usageCount > 0) {
            m_allUsage->setValue(totalUsage / static_cast<double>(usageCount));
        }
        if (m_allUsedVram && usedCount > 0) {
            m_allUsedVram->setValue(sumUsedVram);
        }
        if (m_allTotalVram && totalCount > 0) {
            m_allTotalVram->setValue(sumTotalVram);
        }
    }

private:
    void discoverCards()
    {
        QDir drmDir(QStringLiteral("/sys/class/drm"));
        if (!drmDir.exists()) {
            return;
        }

        const QRegularExpression cardRe(QStringLiteral("^card(\\d+)$"));
        QStringList entries = drmDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);

        struct Candidate {
            qulonglong index;
            QString deviceDir;
        };
        QList<Candidate> candidates;

        for (const QString &entry : entries) {
            const QRegularExpressionMatch match = cardRe.match(entry);
            if (!match.hasMatch()) {
                continue;
            }
            bool indexOk = false;
            const qulonglong cardIndex = match.captured(1).toULongLong(&indexOk);
            if (!indexOk) {
                continue;
            }

            const QString deviceDir = drmDir.filePath(entry + QStringLiteral("/device"));
            if (!QDir(deviceDir).exists()) {
                continue;
            }

            // Defer standard AMD / Intel / NVIDIA GPUs to upstream ksystemstats_plugin_gpu.
            qulonglong vendor = 0;
            if (readU64File(deviceDir + QStringLiteral("/vendor"), vendor)) {
                if (vendor == VENDOR_AMD || vendor == VENDOR_INTEL || vendor == VENDOR_NVIDIA) {
                    continue;
                }
            }

            const bool hasBusy = QFile::exists(deviceDir + QStringLiteral("/gpu_busy_percent"));
            const bool hasVram = QFile::exists(deviceDir + QStringLiteral("/mem_info_vram_total"));
            if (!hasBusy && !hasVram) {
                continue;
            }

            candidates.push_back(Candidate{cardIndex, deviceDir});
        }

        if (candidates.isEmpty()) {
            return;
        }

        std::sort(candidates.begin(), candidates.end(), [](const Candidate &a, const Candidate &b) {
            return a.index < b.index;
        });

        m_container = new KSysGuard::SensorContainer(QStringLiteral("gpu"), QStringLiteral("GPU"), this);

        m_allObject = new KSysGuard::SensorObject(QStringLiteral("all"), QStringLiteral("All GPUs"), m_container);

        m_allTotalVram = new KSysGuard::SensorProperty(QStringLiteral("totalVram"), QStringLiteral("All GPUs Total Memory"), 0ULL, m_allObject);
        m_allTotalVram->setShortName(QStringLiteral("Total Memory"));
        m_allTotalVram->setUnit(KSysGuard::UnitByte);
        m_allTotalVram->setVariantType(QVariant::ULongLong);

        m_allUsedVram = new KSysGuard::SensorProperty(QStringLiteral("usedVram"), QStringLiteral("All GPUs Used Memory"), 0ULL, m_allObject);
        m_allUsedVram->setShortName(QStringLiteral("Used Memory"));
        m_allUsedVram->setUnit(KSysGuard::UnitByte);
        m_allUsedVram->setVariantType(QVariant::ULongLong);
        m_allUsedVram->setMin(0);
        m_allUsedVram->setMax(m_allTotalVram);

        m_allUsage = new KSysGuard::SensorProperty(QStringLiteral("usage"), QStringLiteral("All GPUs Usage"), 0.0, m_allObject);
        m_allUsage->setShortName(QStringLiteral("Usage"));
        m_allUsage->setUnit(KSysGuard::UnitPercent);
        m_allUsage->setVariantType(QVariant::Double);
        m_allUsage->setMin(0);
        m_allUsage->setMax(100);

        qulonglong initialTotalVram = 0;
        qulonglong initialUsedVram = 0;
        double initialBusySum = 0.0;
        int initialBusyCount = 0;

        for (int i = 0; i < candidates.size(); ++i) {
            const Candidate &cand = candidates.at(i);
            DrmCardEntry card;
            card.index = i;
            card.deviceDir = cand.deviceDir;
            card.displayName = resolveGpuDisplayName(cand.deviceDir, i);

            card.object = new KSysGuard::SensorObject(QStringLiteral("gpu%1").arg(i), card.displayName, m_container);

            card.nameProp = new KSysGuard::SensorProperty(QStringLiteral("name"), QStringLiteral("Name"), card.displayName, card.object);
            card.nameProp->setVariantType(QVariant::String);

            qulonglong cardTotalVram = 0;
            readU64File(cand.deviceDir + QStringLiteral("/mem_info_vram_total"), cardTotalVram);
            card.totalVramProp = new KSysGuard::SensorProperty(QStringLiteral("totalVram"), QStringLiteral("Total Video Memory"), cardTotalVram, card.object);
            card.totalVramProp->setShortName(QStringLiteral("Total Memory"));
            card.totalVramProp->setUnit(KSysGuard::UnitByte);
            card.totalVramProp->setVariantType(QVariant::ULongLong);
            initialTotalVram = saturatingAddU64(initialTotalVram, cardTotalVram);

            qulonglong cardUsedVram = 0;
            readU64File(cand.deviceDir + QStringLiteral("/mem_info_vram_used"), cardUsedVram);
            card.usedVramProp = new KSysGuard::SensorProperty(QStringLiteral("usedVram"), QStringLiteral("Used Video Memory"), cardUsedVram, card.object);
            card.usedVramProp->setShortName(QStringLiteral("Used Memory"));
            card.usedVramProp->setUnit(KSysGuard::UnitByte);
            card.usedVramProp->setVariantType(QVariant::ULongLong);
            card.usedVramProp->setMin(0);
            card.usedVramProp->setMax(card.totalVramProp);
            initialUsedVram = saturatingAddU64(initialUsedVram, cardUsedVram);

            double cardBusy = 0.0;
            if (readDoubleFile(cand.deviceDir + QStringLiteral("/gpu_busy_percent"), cardBusy)) {
                cardBusy = std::clamp(cardBusy, 0.0, 100.0);
                initialBusySum += cardBusy;
                ++initialBusyCount;
            }
            card.usageProp = new KSysGuard::SensorProperty(QStringLiteral("usage"), QStringLiteral("Usage"), cardBusy, card.object);
            card.usageProp->setShortName(QStringLiteral("Usage"));
            card.usageProp->setUnit(KSysGuard::UnitPercent);
            card.usageProp->setVariantType(QVariant::Double);
            card.usageProp->setMin(0);
            card.usageProp->setMax(100);

            m_cards.push_back(card);
        }

        m_allTotalVram->setValue(initialTotalVram);
        m_allUsedVram->setValue(initialUsedVram);
        if (initialBusyCount > 0) {
            m_allUsage->setValue(initialBusySum / static_cast<double>(initialBusyCount));
        }
    }

    KSysGuard::SensorContainer *m_container = nullptr;
    KSysGuard::SensorObject *m_allObject = nullptr;
    KSysGuard::SensorProperty *m_allUsage = nullptr;
    KSysGuard::SensorProperty *m_allUsedVram = nullptr;
    KSysGuard::SensorProperty *m_allTotalVram = nullptr;
    QList<DrmCardEntry> m_cards;
};

K_PLUGIN_FACTORY_WITH_JSON(DrmSysfsGpuPluginFactory, "metadata.json", registerPlugin<DrmSysfsGpuPlugin>();)

#include "drm_sysfs_gpu.moc"
