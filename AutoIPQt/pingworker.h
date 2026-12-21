#pragma once

#include <QThread>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QMutex>
#include <QWaitCondition>
#include <windows.h>
#include <atomic>

struct NetProfile {
    QString name;
    int ip0, ip1, ip2;
    int mask0, mask1, mask2, mask3;
    int gw0, gw1, gw2, gw3;
    QStringList dns;
    int scanFirst;
    int scanLast;
    bool arpProbe;
    bool autoDetect;
};

class PingWorker : public QThread {
    Q_OBJECT
public:
    explicit PingWorker(QObject *parent = nullptr);
    ~PingWorker();

    void cancel() {
        m_cancelled.store(true);
        QMutexLocker locker(&m_mutex);
        m_cond.wakeAll();
    }

    void reset();
    void answer(bool keep);
    void setProfile(const NetProfile &profile);

    static const QVector<NetProfile>& profiles();
    static QString configSummary(const NetProfile &profile);

protected:
    void run() override;

signals:
    void logMessage(const QString &msg, const QString &color);
    void progress(int value, const QString &status);
    void askUser(const QString &ip, int replies, int total);
    void done(bool success);

private:
    std::atomic<bool> m_cancelled{false};
    QMutex m_mutex;
    QWaitCondition m_cond;
    bool m_waiting = false;
    bool m_keep = false;
    NetProfile m_profile;

    DWORD ipOf(int last) const;
    DWORD gatewayIp() const;

    bool arpProbe(DWORD ip, BYTE mac[6]);
    int  pingCount(DWORD ip, int count, int timeoutMs, int intervalMs);
    bool queryAdapter(const QString &name, DWORD &ifIndex, BYTE mac[8], ULONG &macLen, QString *pcapDev = nullptr, QString *guid = nullptr);
    void purgeNeighbor(DWORD ifIndex, DWORD ip);

    void runAutoDetect();
    bool tryDhcp(QString &ip, QString &mask, QString &gw, QStringList &dns);
    bool applyStaticConfig(const QString &ip, const QString &mask, const QString &gw, const QStringList &dnsServers);

    bool runNetsh(const QString &cmd);
    bool setIP(int newLast);
    bool localHasAddress(DWORD target);
    bool waitForAddress(DWORD target, int maxMs);
    bool linkIsUp(DWORD ifIndex);
    bool addressIsPreferred(DWORD target, DWORD ifIndex, bool &duplicate);
    bool routeToGatewayOk(DWORD ifIndex, DWORD gateway);
    bool waitUntilReady(DWORD target, DWORD gateway, DWORD ifIndex, int maxMs, bool &conflict);
    void flushDns();
    bool confirmOwnership(DWORD target, const BYTE localMac[8], ULONG localMacLen);
    int  verifyBaidu();
};
