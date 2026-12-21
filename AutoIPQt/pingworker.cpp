#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <icmpapi.h>
#include "pingworker.h"
#include <QProcess>
#include <QByteArray>
#include <QStringList>
#include <QVector>
#include <QList>
#include <QSet>
#include <QHash>
#include <QRegularExpression>
#include <QRandomGenerator>
#include <QElapsedTimer>
#include <atomic>
#include <thread>
#include <vector>
#include <cstring>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

static const char *ADAPTER_NAME = "以太网";

const QVector<NetProfile>& PingWorker::profiles() {
    static const QVector<NetProfile> data = [] {
        QVector<NetProfile> v;

        NetProfile cls;
        cls.name = QStringLiteral("教室");
        cls.ip0 = 10; cls.ip1 = 172; cls.ip2 = 201;
        cls.mask0 = 255; cls.mask1 = 255; cls.mask2 = 254; cls.mask3 = 0;
        cls.gw0 = 10; cls.gw1 = 172; cls.gw2 = 201; cls.gw3 = 254;
        cls.dns = QStringList() << "10.1.0.62";
        cls.scanFirst = 1; cls.scanLast = 253;
        cls.arpProbe = true;
        cls.autoDetect = false;
        v.append(cls);

        NetProfile lab;
        lab.name = QStringLiteral("实训室");
        lab.ip0 = 10; lab.ip1 = 18; lab.ip2 = 5;
        lab.mask0 = 255; lab.mask1 = 255; lab.mask2 = 255; lab.mask3 = 0;
        lab.gw0 = 10; lab.gw1 = 18; lab.gw2 = 5; lab.gw3 = 1;
        lab.dns = QStringList() << "223.5.5.5" << "223.6.6.6";
        lab.scanFirst = 2; lab.scanLast = 253;
        lab.arpProbe = false;
        lab.autoDetect = false;
        v.append(lab);

        NetProfile autoP;
        autoP.name = QStringLiteral("自动探测");
        autoP.ip0 = 0; autoP.ip1 = 0; autoP.ip2 = 0;
        autoP.mask0 = 0; autoP.mask1 = 0; autoP.mask2 = 0; autoP.mask3 = 0;
        autoP.gw0 = 0; autoP.gw1 = 0; autoP.gw2 = 0; autoP.gw3 = 0;
        autoP.dns = QStringList();
        autoP.scanFirst = 0; autoP.scanLast = 0;
        autoP.arpProbe = false;
        autoP.autoDetect = true;
        v.append(autoP);

        return v;
    }();
    return data;
}

// ---- 探测策略 ----
// 不再全段扫描：教室网关会替全网段代答 ARP，而且有速率限制。
// 253 个并发打过去会被丢包，实测漏判近一半（该占用的被判成空闲）。
// 改为每批随机抽 10 个，探完有空的就用，全被占用再抽下一批。
// 段内空闲率约 52% 时，一批全占的概率约 0.065%，基本不会空手。
#define BATCH_SIZE 10
#define MAX_BATCHES 8    // 最多抽 80 个地址
#define MAX_ATTEMPTS 10  // 最多真正配置 10 次，防止无限重试
// ARP 无响应时补一次 ping，只为兜住「跨网段 / 代理 ARP」的少数情况
#define PING_FALLBACK_COUNT 1
#define PING_FALLBACK_TIMEOUT 800

// ---- 配置生效等待 ----
// netsh 返回成功不代表地址已经落到网卡上，先轮询等它出现
#define SETTLE_POLL_MS 250
#define SETTLE_MAX_MS 15000
// 地址出现后不再盲等固定时长，而是逐项检查就绪状态：
//   链路 Up / 地址过 DAD(Preferred) / 到网关路由存在 / 网关 ARP 可达
// 四项全满足立刻开测，通常 1.5~2 秒就能开始，慢的时候自动等到条件满足
#define READY_POLL_MS 200
#define READY_TIMEOUT_MS 15000
// 最短静置：防止极端情况下"瞬间就绪"导致测得太早
#define SETTLE_MIN_MS 1500

// ---- 验证 ----
#define GW_CHECK_COUNT 3
#define GW_CHECK_TIMEOUT 1500
#define GW_CHECK_INTERVAL 300
#define VERIFY_COUNT 10
#define VERIFY_TIMEOUT 2000
#define VERIFY_INTERVAL 400
static const char *VERIFY_HOST_IP = "110.242.74.102";

// ------------------------------------------------------------------

DWORD PingWorker::ipOf(int last) const {
    char buf[32];
    sprintf(buf, "%d.%d.%d.%d", m_profile.ip0, m_profile.ip1, m_profile.ip2, last);
    return inet_addr(buf);
}

DWORD PingWorker::gatewayIp() const {
    char buf[32];
    sprintf(buf, "%d.%d.%d.%d", m_profile.gw0, m_profile.gw1, m_profile.gw2, m_profile.gw3);
    return inet_addr(buf);
}

static QString ipToString(DWORD ip) {
    in_addr a;
    a.s_addr = ip;
    return QString::fromLatin1(inet_ntoa(a));
}

static QString macToString(const BYTE mac[6]) {
    return QString("%1:%2:%3:%4:%5:%6")
        .arg(mac[0], 2, 16, QChar('0')).arg(mac[1], 2, 16, QChar('0'))
        .arg(mac[2], 2, 16, QChar('0')).arg(mac[3], 2, 16, QChar('0'))
        .arg(mac[4], 2, 16, QChar('0')).arg(mac[5], 2, 16, QChar('0'))
        .toUpper();
}

static bool sameMac(const BYTE a[6], const BYTE b[6]) {
    return memcmp(a, b, 6) == 0;
}

// 取一张适配器地址表，返回第一条匹配名字的条目
static bool findAdapter(const QString &name, DWORD &ifIndex, BYTE mac[8], ULONG &macLen, QString *pcapDev = nullptr, QString *guid = nullptr) {
    ULONG size = 16 * 1024;
    std::vector<BYTE> buf(size);
    auto *addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
    ULONG ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &size);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
        ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &size);
    }
    if (ret != NO_ERROR) return false;

    for (auto *a = addrs; a; a = a->Next) {
        if (QString::fromWCharArray(a->FriendlyName) != name) continue;
        ifIndex = a->IfIndex;
        macLen = a->PhysicalAddressLength;
        if (macLen > 8) macLen = 8;
        memset(mac, 0, 8);
        memcpy(mac, a->PhysicalAddress, macLen);
        QString adapterName = QString::fromLatin1(a->AdapterName);
        if (pcapDev) {
            if (adapterName.startsWith("\\Device\\NPF_")) *pcapDev = adapterName;
            else *pcapDev = "\\Device\\NPF_" + adapterName;
        }
        if (guid) {
            int p = adapterName.indexOf('{');
            if (p >= 0) *guid = adapterName.mid(p);
        }
        return true;
    }
    return false;
}

// ------------------------------------------------------------------

PingWorker::PingWorker(QObject *parent) : QThread(parent), m_profile(profiles().first()) {}

PingWorker::~PingWorker() {
    if (isRunning()) {
        cancel();
        wait(8000);
    }
}

void PingWorker::reset() {
    QMutexLocker locker(&m_mutex);
    m_cancelled.store(false);
    m_waiting = false;
    m_keep = false;
}

void PingWorker::setProfile(const NetProfile &profile) {
    m_profile = profile;
}

QString PingWorker::configSummary(const NetProfile &profile) {
    if (profile.autoDetect) {
        return QString("环境: %1  |  适配器: %2\n自动检测 DHCP 或静态配置，探测成功后自动配置网卡")
            .arg(profile.name)
            .arg(QString::fromUtf8(ADAPTER_NAME));
    }
    auto ip = [](int a, int b, int c, int d) {
        return QString("%1.%2.%3.%4").arg(a).arg(b).arg(c).arg(d);
    };
    return QString("环境: %1  |  适配器: %2  |  IP段: %3.%4.%5.x  |  掩码: %6\n网关: %7  |  DNS: %8")
        .arg(profile.name)
        .arg(QString::fromUtf8(ADAPTER_NAME))
        .arg(profile.ip0).arg(profile.ip1).arg(profile.ip2)
        .arg(ip(profile.mask0, profile.mask1, profile.mask2, profile.mask3))
        .arg(ip(profile.gw0, profile.gw1, profile.gw2, profile.gw3))
        .arg(profile.dns.join(", "));
}

void PingWorker::answer(bool keep) {
    QMutexLocker locker(&m_mutex);
    m_keep = keep;
    m_waiting = false;
    m_cond.wakeAll();
}

// ---------------- 探测 ----------------

bool PingWorker::queryAdapter(const QString &name, DWORD &ifIndex, BYTE mac[8], ULONG &macLen, QString *pcapDev, QString *guid) {
    return findAdapter(name, ifIndex, mac, macLen, pcapDev, guid);
}

// 关键修复：SendARP 会先查本机邻居表，命中就返回旧 MAC 且一个包都不发。
// 教室机器频繁开关机，表里全是陈旧条目，会把空闲地址误判成占用。
// 所以每个地址探测前先删掉它的缓存条目，逼它真的发 ARP。
void PingWorker::purgeNeighbor(DWORD ifIndex, DWORD ip) {
    if (ifIndex == 0) return;

    MIB_IPNET_ROW2 row{};
    row.InterfaceIndex = ifIndex;
    row.Address.si_family = AF_INET;
    row.Address.Ipv4.sin_addr.s_addr = ip;
    DeleteIpNetEntry2(&row);
}

bool PingWorker::arpProbe(DWORD ip, BYTE mac[6]) {
    ULONG raw[2] = {0, 0};
    ULONG len = 6;
    if (SendARP(ip, 0, raw, &len) != NO_ERROR) return false;
    if (len != 6) return false;
    memcpy(mac, raw, 6);
    // 全零 MAC 视为无效响应
    for (int i = 0; i < 6; ++i)
        if (mac[i] != 0) return true;
    return false;
}

// 返回 -1 表示 ICMP 句柄创建失败（探测本身出错），调用方应按「占用」保守处理
int PingWorker::pingCount(DWORD ip, int count, int timeoutMs, int intervalMs) {
    HANDLE h = IcmpCreateFile();
    if (h == INVALID_HANDLE_VALUE) return -1;

    unsigned char data[32] = {0};
    DWORD replySize = sizeof(ICMP_ECHO_REPLY) + sizeof(data) + 8;
    void *buf = malloc(replySize);
    if (!buf) { IcmpCloseHandle(h); return -1; }

    int replies = 0;
    for (int i = 0; i < count; ++i) {
        if (m_cancelled.load()) break;
        if (IcmpSendEcho(h, ip, data, sizeof(data), nullptr, buf, replySize, timeoutMs) > 0) replies++;
        if (i < count - 1) Sleep(intervalMs);
    }

    free(buf);
    IcmpCloseHandle(h);
    return replies;
}

// ---------------- 配置 ----------------

bool PingWorker::runNetsh(const QString &cmd) {
    QProcess proc;
    proc.setProgram("netsh");
    QStringList args = QProcess::splitCommand(cmd);
    proc.setArguments(args.mid(1));
    proc.start();
    if (!proc.waitForStarted(5000)) return false;
    if (!proc.waitForFinished(30000)) {
        proc.kill();
        proc.waitForFinished(2000);
        return false;
    }
    return proc.exitCode() == 0;
}

bool PingWorker::setIP(int newLast) {
    QString addrCmd = QString("netsh interface ip set address name=\"%1\" source=static addr=%2 mask=%3 gateway=%4 gwmetric=1")
        .arg(QString::fromUtf8(ADAPTER_NAME))
        .arg(ipToString(ipOf(newLast)))
        .arg(QString("%1.%2.%3.%4").arg(m_profile.mask0).arg(m_profile.mask1).arg(m_profile.mask2).arg(m_profile.mask3))
        .arg(ipToString(gatewayIp()));
    bool ok = runNetsh(addrCmd);
    emit logMessage(QString("设置IP: %1").arg(ok ? "成功" : "失败"), ok ? "#4ade80" : "#f87171");

    if (!m_profile.dns.isEmpty()) {
        QString dnsCmd = QString("netsh interface ip set dns name=\"%1\" source=static addr=%2 register=primary")
            .arg(QString::fromUtf8(ADAPTER_NAME))
            .arg(m_profile.dns.at(0));
        runNetsh(dnsCmd);
        for (int i = 1; i < m_profile.dns.size(); ++i) {
            QString addCmd = QString("netsh interface ip add dns name=\"%1\" addr=%2 index=%3")
                .arg(QString::fromUtf8(ADAPTER_NAME))
                .arg(m_profile.dns.at(i))
                .arg(i + 1);
            runNetsh(addCmd);
        }
    }
    emit logMessage(QString("设置DNS: 完成 (%1)").arg(m_profile.dns.join(", ")), "#4ade80");
    return ok;
}

// ---------------- 生效等待 ----------------

bool PingWorker::localHasAddress(DWORD target) {
    ULONG size = 16 * 1024;
    std::vector<BYTE> buf(size);
    auto *addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
    ULONG ret = GetAdaptersAddresses(AF_INET, 0, nullptr, addrs, &size);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
        ret = GetAdaptersAddresses(AF_INET, 0, nullptr, addrs, &size);
    }
    if (ret != NO_ERROR) return false;

    const QString want = QString::fromUtf8(ADAPTER_NAME);
    for (auto *a = addrs; a; a = a->Next) {
        if (QString::fromWCharArray(a->FriendlyName) != want) continue;
        for (auto *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr) continue;
            if (u->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto *sin = reinterpret_cast<sockaddr_in *>(u->Address.lpSockaddr);
            if (sin->sin_addr.s_addr == target) return true;
        }
    }
    return false;
}

// netsh 返回成功只代表命令执行完了，地址可能还在下发过程中。
// 这里轮询到地址真的出现在网卡上，再交给调用方静置。
bool PingWorker::waitForAddress(DWORD target, int maxMs) {
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < maxMs) {
        if (m_cancelled.load()) return false;
        if (localHasAddress(target)) {
            emit logMessage(QString("地址已生效 (耗时 %1 ms)").arg(timer.elapsed()), "#a0a0a0");
            return true;
        }
        emit progress(72, QString("等待地址生效 %1 秒").arg(timer.elapsed() / 1000));
        Sleep(SETTLE_POLL_MS);
    }
    return false;
}

bool PingWorker::linkIsUp(DWORD ifIndex) {
    MIB_IF_ROW2 row{};
    row.InterfaceIndex = ifIndex;
    if (GetIfEntry2(&row) != NO_ERROR) return false;
    return row.OperStatus == IfOperStatusUp;
}

// Windows 设静态地址时会自动做 DAD（重复地址检测）。
// DadState 直接给出官方结论：Preferred 可用 / Tentative 还在检测 / Duplicate 冲突。
bool PingWorker::addressIsPreferred(DWORD target, DWORD ifIndex, bool &duplicate) {
    duplicate = false;
    MIB_UNICASTIPADDRESS_ROW row{};
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceIndex = ifIndex;
    row.Address.si_family = AF_INET;
    row.Address.Ipv4.sin_addr.s_addr = target;

    if (GetUnicastIpAddressEntry(&row) != NO_ERROR) return false;
    duplicate = (row.DadState == IpDadStateDuplicate);
    return row.DadState == IpDadStatePreferred;
}

// 地址有了不等于能出去，还要确认本接口上存在到网关的路由
bool PingWorker::routeToGatewayOk(DWORD ifIndex, DWORD gateway) {
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET src{};
    SOCKADDR_INET dest{};
    dest.si_family = AF_INET;
    dest.Ipv4.sin_addr.s_addr = gateway;

    if (GetBestRoute2(nullptr, ifIndex, nullptr, &dest, 0, &route, &src) != NO_ERROR)
        return false;
    return route.InterfaceIndex == ifIndex;
}

// 主动等待网络就绪：四项条件全满足就立刻返回，不再盲等固定秒数。
// 网关 ARP 可达是"二层通了、地址可用、网关在线"的实际证据。
bool PingWorker::waitUntilReady(DWORD target, DWORD gateway, DWORD ifIndex,
                               int maxMs, bool &conflict) {
    conflict = false;

    QElapsedTimer timer;
    timer.start();

    // 最短静置，避免极端情况下瞬间就绪就开测
    for (int e = 0; e < SETTLE_MIN_MS && !m_cancelled.load(); e += READY_POLL_MS)
        Sleep(READY_POLL_MS);
    if (m_cancelled.load()) return false;

    bool link = false, addr = false, route = false, gwArp = false, dup = false;
    QString lastDesc;
    auto mark = [](bool ok) { return ok ? QStringLiteral("√") : QStringLiteral("×"); };

    while (timer.elapsed() < maxMs) {
        if (m_cancelled.load()) return false;

        link = linkIsUp(ifIndex);
        addr = addressIsPreferred(target, ifIndex, dup);
        if (dup) {
            emit logMessage("*** 地址冲突: Windows DAD 判定为 Duplicate ***", "#f87171");
            conflict = true;
            return false;
        }
        route = routeToGatewayOk(ifIndex, gateway);

        BYTE gwMac[6] = {0};
        gwArp = arpProbe(gateway, gwMac);

        QString desc = QString("链路 %1 | 地址 %2 | 路由 %3 | 网关ARP %4")
                           .arg(mark(link)).arg(mark(addr))
                           .arg(mark(route)).arg(mark(gwArp));
        if (desc != lastDesc) {
            emit logMessage(QString("就绪检查 %1s: %2").arg(timer.elapsed() / 1000).arg(desc), "#a0a0a0");
            lastDesc = desc;
        }

        if (link && addr && route && gwArp) {
            emit logMessage(QString("网络已就绪 (耗时 %1 ms), 开始验证").arg(timer.elapsed()), "#4ade80");
            return true;
        }

        emit progress(76, QString("等待网络就绪 %1s").arg(timer.elapsed() / 1000));
        Sleep(READY_POLL_MS);
    }

    emit logMessage(QString("等待就绪超时, 最后状态: %1").arg(lastDesc), "#fbbf24");
    return false;
}

void PingWorker::flushDns() {
    QProcess p;
    p.setProgram("ipconfig");
    p.setArguments(QStringList() << "/flushdns");
    p.start();
    if (p.waitForStarted(3000)) {
        if (!p.waitForFinished(5000)) {
            p.kill();
            p.waitForFinished(1000);
        }
    }
}

// 设完地址后确认这个 IP 现在确实归本机：ARP 回来的 MAC 必须是本机网卡
bool PingWorker::confirmOwnership(DWORD target, const BYTE localMac[8], ULONG localMacLen) {
    if (localMacLen < 6) {
        emit logMessage("冲突自检: 取不到本机 MAC, 跳过", "#fbbf24");
        return true;
    }

    BYTE got[6] = {0};
    if (!arpProbe(target, got)) {
        // 自己的地址 ARP 不通, 说明二层还没起来, 不算冲突但也不该继续测
        emit logMessage("冲突自检: 本机地址 ARP 无响应", "#fbbf24");
        return true;
    }

    BYTE mine[6];
    memcpy(mine, localMac, 6);
    if (sameMac(got, mine)) {
        emit logMessage(QString("冲突自检: 通过 (本机 %1)").arg(macToString(mine)), "#4ade80");
        return true;
    }

    emit logMessage(QString("*** 冲突自检失败: %1 的 MAC 是 %2, 本机是 %3 ***")
                        .arg(ipToString(target), macToString(got), macToString(mine)),
                    "#f87171");
    return false;
}

// ---------------- 验证 ----------------

int PingWorker::verifyBaidu() {
    DWORD target = inet_addr(VERIFY_HOST_IP);
    int got = 0;
    for (int i = 0; i < VERIFY_COUNT; ++i) {
        if (m_cancelled.load()) break;
        int r = pingCount(target, 1, VERIFY_TIMEOUT, 0);
        if (r > 0) got++;
        emit progress(88 + (i + 1) * 12 / VERIFY_COUNT,
                      QString("验证外网 %1/%2").arg(i + 1).arg(VERIFY_COUNT));
        if (i < VERIFY_COUNT - 1) Sleep(VERIFY_INTERVAL);
    }
    return got;
}

namespace {

struct PcapHdr { unsigned int tsSec; unsigned int tsUsec; unsigned int caplen; unsigned int len; };
typedef void* (*PcapOpenLiveFn)(const char*, int, int, int, char*);
typedef int (*PcapSendPacketFn)(void*, const unsigned char*, int);
typedef int (*PcapNextExFn)(void*, PcapHdr**, const unsigned char**);
typedef int (*PcapSetNonblockFn)(void*, int, char*);
typedef void (*PcapCloseFn)(void*);

struct PcapApi {
    HMODULE mod = nullptr;
    PcapOpenLiveFn openLive = nullptr;
    PcapSendPacketFn sendPacket = nullptr;
    PcapNextExFn nextEx = nullptr;
    PcapSetNonblockFn setNonblock = nullptr;
    PcapCloseFn closeHandle = nullptr;

    bool load() {
        HMODULE m = LoadLibraryW(L"wpcap.dll");
        if (!m) m = LoadLibraryW(L"C:\\Windows\\System32\\Npcap\\wpcap.dll");
        if (!m) return false;
        mod = m;
        openLive = reinterpret_cast<PcapOpenLiveFn>(GetProcAddress(m, "pcap_open_live"));
        sendPacket = reinterpret_cast<PcapSendPacketFn>(GetProcAddress(m, "pcap_sendpacket"));
        nextEx = reinterpret_cast<PcapNextExFn>(GetProcAddress(m, "pcap_next_ex"));
        setNonblock = reinterpret_cast<PcapSetNonblockFn>(GetProcAddress(m, "pcap_setnonblock"));
        closeHandle = reinterpret_cast<PcapCloseFn>(GetProcAddress(m, "pcap_close"));
        return openLive && sendPacket && nextEx && setNonblock && closeHandle;
    }
};

struct GatewayHit { QString ip; QString mac; };

static bool parseIpBytes(const QString &ip, unsigned char out[4]) {
    unsigned int a, b, c, d;
    if (sscanf(ip.toLatin1().constData(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    out[0] = static_cast<unsigned char>(a);
    out[1] = static_cast<unsigned char>(b);
    out[2] = static_cast<unsigned char>(c);
    out[3] = static_cast<unsigned char>(d);
    return true;
}

static QString bytesToIp(const unsigned char b[4]) {
    return QString("%1.%2.%3.%4").arg(b[0]).arg(b[1]).arg(b[2]).arg(b[3]);
}

static bool isUsableUnicastIp(const unsigned char b[4]) {
    if (b[0] == 0 || b[0] == 127 || b[0] >= 224) return false;
    if (b[0] == 169 && b[1] == 254) return false;
    return true;
}

static QString prefixToMaskString(unsigned long prefix) {
    if (prefix == 0 || prefix > 32) prefix = 24;
    unsigned long m = (prefix == 32) ? 0xFFFFFFFFUL : ((~0UL << (32 - prefix)) & 0xFFFFFFFFUL);
    return QString("%1.%2.%3.%4").arg((m >> 24) & 255).arg((m >> 16) & 255).arg((m >> 8) & 255).arg(m & 255);
}

static bool probeDnsServer(const QString &server) {
    static bool wsaReady = false;
    if (!wsaReady) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
        wsaReady = true;
    }
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return false;
    DWORD timeout = 900;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    unsigned char q[64];
    memset(q, 0, sizeof(q));
    q[0] = 0x12; q[1] = 0x34; q[2] = 0x01; q[3] = 0x00; q[5] = 1;
    int p = 12;
    const char *seg = "www.baidu.com";
    while (*seg) {
        const char *dot = strchr(seg, '.');
        int len = dot ? int(dot - seg) : int(strlen(seg));
        q[p++] = static_cast<unsigned char>(len);
        memcpy(q + p, seg, len);
        p += len;
        if (!dot) break;
        seg = dot + 1;
    }
    q[p++] = 0;
    q[p++] = 0; q[p++] = 1;
    q[p++] = 0; q[p++] = 1;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = inet_addr(server.toLatin1().constData());
    if (addr.sin_addr.s_addr == INADDR_NONE) {
        closesocket(s);
        return false;
    }
    int sent = sendto(s, reinterpret_cast<const char*>(q), p, 0, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    bool ok = false;
    if (sent == p) {
        unsigned char resp[512];
        int n = recvfrom(s, reinterpret_cast<char*>(resp), sizeof(resp), 0, nullptr, nullptr);
        if (n >= 12 && resp[0] == 0x12 && resp[1] == 0x34 && (resp[3] & 0x0F) == 0) ok = true;
    }
    closesocket(s);
    return ok;
}

static bool readAdapterConfig(DWORD ifIndex, QString &ip, QString &mask, QString &gw, QStringList &dns) {
    ULONG size = 32 * 1024;
    std::vector<BYTE> buf(size);
    auto *addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, addrs, &size);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, addrs, &size);
    }
    if (ret != NO_ERROR) return false;
    for (auto *a = addrs; a; a = a->Next) {
        if (a->IfIndex != ifIndex) continue;
        for (auto *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto *sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
            unsigned char b[4];
            memcpy(b, &sin->sin_addr.s_addr, 4);
            if (!isUsableUnicastIp(b)) continue;
            ip = bytesToIp(b);
            mask = prefixToMaskString(u->OnLinkPrefixLength);
            break;
        }
        if (ip.isEmpty()) return false;
        for (auto *g = a->FirstGatewayAddress; g; g = g->Next) {
            if (!g->Address.lpSockaddr || g->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto *sin = reinterpret_cast<sockaddr_in*>(g->Address.lpSockaddr);
            unsigned char b[4];
            memcpy(b, &sin->sin_addr.s_addr, 4);
            gw = bytesToIp(b);
            break;
        }
        for (auto *d = a->FirstDnsServerAddress; d; d = d->Next) {
            if (!d->Address.lpSockaddr || d->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto *sin = reinterpret_cast<sockaddr_in*>(d->Address.lpSockaddr);
            unsigned char b[4];
            memcpy(b, &sin->sin_addr.s_addr, 4);
            dns << bytesToIp(b);
        }
        return !gw.isEmpty();
    }
    return false;
}

static QStringList passiveSniff(PcapApi &api, const QString &dev, const QByteArray &localMac, int seconds, const std::atomic<bool> *cancelled, const std::atomic<bool> *stopFlag) {
    QStringList result;
    if (!api.mod || dev.isEmpty()) return result;
    char err[256] = {0};
    void *h = api.openLive(dev.toLatin1().constData(), 65536, 1, 20, err);
    if (!h) return result;
    char eb[256] = {0};
    api.setNonblock(h, 1, eb);
    QSet<QString> hosts;
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < seconds * 1000 && !cancelled->load() && !stopFlag->load()) {
        PcapHdr *hdr = nullptr;
        const unsigned char *data = nullptr;
        int r = api.nextEx(h, &hdr, &data);
        if (r == 1 && hdr && data) {
            unsigned int len = hdr->caplen;
            if (len >= 14 && memcmp(data + 6, localMac.constData(), 6) != 0) {
                unsigned short etype = (static_cast<unsigned short>(data[12]) << 8) | data[13];
                const unsigned char *src = nullptr;
                if (etype == 0x0806 && len >= 42) {
                    unsigned short op = (static_cast<unsigned short>(data[20]) << 8) | data[21];
                    if (op == 1 || op == 2) src = data + 28;
                } else if (etype == 0x0800 && len >= 34) {
                    src = data + 26;
                }
                if (src && isUsableUnicastIp(src)) hosts.insert(bytesToIp(src));
            }
        } else {
            Sleep(3);
        }
    }
    api.closeHandle(h);
    result = hosts.values();
    return result;
}

static void sendArpProbeBatch(PcapApi &api, void *h, const QByteArray &localMac, const QStringList &batch) {
    for (const QString &ip : batch) {
        unsigned char t[4];
        if (!parseIpBytes(ip, t)) continue;
        unsigned char spa[4] = { t[0], t[1], t[2], static_cast<unsigned char>(t[3] == 222 ? 223 : 222) };
        unsigned char frame[42];
        memset(frame, 0xff, 6);
        memcpy(frame + 6, localMac.constData(), 6);
        frame[12] = 0x08; frame[13] = 0x06;
        frame[14] = 0x00; frame[15] = 0x01;
        frame[16] = 0x08; frame[17] = 0x00;
        frame[18] = 6; frame[19] = 4;
        frame[20] = 0x00; frame[21] = 0x01;
        memcpy(frame + 22, localMac.constData(), 6);
        memcpy(frame + 28, spa, 4);
        memcpy(frame + 38, t, 4);
        api.sendPacket(h, frame, sizeof(frame));
    }
}

static QList<GatewayHit> drainArpReplies(PcapApi &api, void *h, const QByteArray &localMac, const QStringList &batch, int drainMs, const std::atomic<bool> *cancelled) {
    QList<GatewayHit> hits;
    QSet<QString> candidates;
    for (const QString &ip : batch) candidates.insert(ip);
    QHash<QString, QString> found;
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < drainMs && !cancelled->load()) {
        PcapHdr *hdr = nullptr;
        const unsigned char *data = nullptr;
        int r = api.nextEx(h, &hdr, &data);
        if (r == 1 && hdr && data) {
            unsigned int len = hdr->caplen;
            if (len >= 42 && memcmp(data, localMac.constData(), 6) == 0 && data[12] == 0x08 && data[13] == 0x06) {
                unsigned short op = (static_cast<unsigned short>(data[20]) << 8) | data[21];
                if (op == 2) {
                    QString sip = bytesToIp(data + 28);
                    if (candidates.contains(sip) && !found.contains(sip)) {
                        QString mac = QString("%1:%2:%3:%4:%5:%6")
                            .arg(data[22], 2, 16, QChar('0')).arg(data[23], 2, 16, QChar('0'))
                            .arg(data[24], 2, 16, QChar('0')).arg(data[25], 2, 16, QChar('0'))
                            .arg(data[26], 2, 16, QChar('0')).arg(data[27], 2, 16, QChar('0'))
                            .toUpper();
                        found.insert(sip, mac);
                    }
                }
            }
        } else {
            Sleep(1);
        }
    }
    for (const QString &ip : batch) {
        if (found.contains(ip)) {
            GatewayHit gh;
            gh.ip = ip;
            gh.mac = found.value(ip);
            hits.append(gh);
        }
    }
    return hits;
}

static QSet<QString> allLocalIPv4() {
    QSet<QString> ips;
    ULONG size = 32 * 1024;
    std::vector<BYTE> buf(size);
    auto *addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, addrs, &size);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, addrs, &size);
    }
    if (ret != NO_ERROR) return ips;
    for (auto *a = addrs; a; a = a->Next) {
        for (auto *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto *sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
            unsigned char b[4];
            memcpy(b, &sin->sin_addr.s_addr, 4);
            ips.insert(bytesToIp(b));
        }
    }
    return ips;
}

static QString regString(HKEY key, const wchar_t *name) {
    DWORD type = 0;
    DWORD size = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS) return QString();
    if (size == 0) return QString();
    std::vector<wchar_t> buf(size / sizeof(wchar_t) + 1, 0);
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &size) != ERROR_SUCCESS) return QString();
    if (type == REG_SZ) return QString::fromWCharArray(buf.data());
    return QString();
}

static QStringList regMultiString(HKEY key, const wchar_t *name) {
    QStringList out;
    DWORD type = 0;
    DWORD size = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS) return out;
    if (type != REG_MULTI_SZ || size < sizeof(wchar_t)) return out;
    std::vector<wchar_t> buf(size / sizeof(wchar_t) + 2, 0);
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &size) != ERROR_SUCCESS) return out;
    const wchar_t *p = buf.data();
    while (*p) {
        QString s = QString::fromWCharArray(p);
        if (!s.isEmpty()) out << s;
        p += s.length() + 1;
    }
    return out;
}

static void readRegistryHints(const QString &guid, QStringList &gatewayHints, QStringList &dnsHints, QStringList &subnetHints) {
    if (guid.isEmpty()) return;
    QString path = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" + guid;
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, reinterpret_cast<LPCWSTR>(path.utf16()), 0, KEY_READ, &key) != ERROR_SUCCESS) return;

    DWORD type = 0, size = 0;
    if (RegQueryValueExW(key, L"DhcpGatewayHardware", nullptr, &type, nullptr, &size) == ERROR_SUCCESS && type == REG_BINARY && size >= 4) {
        std::vector<unsigned char> buf(size, 0);
        DWORD got = size;
        if (RegQueryValueExW(key, L"DhcpGatewayHardware", nullptr, &type, buf.data(), &got) == ERROR_SUCCESS && got >= 4)
            gatewayHints << bytesToIp(buf.data());
    }
    for (const QString &g : regMultiString(key, L"DhcpDefaultGateway")) gatewayHints << g;
    for (const QString &g : regMultiString(key, L"DefaultGateway")) gatewayHints << g;
    QStringList nameServers;
    nameServers << regString(key, L"DhcpNameServer") << regString(key, L"NameServer");
    for (const QString &name : nameServers) {
        for (const QString &d : name.split(QRegularExpression("[\\s,]+"), Qt::SkipEmptyParts)) dnsHints << d;
    }
    QString dhcpIp = regString(key, L"DhcpIPAddress");
    if (!dhcpIp.isEmpty()) {
        unsigned char b[4];
        if (parseIpBytes(dhcpIp, b)) subnetHints << bytesToIp(b);
    }
    for (const QString &ip : regMultiString(key, L"IPAddress")) {
        unsigned char b[4];
        if (parseIpBytes(ip, b)) subnetHints << bytesToIp(b);
    }
    RegCloseKey(key);
}

}

bool PingWorker::applyStaticConfig(const QString &ip, const QString &mask, const QString &gw, const QStringList &dnsServers) {
    QString addrCmd = QString("netsh interface ip set address name=\"%1\" source=static addr=%2 mask=%3 gateway=%4 gwmetric=1")
        .arg(QString::fromUtf8(ADAPTER_NAME)).arg(ip).arg(mask).arg(gw);
    bool ok = runNetsh(addrCmd);
    emit logMessage(QString("设置IP: %1").arg(ok ? "成功" : "失败"), ok ? "#4ade80" : "#f87171");
    if (!dnsServers.isEmpty()) {
        QString dnsCmd = QString("netsh interface ip set dns name=\"%1\" source=static addr=%2 register=primary")
            .arg(QString::fromUtf8(ADAPTER_NAME)).arg(dnsServers.at(0));
        runNetsh(dnsCmd);
        for (int i = 1; i < dnsServers.size(); ++i) {
            QString addCmd = QString("netsh interface ip add dns name=\"%1\" addr=%2 index=%3")
                .arg(QString::fromUtf8(ADAPTER_NAME)).arg(dnsServers.at(i)).arg(i + 1);
            runNetsh(addCmd);
        }
        emit logMessage(QString("设置DNS: 完成 (%1)").arg(dnsServers.join(", ")), "#4ade80");
    }
    return ok;
}

bool PingWorker::tryDhcp(QString &ip, QString &mask, QString &gw, QStringList &dns) {
    emit logMessage("步骤 1/3: 尝试 DHCP 自动获取...", "#60a5fa");
    emit progress(10, "尝试 DHCP");
    runNetsh(QString("netsh interface ip set address name=\"%1\" source=dhcp").arg(QString::fromUtf8(ADAPTER_NAME)));
    runNetsh(QString("netsh interface ip set dns name=\"%1\" source=dhcp").arg(QString::fromUtf8(ADAPTER_NAME)));
    DWORD ifIndex = 0;
    BYTE mac[8] = {0};
    ULONG macLen = 0;
    if (!queryAdapter(QString::fromUtf8(ADAPTER_NAME), ifIndex, mac, macLen)) return false;
    QElapsedTimer timer;
    timer.start();
    const int timeoutMs = 5000;
    while (timer.elapsed() < timeoutMs && !m_cancelled.load()) {
        QString tip, tmask, tgw;
        QStringList tdns;
        if (readAdapterConfig(ifIndex, tip, tmask, tgw, tdns)) {
            ip = tip; mask = tmask; gw = tgw; dns = tdns;
            emit logMessage(QString("DHCP 已获取: IP %1  掩码 %2  网关 %3").arg(ip).arg(mask).arg(gw), "#4ade80");
            if (!dns.isEmpty()) emit logMessage(QString("DHCP DNS: %1").arg(dns.join(", ")), "#a0a0a0");
            return true;
        }
        emit progress(10 + int(timer.elapsed() * 15 / timeoutMs), QString("等待 DHCP 响应 %1 秒").arg(timer.elapsed() / 1000));
        Sleep(500);
    }
    emit logMessage(QString("DHCP 在 %1 秒内无响应，判断为静态配置网络").arg(timeoutMs / 1000), "#fbbf24");
    return false;
}

void PingWorker::runAutoDetect() {
    emit logMessage("=== 自动探测启动 ===", "#60a5fa");
    emit logMessage(QString("适配器: %1").arg(QString::fromUtf8(ADAPTER_NAME)), "#a0a0a0");

    DWORD ifIndex = 0;
    BYTE localMac[8] = {0};
    ULONG localMacLen = 0;
    QString pcapDev, guid;
    if (!queryAdapter(QString::fromUtf8(ADAPTER_NAME), ifIndex, localMac, localMacLen, &pcapDev, &guid)) {
        emit logMessage(QString("*** 找不到适配器 \"%1\" ***").arg(QString::fromUtf8(ADAPTER_NAME)), "#f87171");
        emit progress(100, "失败");
        emit done(false);
        return;
    }
    QByteArray localMacBytes(reinterpret_cast<const char*>(localMac), 6);
    emit logMessage(QString("适配器索引: %1  设备: %2").arg(ifIndex).arg(pcapDev), "#a0a0a0");

    emit progress(8, "读取历史线索");
    QStringList gatewayHints, dnsHints, subnetHints;
    readRegistryHints(guid, gatewayHints, dnsHints, subnetHints);
    {
        QString cip, cmask, cgw;
        QStringList cdns;
        if (readAdapterConfig(ifIndex, cip, cmask, cgw, cdns)) {
            if (!cgw.isEmpty()) gatewayHints << cgw;
            for (const QString &d : cdns) dnsHints << d;
            subnetHints << cip;
        }
    }
    if (!gatewayHints.isEmpty()) emit logMessage(QString("历史网关线索: %1").arg(gatewayHints.join(", ")), "#a0a0a0");
    if (!dnsHints.isEmpty()) emit logMessage(QString("历史 DNS 线索: %1").arg(dnsHints.join(", ")), "#a0a0a0");
    if (!subnetHints.isEmpty()) emit logMessage(QString("历史地址线索: %1").arg(subnetHints.join(", ")), "#a0a0a0");

    PcapApi api;
    bool hasPcap = api.load();
    if (!hasPcap) emit logMessage("未找到 Npcap/wpcap.dll，跳过被动嗅探与快速 ARP 探测", "#fbbf24");

    QStringList sniffed;
    std::atomic<bool> sniffStop{false};
    std::thread sniffThread;
    if (hasPcap) {
        emit logMessage("后台被动监听网内广播 3 秒，同时尝试 DHCP...", "#a0a0a0");
        sniffThread = std::thread([&]() {
            sniffed = passiveSniff(api, pcapDev, localMacBytes, 3, &m_cancelled, &sniffStop);
        });
    }

    QString ip, mask, gw;
    QStringList dns;
    bool dhcpOk = tryDhcp(ip, mask, gw, dns);
    if (hasPcap) {
        sniffStop.store(true);
        if (sniffThread.joinable()) sniffThread.join();
    }
    if (!sniffed.isEmpty()) emit logMessage(QString("嗅探到主机: %1").arg(sniffed.join(", ")), "#a0a0a0");
    else if (hasPcap) emit logMessage("未嗅探到其他主机广播", "#a0a0a0");

    if (dhcpOk) {
        emit logMessage("验证 DHCP 配置连通性...", "#a0a0a0");
        emit progress(88, "验证外网稳定性");
        int replies = pingCount(inet_addr(VERIFY_HOST_IP), 5, 1000, 250);
        int lost = 5 - replies;
        emit logMessage(QString("外网验证: 收到 %1/%2 (丢 %3)").arg(replies).arg(5).arg(lost), lost == 0 ? "#4ade80" : "#fbbf24");
        emit logMessage("\n=== 自动探测完成 ===", "#4ade80");
        emit logMessage("方式: DHCP 自动获取", "#4ade80");
        emit logMessage(QString("新IP:  %1").arg(ip), "#4ade80");
        emit logMessage(QString("掩码:  %1").arg(mask), "#4ade80");
        emit logMessage(QString("网关:  %1").arg(gw), "#4ade80");
        emit logMessage(QString("DNS:   %1").arg(dns.isEmpty() ? QString("无") : dns.join(", ")), "#4ade80");
        emit progress(100, "完成");
        emit done(true);
        return;
    }
    if (m_cancelled.load()) {
        emit done(false);
        return;
    }

    emit logMessage("", "#a0a0a0");
    emit logMessage("步骤 2/3: 静态网络探测", "#60a5fa");
    emit progress(30, "汇总候选网关");

    QSet<QString> localIps = allLocalIPv4();
    QStringList candidates;
    QSet<QString> seenGw;
    QHash<QString, QString> sourceOf;
    auto addGw = [&](const QString &g, const QString &src) {
        unsigned char b[4];
        if (!parseIpBytes(g, b)) return;
        if (b[0] == 0 || b[0] >= 224) return;
        if (localIps.contains(g)) return;
        if (seenGw.contains(g)) return;
        seenGw.insert(g);
        candidates << g;
        sourceOf.insert(g, src);
    };
    auto addSubnetGateways = [&](const QString &hostIp, const QString &src) {
        unsigned char b[4];
        if (!parseIpBytes(hostIp, b)) return;
        addGw(QString("%1.%2.%3.1").arg(b[0]).arg(b[1]).arg(b[2]), src);
        addGw(QString("%1.%2.%3.254").arg(b[0]).arg(b[1]).arg(b[2]), src);
    };

    for (const QString &h : sniffed) addSubnetGateways(h, "嗅探推断");
    for (const QString &g : gatewayHints) addGw(g, "历史配置");
    for (const QString &h : subnetHints) addSubnetGateways(h, "历史网段");
    int priorityCount = candidates.size();

    for (int i = 0; i < 256; ++i) {
        addGw(QString("192.168.%1.1").arg(i), "常见私网");
        addGw(QString("192.168.%1.254").arg(i), "常见私网");
    }
    for (int i = 16; i < 32; ++i) {
        for (int j = 0; j < 256; ++j) {
            addGw(QString("172.%1.%2.1").arg(i).arg(j), "常见私网");
            addGw(QString("172.%1.%2.254").arg(i).arg(j), "常见私网");
        }
    }
    int beforeTen = candidates.size();
    for (int i = 0; i < 256; ++i) {
        for (int j = 0; j < 256; ++j) {
            addGw(QString("10.%1.%2.1").arg(i).arg(j), "10网段");
            addGw(QString("10.%1.%2.254").arg(i).arg(j), "10网段");
        }
    }
    emit logMessage(QString("候选网关: 共 %1 个 (嗅探/历史 %2, 192.168/172段 %3, 10段 %4)")
                        .arg(candidates.size()).arg(priorityCount)
                        .arg(beforeTen - priorityCount).arg(candidates.size() - beforeTen), "#a0a0a0");

    auto tryGateway = [&](const QString &candGw) -> bool {
        emit logMessage(QString("\n>> 尝试候选网关: %1 (%2)").arg(candGw).arg(sourceOf.value(candGw)), "#60a5fa");
        for (int round = 0; round < 3; ++round) {
            if (m_cancelled.load()) return false;
            unsigned char c[4];
            if (!parseIpBytes(candGw, c)) return false;
            int last = 0;
            for (int k = 0; k < 20; ++k) {
                last = 2 + int(QRandomGenerator::global()->bounded(252));
                if (last != c[3] && last != 1 && last != 254) break;
            }
            QString tip = QString("%1.%2.%3.%4").arg(c[0]).arg(c[1]).arg(c[2]).arg(last);
            if (!applyStaticConfig(tip, "255.255.255.0", candGw, QStringList())) return false;
            DWORD tIp = inet_addr(tip.toLatin1().constData());
            DWORD gIp = inet_addr(candGw.toLatin1().constData());
            if (!waitForAddress(tIp, SETTLE_MAX_MS)) {
                emit logMessage("地址未生效", "#f87171");
                return false;
            }
            bool conflict = false;
            bool ready = waitUntilReady(tIp, gIp, ifIndex, 8000, conflict);
            if (conflict) {
                emit logMessage("地址冲突，换一个IP重试", "#fbbf24");
                continue;
            }
            if (!ready) return false;
            int r = pingCount(inet_addr("223.5.5.5"), 3, 900, 250);
            emit logMessage(QString("外网连通测试: %1/3").arg(r), r >= 2 ? "#4ade80" : "#fbbf24");
            if (r < 2) return false;

            QStringList dnsCandidates;
            for (const QString &d : dnsHints) dnsCandidates << d;
            dnsCandidates << candGw << "223.5.5.5" << "223.6.6.6" << "114.114.114.114" << "119.29.29.29" << "8.8.8.8" << "1.1.1.1";
            QStringList workingDns;
            QSet<QString> triedDns;
            for (const QString &d : dnsCandidates) {
                if (m_cancelled.load()) break;
                if (triedDns.contains(d)) continue;
                triedDns.insert(d);
                emit logMessage(QString("测试 DNS %1 ...").arg(d), "#a0a0a0");
                if (probeDnsServer(d)) {
                    workingDns << d;
                    emit logMessage(QString("DNS %1 可用").arg(d), "#4ade80");
                    if (workingDns.size() >= 2) break;
                }
            }
            if (workingDns.isEmpty()) {
                emit logMessage("没有可用 DNS", "#fbbf24");
                return false;
            }
            {
                QString dnsCmd = QString("netsh interface ip set dns name=\"%1\" source=static addr=%2 register=primary")
                    .arg(QString::fromUtf8(ADAPTER_NAME)).arg(workingDns.at(0));
                runNetsh(dnsCmd);
                for (int i = 1; i < workingDns.size(); ++i) {
                    QString addCmd = QString("netsh interface ip add dns name=\"%1\" addr=%2 index=%3")
                        .arg(QString::fromUtf8(ADAPTER_NAME)).arg(workingDns.at(i)).arg(i + 1);
                    runNetsh(addCmd);
                }
                emit logMessage(QString("设置DNS: 完成 (%1)").arg(workingDns.join(", ")), "#4ade80");
            }
            flushDns();
            emit progress(88, "验证外网稳定性");
            emit logMessage("验证稳定性: 外网 5 包...", "#fbbf24");
            int replies = pingCount(inet_addr(VERIFY_HOST_IP), 5, 1000, 250);
            int lost = 5 - replies;
            emit logMessage(QString("外网验证: 收到 %1/5 (丢 %2)").arg(replies).arg(lost), lost == 0 ? "#4ade80" : "#fbbf24");
            if (replies >= 4) {
                emit logMessage("\n=== 自动探测完成 ===", "#4ade80");
                emit logMessage("方式: 静态 (DHCP 无响应)", "#4ade80");
                emit logMessage(QString("新IP:  %1").arg(tip), "#4ade80");
                emit logMessage("掩码:  255.255.255.0", "#4ade80");
                emit logMessage(QString("网关:  %1").arg(candGw), "#4ade80");
                emit logMessage(QString("DNS:   %1").arg(workingDns.join(", ")), "#4ade80");
                emit progress(100, "完成");
                return true;
            }
            return false;
        }
        return false;
    };

    bool found = false;
    if (hasPcap) {
        char err[256] = {0};
        void *h = api.openLive(pcapDev.toLatin1().constData(), 65536, 1, 20, err);
        if (!h) {
            emit logMessage("打开抓包设备失败，改用 SendARP 探测", "#fbbf24");
            hasPcap = false;
        } else {
            char eb[256] = {0};
            api.setNonblock(h, 1, eb);
            const int RAW_BATCH = 128;
            const int DRAIN_MS = 120;
            int total = candidates.size();
            for (int start = 0; start < total; start += RAW_BATCH) {
                if (m_cancelled.load()) break;
                QStringList batch;
                for (int k = start; k < total && k < start + RAW_BATCH; ++k) batch << candidates.at(k);
                sendArpProbeBatch(api, h, localMacBytes, batch);
                QList<GatewayHit> hits = drainArpReplies(api, h, localMacBytes, batch, DRAIN_MS, &m_cancelled);
                if (!hits.isEmpty()) {
                    for (const GatewayHit &hit : hits) {
                        emit logMessage(QString("ARP 响应: %1  MAC %2").arg(hit.ip).arg(hit.mac), "#4ade80");
                        if (tryGateway(hit.ip)) { found = true; break; }
                        if (m_cancelled.load()) break;
                    }
                    if (found) break;
                }
                if (start % (RAW_BATCH * 8) == 0) {
                    emit progress(35 + int(static_cast<long long>(start) * 40 / total),
                                  QString("探测网关候选 %1/%2").arg(start + batch.size()).arg(total));
                    if (start > 0 && start % (RAW_BATCH * 24) == 0)
                        emit logMessage(QString("已探测候选网关 %1/%2...").arg(start + batch.size()).arg(total), "#a0a0a0");
                }
            }
            api.closeHandle(h);
        }
    }

    if (!found && !hasPcap && !m_cancelled.load()) {
        emit logMessage("使用系统 SendARP 探测候选网关（较慢）...", "#fbbf24");
        int limit = qMin(candidates.size(), 512);
        for (int i = 0; i < limit && !m_cancelled.load(); ++i) {
            DWORD gip = inet_addr(candidates.at(i).toLatin1().constData());
            purgeNeighbor(ifIndex, gip);
            BYTE mac[6] = {0};
            if (arpProbe(gip, mac)) {
                emit logMessage(QString("ARP 响应: %1  MAC %2").arg(candidates.at(i)).arg(macToString(mac)), "#4ade80");
                if (tryGateway(candidates.at(i))) { found = true; break; }
            }
            if (i % 16 == 0) emit progress(35 + int(static_cast<long long>(i) * 40 / limit),
                                           QString("SendARP 探测 %1/%2").arg(i + 1).arg(limit));
        }
    }

    if (!found) {
        if (!m_cancelled.load()) {
            emit logMessage("\n*** 未找到可用静态配置 ***", "#f87171");
            emit logMessage("可能原因: 端口需要认证/绑定、网关不响应 ARP、或需要手动配置", "#fbbf24");
        }
        emit progress(100, "失败");
        emit done(false);
    } else {
        emit done(true);
    }
}

// ------------------------------------------------------------------

void PingWorker::run() {
    if (m_profile.autoDetect) {
        runAutoDetect();
        return;
    }
    emit logMessage("=== 自动设IP 启动 ===", "#60a5fa");
    emit logMessage(QString("环境: %1").arg(m_profile.name), "#60a5fa");
    emit logMessage(QString("适配器: %1").arg(QString::fromUtf8(ADAPTER_NAME)), "#a0a0a0");
    emit logMessage(QString("IP段: %1.%2.%3.x (只改最后一位)").arg(m_profile.ip0).arg(m_profile.ip1).arg(m_profile.ip2), "#a0a0a0");
    emit logMessage(QString("掩码: %1.%2.%3.%4").arg(m_profile.mask0).arg(m_profile.mask1).arg(m_profile.mask2).arg(m_profile.mask3), "#a0a0a0");
    emit logMessage(QString("网关: %1.%2.%3.%4").arg(m_profile.gw0).arg(m_profile.gw1).arg(m_profile.gw2).arg(m_profile.gw3), "#a0a0a0");
    emit logMessage(QString("DNS:  %1").arg(m_profile.dns.join(", ")), "#a0a0a0");
    if (m_profile.arpProbe) {
        emit logMessage(QString("探测: ARP 为主, ping%1包兜底 (任一有响应即视为占用)").arg(PING_FALLBACK_COUNT), "#a0a0a0");
        emit logMessage(QString("策略: 每批随机抽 %1 个地址, 有空闲的就试, 全占用再抽下一批").arg(BATCH_SIZE), "#a0a0a0");
    } else {
        emit logMessage("探测: 该网段网关会代答 ARP, 跳过预探测直接试配, 由 Windows DAD 判定冲突", "#a0a0a0");
        emit logMessage("策略: 每次随机抽一个地址设置, DAD 通过即使用, 冲突则换下一个", "#a0a0a0");
    }
    emit logMessage(QString("等待: 地址生效后主动检查 链路/地址DAD/路由/网关ARP, 全就绪才测丢包"), "#a0a0a0");
    emit logMessage(QString("验证: 网关%1包 → 外网%2包").arg(GW_CHECK_COUNT).arg(VERIFY_COUNT), "#a0a0a0");
    emit logMessage("", "#a0a0a0");

    DWORD ifIndex = 0;
    BYTE localMac[8] = {0};
    ULONG localMacLen = 0;
    if (!queryAdapter(QString::fromUtf8(ADAPTER_NAME), ifIndex, localMac, localMacLen)) {
        emit logMessage(QString("*** 找不到适配器 \"%1\", 请检查网卡名称 ***")
                            .arg(QString::fromUtf8(ADAPTER_NAME)), "#f87171");
        emit progress(100, "失败");
        emit done(false);
        return;
    }
    emit logMessage(QString("适配器索引: %1").arg(ifIndex), "#a0a0a0");

    QSet<int> probed;
    QVector<int> queue;
    int batch = 0;
    int attempts = 0;
    bool success = false;
    int finalLast = 0;
    DWORD gwIp = gatewayIp();
    const bool arpMode = m_profile.arpProbe;
    const int scanFirst = m_profile.scanFirst;
    const int scanLast = m_profile.scanLast;
    const int span = scanLast - scanFirst + 1;

    while (!success && attempts < MAX_ATTEMPTS) {
        if (m_cancelled.load()) break;

        // 队列空了就抽新的一批
        if (arpMode && queue.isEmpty()) {
            if (batch >= MAX_BATCHES) {
                emit logMessage(QString("\n*** 已抽满 %1 批仍无可用地址 ***").arg(MAX_BATCHES), "#f87171");
                break;
            }
            ++batch;

            QVector<int> picks;
            int guard = 0;
            while (picks.size() < BATCH_SIZE && guard++ < 5000) {
                int last = scanFirst + int(QRandomGenerator::global()->bounded(span));
                if (probed.contains(last)) continue;
                probed.insert(last);
                picks.append(last);
            }
            if (picks.isEmpty()) break;

            emit logMessage(QString("\n--- 第 %1 批: 随机抽取 %2 个地址 ---").arg(batch).arg(picks.size()),
                            "#60a5fa");
            emit progress(12, QString("探测第 %1 批").arg(batch));

            struct Pick {
                DWORD ip;
                int last;
                bool occupied;
                BYTE mac[6];
            };

            std::vector<Pick> items(static_cast<size_t>(picks.size()));
            for (int i = 0; i < static_cast<int>(picks.size()); ++i) {
                items[i].ip = ipOf(picks[i]);
                items[i].last = picks[i];
                items[i].occupied = true;
                memset(items[i].mac, 0, 6);
            }

            // 只探这 10 个，并发 10，量小不会被网关限速
            QList<QThread *> ts;
            for (int i = 0; i < static_cast<int>(items.size()); ++i) {
                ts.append(QThread::create([this, &items, i, ifIndex]() {
                    purgeNeighbor(ifIndex, items[i].ip);
                    BYTE mac[6] = {0};
                    if (arpProbe(items[i].ip, mac)) {
                        items[i].occupied = true;
                        memcpy(items[i].mac, mac, 6);
                    } else {
                        // ARP 没应答再补 1 包 ping，兜住 ARP 静默的主机
                        int r = pingCount(items[i].ip, PING_FALLBACK_COUNT, PING_FALLBACK_TIMEOUT, 0);
                        // -1 说明 ICMP 句柄都建不起来，按占用保守处理
                        items[i].occupied = (r != 0);
                    }
                }));
            }
            for (auto *t : ts) t->start();
            for (auto *t : ts) { t->wait(); delete t; }

            if (m_cancelled.load()) break;

            QStringList detail;
            for (int i = 0; i < static_cast<int>(items.size()); ++i) {
                if (items[i].occupied) {
                    detail << QString(".%1 占").arg(items[i].last);
                } else {
                    queue.append(items[i].last);
                    detail << QString(".%1 空").arg(items[i].last);
                }
            }
            emit logMessage(QString("  结果: %1").arg(detail.join("  ")), "#a0a0a0");
            emit logMessage(QString("  本批空闲 %1/%2").arg(queue.size()).arg(items.size()),
                            queue.isEmpty() ? "#fbbf24" : "#4ade80");

            if (queue.isEmpty()) {
                emit logMessage("  本批全被占用, 抽下一批", "#fbbf24");
                continue;
            }

            // 洗牌，避免总是先试最小的那个
            const int qn = static_cast<int>(queue.size());
            for (int i = qn - 1; i > 0; --i) {
                int j = QRandomGenerator::global()->bounded(i + 1);
                int tmp = queue[i];
                queue[i] = queue[j];
                queue[j] = tmp;
            }
            emit progress(18, QString("第 %1 批待试 %2 个").arg(batch).arg(queue.size()));
        }

        int tryLast = 0;
        if (arpMode) {
            tryLast = queue.takeFirst();
        } else {
            int guard = 0;
            while (guard++ < 5000) {
                int last = scanFirst + int(QRandomGenerator::global()->bounded(span));
                if (probed.contains(last)) continue;
                probed.insert(last);
                tryLast = last;
                break;
            }
            if (tryLast == 0) {
                emit logMessage(QString("\n*** 网段内 %1 个地址都已尝试 ***").arg(span), "#f87171");
                break;
            }
            emit logMessage(QString("\n--- 第 %1 次尝试: 随机抽取 .%2 (DAD 判定冲突) ---").arg(attempts + 1).arg(tryLast), "#60a5fa");
        }
        ++attempts;
        DWORD tryIp = ipOf(tryLast);
        QString tryStr = ipToString(tryIp);

        emit logMessage(QString("\n>> 尝试IP: %1").arg(tryStr), "#60a5fa");
        emit progress(70, QString("设置IP %1").arg(tryStr));

        if (!setIP(tryLast)) {
            emit logMessage("设置失败, 换下一个", "#f87171");
            continue;
        }

        // 1) 等地址真正下发到网卡
        emit logMessage("等待地址下发...", "#a0a0a0");
        if (!waitForAddress(tryIp, SETTLE_MAX_MS)) {
            emit logMessage(QString("地址 %1 秒内未生效, 换下一个").arg(SETTLE_MAX_MS / 1000), "#f87171");
            continue;
        }

        // 2) 主动检查就绪：链路 Up / 地址过 DAD / 路由就绪 / 网关 ARP 可达
        //    四项满足立刻开测，不再盲等固定秒数
        emit progress(74, "检查网络就绪状态");
        bool conflict = false;
        bool ready = waitUntilReady(tryIp, gwIp, ifIndex, READY_TIMEOUT_MS, conflict);
        if (conflict) {
            emit logMessage("该地址存在冲突, 换下一个", "#f87171");
            continue;
        }
        if (!ready) {
            emit logMessage("未完全就绪, 仍尝试验证 (结果可能偏悲观)", "#fbbf24");
        }
        if (m_cancelled.load()) break;

        flushDns();

        // 3) 先确认这个地址没被别人同时抢走
        emit progress(80, "冲突自检");
        if (!confirmOwnership(tryIp, localMac, localMacLen)) {
            emit logMessage("该地址已被他人占用, 换下一个", "#f87171");
            continue;
        }

        // 4) 先测网关：网关就丢包说明是本地链路问题，换 IP 也没用
        emit logMessage(QString("测网关 %1 (%2 包)...").arg(ipToString(gwIp)).arg(GW_CHECK_COUNT), "#a0a0a0");
        int gwReplies = pingCount(gwIp, GW_CHECK_COUNT, GW_CHECK_TIMEOUT, GW_CHECK_INTERVAL);
        if (gwReplies < GW_CHECK_COUNT) {
            emit logMessage(QString("网关丢包 %1/%2, 本地链路不稳").arg(GW_CHECK_COUNT - gwReplies).arg(GW_CHECK_COUNT),
                            "#fbbf24");
        } else {
            emit logMessage(QString("网关 %1/%2 全通").arg(gwReplies).arg(GW_CHECK_COUNT), "#4ade80");
        }

        // 5) 再测外网丢包
        emit progress(88, "验证外网稳定性");
        emit logMessage(QString("验证稳定性: 外网 %1 包, 间隔 %2 ms...").arg(VERIFY_COUNT).arg(VERIFY_INTERVAL),
                        "#fbbf24");
        int replies = verifyBaidu();
        int lost = VERIFY_COUNT - replies;
        emit logMessage(QString("外网验证: 收到 %1/%2 (丢 %3)").arg(replies).arg(VERIFY_COUNT).arg(lost),
                        lost == 0 ? "#4ade80" : "#f87171");

        if (replies == VERIFY_COUNT) {
            success = true;
            finalLast = tryLast;
            emit logMessage(">> 验证通过! IP稳定可用", "#4ade80");
            break;
        }

        // 丢包时把网关结果一起摆出来，便于判断是链路问题还是地址问题
        emit logMessage(QString(">> 有丢包 (丢失 %1 个包, 网关 %2/%3), 等待你的选择...")
                            .arg(lost).arg(gwReplies).arg(GW_CHECK_COUNT),
                        "#fbbf24");
        emit progress(96, QString("等待选择: 继续使用 %1 或换一个").arg(tryStr));

        {
            QMutexLocker locker(&m_mutex);
            m_waiting = true;
            m_keep = false;
        }
        emit askUser(tryStr, replies, VERIFY_COUNT);

        bool keep = false;
        {
            QMutexLocker locker(&m_mutex);
            while (m_waiting && !m_cancelled.load()) {
                m_cond.wait(&m_mutex, 200);
            }
            keep = m_keep;
        }

        if (keep) {
            success = true;
            finalLast = tryLast;
            emit logMessage(">> 已按你的选择继续使用该IP (存在丢包)", "#fbbf24");
        } else {
            emit logMessage(">> 已按你的选择换下一个IP", "#f87171");
        }
    }

    if (success) {
        emit logMessage("\n=== 设置完成 ===", "#4ade80");
        emit logMessage(QString("环境:  %1").arg(m_profile.name), "#4ade80");
        emit logMessage(QString("新IP:  %1").arg(ipToString(ipOf(finalLast))), "#4ade80");
        emit logMessage(QString("掩码:  %1.%2.%3.%4").arg(m_profile.mask0).arg(m_profile.mask1).arg(m_profile.mask2).arg(m_profile.mask3), "#4ade80");
        emit logMessage(QString("网关:  %1.%2.%3.%4").arg(m_profile.gw0).arg(m_profile.gw1).arg(m_profile.gw2).arg(m_profile.gw3), "#4ade80");
        emit logMessage(QString("DNS:   %1").arg(m_profile.dns.join(", ")), "#4ade80");
        emit progress(100, "完成");
    } else {
        emit logMessage("\n*** 未能找到稳定可用IP, 请重试 ***", "#f87171");
        emit progress(100, "失败");
    }

    emit done(success);
}
