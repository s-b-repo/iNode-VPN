#include "WlanProtocol.h"

#include "core/CredentialStore.h"
#include "core/Logger.h"

#include <QProcess>
#include <QStandardPaths>

namespace inode {

WlanProtocol::WlanProtocol(QObject* parent) : IProtocol(parent) {
    m_inner = new Dot1xProtocol(this);
    connect(m_inner, &IProtocol::stateChanged, this, [this](ConnectionState s) { setState(s); });
    connect(m_inner, &IProtocol::logLine,      this, &IProtocol::logLine);
    connect(m_inner, &IProtocol::errorOccurred, this, &IProtocol::errorOccurred);
    connect(m_inner, &IProtocol::statsUpdated, this, [this](const ConnectionStats& s) { setStats(s); });
}

WlanProtocol::~WlanProtocol() = default;

void WlanProtocol::connectWith(const Profile& profile) {
    m_cancelled = false;
    m_iface = profile.iface;
    m_ssid  = profile.wlanSsid;

    if (m_ssid.isEmpty()) {
        Logger::instance().info(QStringLiteral("WLAN: no SSID set, running plain 802.1X on %1").arg(m_iface));
        runDot1x(profile);
        return;
    }
    associate(profile);
}

void WlanProtocol::associate(const Profile& profile) {
    const QString nmcli = QStandardPaths::findExecutable(QStringLiteral("nmcli"));
    if (nmcli.isEmpty()) {
        emit errorOccurred(tr("WLAN requires nmcli (NetworkManager) to associate with SSIDs."));
        setState(ConnectionState::Failed);
        return;
    }

    QString pw;
    CredentialStore::instance().retrieve(profile.id, &pw);

    setState(ConnectionState::Connecting);
    Logger::instance().info(tr("WLAN: associating with SSID '%1' on %2").arg(m_ssid, m_iface));

    // --ask makes nmcli read the password from stdin. Passing it as the
    // `password` argument would expose it in argv/ps to every local user.
    QStringList args{QStringLiteral("--ask"),
                     QStringLiteral("device"), QStringLiteral("wifi"),
                     QStringLiteral("connect"), m_ssid};
    if (!m_iface.isEmpty()) { args << QStringLiteral("ifname") << m_iface; }
    if (profile.wlanHiddenSsid) { args << QStringLiteral("hidden") << QStringLiteral("yes"); }

    auto* p = new QProcess(this);
    m_assoc = p;
    p->setProcessChannelMode(QProcess::MergedChannels);
    connect(p, &QProcess::readyRead, this, [this, p] {
        while (p->canReadLine()) {
            const QString line = QString::fromUtf8(p->readLine()).trimmed();
            if (!line.isEmpty()) emit logLine(line);
        }
    });
    connect(p, &QProcess::finished, this,
            [this, p, profile](int exitCode, QProcess::ExitStatus) {
        if (m_assoc == p) m_assoc = nullptr;
        p->deleteLater();
        if (m_cancelled) return;   // disconnected mid-association: stay down
        if (exitCode != 0) {
            emit errorOccurred(tr("Wi-Fi association failed (nmcli exited with code %1) — "
                                  "check the SSID and Wi-Fi password, that the network is "
                                  "in range, and that NetworkManager manages %2.")
                                   .arg(exitCode).arg(m_iface.isEmpty() ? tr("the Wi-Fi interface") : m_iface));
            setState(ConnectionState::Failed);
            return;
        }
        runDot1x(profile);
    });

    p->start(QStandardPaths::findExecutable(QStringLiteral("nmcli")), args);
    if (!pw.isEmpty()) {
        p->write(pw.toUtf8());
        p->write("\n");
    }
    p->closeWriteChannel();
}

void WlanProtocol::runDot1x(const Profile& profile) {
    m_inner->connectWith(profile);
}

void WlanProtocol::disconnect() {
    m_cancelled = true;
    if (m_assoc && m_assoc->state() != QProcess::NotRunning)
        m_assoc->terminate();
    if (m_inner) m_inner->disconnect();
    const QString nmcli = QStandardPaths::findExecutable(QStringLiteral("nmcli"));
    if (!nmcli.isEmpty()) {
        if (!m_iface.isEmpty()) {
            // Disconnect the device itself: an SSID is not necessarily a
            // connection id, and `connection down <ssid>` can fail (or tear
            // down a connection profile we did not create) on multi-profile
            // systems.
            QProcess::startDetached(nmcli,
                {QStringLiteral("device"), QStringLiteral("disconnect"), m_iface});
        } else if (!m_ssid.isEmpty()) {
            QProcess::startDetached(nmcli,
                {QStringLiteral("connection"), QStringLiteral("down"), m_ssid});
        }
    }
}

} // namespace inode
