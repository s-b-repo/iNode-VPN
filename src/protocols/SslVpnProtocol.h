#pragma once

#include "core/Profile.h"
#include "core/Privilege.h"
#include "core/Protocol.h"

#include <QUuid>
#include <QProcessEnvironment>

class QProcess;
class QProcessEnvironment;
class QTimer;

namespace inode {

// H3C SSL VPN (iNode "SVPN", protocol V7) — XML-over-HTTPS auth followed by a
// NET_EXTEND data tunnel over TLS, programmed into a TUN device.
//
// Rather than re-deriving the wire format in C++, this plugin drives the
// bundled clean-room backend (`backends/h3csvpn`, a small pure-Python
// implementation reverse-engineered from the unstripped Linux iNode 7.3
// client and validated against a live SSLVPN-Gateway/7.0). This mirrors how
// the 802.1X plugin wraps minieap and the L2TP plugin wraps strongswan: the
// proprietary protocol lives in a dedicated, separately-testable backend, and
// the Qt layer owns the UI/state/credential/stat surface.
//
// Flow:
//   1. Build the backend command line from the Profile (gateway, user, domain,
//      TLS trust, client cert, --auto-captcha).
//   2. The tunnel needs CAP_NET_ADMIN, so launch via the inode-svpn-helper
//      through pkexec (or directly if already root). The password is streamed
//      to the helper on stdin, never placed in argv.
//   3. Parse the backend's stdout/stderr to drive the connection state and
//      live stats (interface / IP / DNS).
//   4. disconnect() runs `inode-svpn-helper stop`, which SIGINTs the backend
//      so it logs out of the gateway and tears the TUN down cleanly.
//
// Limitations are the backend's: GM/SM2 (CNTLS / SKF UKey) gateways and
// Zero-Trust SDP registration are out of scope. See backends/h3csvpn and
// docs/PROTOCOLS.md.
class SslVpnProtocol : public IProtocol {
    Q_OBJECT
public:
    // `kind` is SslVpn normally, Sdp when created for an SDP profile (same
    // backend, preceded by the SPA knock) so reporting/logs stay accurate.
    explicit SslVpnProtocol(QObject* parent = nullptr,
                            ProtocolKind kind = ProtocolKind::SslVpn);
    ~SslVpnProtocol() override;

    ProtocolKind kind() const override { return m_kind; }
    bool isImplemented() const override { return true; }

    void connectWith(const Profile& profile) override;
    void disconnect() override;

private:
    void onReadyRead();
    void onFinished(int exitCode, int exitStatus);
    void pollStats();

    // (Re)start the escalated helper process and stream the stored password on
    // its stdin (never argv/ps). Returns false when the process could not even
    // be started — helper missing or not executable.
    bool startHelper(const Escalation& esc);

    // Build the escalation command lines for `helperArgs` (see
    // core/Privilege.h): pkexec as primary, passwordless sudo as fallback.
    // Either out-parameter may be null. false = no escalation path exists.
    bool buildHelperInvocation(const QStringList& helperArgs,
                               Escalation* primary, Escalation* fallback,
                               const QStringList& preserveEnv = {}) const;
    // Ask the helper to tear the tunnel down (SIGINTs the root backend).
    // Detached: disconnect()/shutdown must never block the GUI for the
    // backend's full logout+teardown; the backend's finished() reports
    // Disconnected once it is really gone.
    void requestStopDetached();

    // Locate the vendored python backend dir (the one *containing* h3csvpn/).
    static QString backendDir();
    // Locate the inode-svpn-helper script.
    static QString helperPath();

    ProtocolKind m_kind    = ProtocolKind::SslVpn;
    QProcess* m_proc       = nullptr;
    QTimer*   m_statsTimer = nullptr;
    QString   m_connName;        // svpn-<id8>; also the helper pidfile key
    QString   m_iface;           // TUN device the backend reports
    QString   m_password;        // held until streamed, or until a retry reuses it
    QString   m_lastError;       // last "[x] ..." line from the backend
    Escalation m_fallbackEsc;    // no-polkit path (sudo -n), used only on refusal
    QProcessEnvironment m_procEnv;   // SPA env, re-applied to a retry's process
    bool      m_fallbackValid    = false;
    bool      m_escalationRetried = false;   // one automatic retry per connect
    bool      m_startFailed      = false;
    bool      m_userDisconnect = false;
};

} // namespace inode
