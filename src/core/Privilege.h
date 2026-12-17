#pragma once

#include <QString>
#include <QStringList>

namespace inode {

// A privilege-escalated command line, ready for `QProcess::start(launcher, args)`.
struct Escalation {
    QString     launcher;   // program to exec; empty = no variant available
    QStringList args;       // argv for launcher (program + its own arguments)

    bool isEmpty() const { return launcher.isEmpty(); }
};

// Build the command lines that run `program` (one of the root helpers:
// inode-svpn-helper, inode-l2tp-helper, inode-dot1x-helper,
// inode-ipcfg-helper) as root. Both variants run the same program with the
// same arguments, so a caller can prefer `primary` and fall back to `fallback`
// when the first one is refused:
//
//   primary  — polkit's `pkexec`: one prompt per login, cached by the agent.
//              Empty when pkexec is not installed and sudo has to be primary.
//   fallback — `sudo -n program`: needs no polkit agent, which is what breaks
//              on minimal desktops or when the prompt is never answered. It
//              only succeeds when the administrator allow-listed the helper
//              with NOPASSWD (docs/TROUBLESHOOTING.md §4).
//
// When the client already runs as root both variants are the plain invocation.
// `preserveEnv` names variables pkexec/sudo would strip from the environment
// (the SPA knock travels in H3C_SPA_*); pass {} when there are none. Both
// out-parameters may be null. Returns false only when neither path exists —
// no pkexec and no sudo — which the caller must report to the user.
bool buildEscalations(const QString& program,
                      const QStringList& programArgs,
                      const QStringList& preserveEnv = {},
                      Escalation* primary = nullptr,
                      Escalation* fallback = nullptr);

} // namespace inode