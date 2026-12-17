#include "Privilege.h"

#include <QStandardPaths>

#include <unistd.h>

namespace inode {

namespace {

// pkexec/sudo only hand over the environment variables we name; everything
// else is stripped so a privileged helper never inherits user secrets.
// Both accept the same "--preserve-env=A,B" spelling, which must come before
// the program being run.
QString preserveEnvOption(const QStringList& names) {
    if (names.isEmpty()) return {};
    return QStringLiteral("--preserve-env=") + names.join(QLatin1Char(','));
}

} // namespace

bool buildEscalations(const QString& program,
                      const QStringList& programArgs,
                      const QStringList& preserveEnv,
                      Escalation* primary,
                      Escalation* fallback) {
    if (program.isEmpty()) return false;

    // Already root: run the program directly, nothing to escalate.
    if (geteuid() == 0) {
        const Escalation direct{program, programArgs};
        if (primary)  *primary  = direct;
        if (fallback) *fallback = direct;
        return true;
    }

    const QString preserve  = preserveEnvOption(preserveEnv);
    const QString pkexecExe = QStandardPaths::findExecutable(QStringLiteral("pkexec"));
    const QString sudoExe   = QStandardPaths::findExecutable(QStringLiteral("sudo"));

    // pkexec first: it is the one that asks the user instead of failing hard,
    // and its result is cached for the whole login.
    if (primary && !pkexecExe.isEmpty()) {
        primary->launcher = pkexecExe;
        primary->args     = QStringList{} << program << programArgs;
        if (!preserve.isEmpty()) primary->args.prepend(preserve);
    }

    if (fallback && !sudoExe.isEmpty()) {
        fallback->launcher = sudoExe;
        fallback->args     = QStringList{} << QStringLiteral("-n");
        if (!preserve.isEmpty()) fallback->args << preserve;
        fallback->args << program << programArgs;
    }

    // No pkexec? sudo becomes the primary path instead: -n keeps a
    // TTY-less failure silent and fast rather than hanging on a prompt.
    if (primary && primary->isEmpty() && !sudoExe.isEmpty()) {
        *primary = *fallback;
    }
    return !pkexecExe.isEmpty() || !sudoExe.isEmpty();
}

} // namespace inode