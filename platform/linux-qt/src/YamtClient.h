#pragma once

#include <QObject>
#include <QString>

struct YamtCore;

/// Thin Qt wrapper around the yamt C core library.
///
/// Operations are synchronous and may be called from a worker thread. Log
/// messages are re-emitted as `logMessage` and automatically queued to the
/// thread that owns this object.
class YamtClient : public QObject {
    Q_OBJECT
public:
    explicit YamtClient(QObject *parent = nullptr);
    ~YamtClient() override;

    void setBaseDir(const QString &dir);

    bool identify();
    bool read(QString *savedPath);
    bool write(const QString &dumpPath);
    bool reset();
    bool format(const QString &inputHex, bool factoryFormat);

    QString lastError() const;

    static QString describeReader();
    static bool validateDump(const QString &path, QString *summary);
    static QString version();

signals:
    void logMessage(int level, const QString &message);

private:
    static void logCallback(int level, const char *message, void *userdata);

    YamtCore *m_core = nullptr;
};
