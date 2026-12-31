#include "YamtClient.h"

#include "yamt_core.h"

namespace {

QString fromC(const char *text)
{
    return text ? QString::fromUtf8(text) : QString();
}

} // namespace

YamtClient::YamtClient(QObject *parent)
    : QObject(parent)
{
    m_core = yamt_core_new();
    yamt_core_set_log_callback(m_core, &YamtClient::logCallback, this);
}

YamtClient::~YamtClient()
{
    if (m_core) {
        yamt_core_set_log_callback(m_core, nullptr, nullptr);
        yamt_core_free(m_core);
        m_core = nullptr;
    }
}

void YamtClient::logCallback(int level, const char *message, void *userdata)
{
    auto *self = static_cast<YamtClient *>(userdata);
    if (!self || !message) {
        return;
    }
    emit self->logMessage(level, QString::fromUtf8(message));
}

void YamtClient::setBaseDir(const QString &dir)
{
    const QByteArray bytes = dir.toUtf8();
    yamt_core_set_base_dir(m_core, dir.isEmpty() ? nullptr : bytes.constData());
}

bool YamtClient::identify()
{
    return yamt_identify(m_core) == 0;
}

bool YamtClient::read(QString *savedPath)
{
    char buffer[4096] = {0};
    const bool ok = yamt_read(m_core, buffer, sizeof(buffer)) == 0;
    if (savedPath) {
        *savedPath = fromC(buffer);
    }
    return ok;
}

bool YamtClient::write(const QString &dumpPath)
{
    const QByteArray bytes = dumpPath.toUtf8();
    return yamt_write(m_core, bytes.constData()) == 0;
}

bool YamtClient::reset()
{
    return yamt_reset(m_core) == 0;
}

bool YamtClient::format(const QString &inputHex, bool factoryFormat)
{
    const QString trimmed = inputHex.trimmed();
    const QByteArray bytes = trimmed.toUtf8();
    return yamt_format(m_core, bytes.isEmpty() ? nullptr : bytes.constData(),
                       factoryFormat ? 1 : 0) == 0;
}

QString YamtClient::lastError() const
{
    return fromC(yamt_core_last_error(m_core));
}

QString YamtClient::describeReader()
{
    char *text = yamt_reader_describe();
    const QString result = fromC(text);
    yamt_string_free(text);
    return result.isEmpty() ? QStringLiteral("No reader detected") : result;
}

bool YamtClient::validateDump(const QString &path, QString *summary)
{
    const QByteArray bytes = path.toUtf8();
    char buffer[512] = {0};
    const bool ok = yamt_validate_dump(bytes.constData(), buffer, sizeof(buffer)) == 0;
    if (summary) {
        *summary = fromC(buffer);
    }
    return ok;
}

QString YamtClient::version()
{
    return fromC(yamt_version());
}
