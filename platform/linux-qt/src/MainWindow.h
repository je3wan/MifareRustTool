#pragma once

#include <QMainWindow>
#include <QString>
#include <QVector>

#include <functional>

class QAction;
class QCheckBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QTabWidget;
class QThread;
class QWidget;
class YamtClient;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    bool event(QEvent *event) override;
    void closeEvent(QCloseEvent *event) override;

private slots:
    void onLogMessage(int level, const QString &message);
    void refreshReader();
    void clearCurrentLog();
    void browseDump();
    void openDumpsFolder();
    void startIdentify();
    void startRead();
    void startWrite();
    void startReset();
    void startFormat();

private:
    enum class Op { Identify, Read, Write, Reset, Format };

    void setupUi();
    void setupMenus();
    QPlainTextEdit *createLogView();
    void appendLog(QPlainTextEdit *view, int level, const QString &message);
    void startOperation(Op op, const QString &label,
                        std::function<bool(YamtClient &, QString *)> work);
    void finishOperation(Op op, const QString &label, bool success);
    void setBusy(bool busy);
    QString dumpsBaseDir() const;
    QString dumpsDirectory() const;

    YamtClient *m_client = nullptr;
    QTabWidget *m_tabs = nullptr;
    QPlainTextEdit *m_logs[5] = {nullptr, nullptr, nullptr, nullptr, nullptr};
    QPushButton *m_actionButtons[5] = {nullptr, nullptr, nullptr, nullptr, nullptr};
    QVector<QWidget *> m_busyDisabled;

    QLabel *m_readerDot = nullptr;
    QLabel *m_readerLabel = nullptr;
    QPushButton *m_refreshButton = nullptr;

    QLineEdit *m_dumpPathEdit = nullptr;
    QLabel *m_writeSummary = nullptr;
    QPushButton *m_browseButton = nullptr;

    QLineEdit *m_formatInput = nullptr;
    QCheckBox *m_wipeCheck = nullptr;

    QLabel *m_dumpsLabel = nullptr;
    QPushButton *m_openDumpsButton = nullptr;

    QProgressBar *m_progress = nullptr;

    QThread *m_worker = nullptr;
    bool m_busy = false;
    int m_activeTab = 0;
    Op m_activeOp = Op::Identify;
    QString m_activeLabel;
};
