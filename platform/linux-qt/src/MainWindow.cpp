#include "MainWindow.h"

#include "YamtClient.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QFontDatabase>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMetaObject>
#include <QPainter>
#include <QPalette>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QScrollBar>
#include <QSettings>
#include <QStandardPaths>
#include <QStatusBar>
#include <QTabWidget>
#include <QTextCursor>
#include <QTextCharFormat>
#include <QThread>
#include <QUrl>
#include <QVBoxLayout>

namespace {

const char *const WELCOME_MESSAGE =
    "\n\nMifareRustTool supports ACR122U and PN532 V2.0 NFC devices.\n"
    "You can read, write, reset and format MIFARE S50 1K Gen1 UID Unlocked, Gen1 UID Locked, Gen1A, Gen1B and Gen2 CUID tags.\n";

const char *const RESET_CONFIRM =
    "Resetting the NFC tag will erase all stored data.\n"
    "Do you wish to continue?";

const char *const FORMAT_CONFIRM =
    "Factory format the tag and erase everything.\n"
    "Do you wish to continue?";

const char *const FORMAT_NO_WIPE_CONFIRM =
    "Rewrite the manufacturer block (UID) without wiping the rest of the tag.\n"
    "Do you wish to continue?";

const char *const FORMAT_WRONG_LENGTH =
    "Error: Wrong length of UID (4 byte) / Block 0 (16 byte)";

void applySubtlePalette(QLabel *label)
{
    QPalette palette = label->palette();
    QColor color = palette.color(QPalette::WindowText);
    color.setAlpha(170);
    palette.setColor(QPalette::WindowText, color);
    label->setPalette(palette);
}

QPixmap dotPixmap(const QColor &color)
{
    QPixmap pixmap(24, 24);
    pixmap.fill(Qt::transparent);
    pixmap.setDevicePixelRatio(2.0);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing, true);
    painter.setPen(Qt::NoPen);
    painter.setBrush(color);
    painter.drawEllipse(QRectF(1, 1, 10, 10));
    return pixmap;
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    m_client = new YamtClient(this);
    m_client->setBaseDir(dumpsBaseDir());

    setupUi();
    setupMenus();

    connect(m_client, &YamtClient::logMessage, this, &MainWindow::onLogMessage);

    QSettings settings;
    const QByteArray geometry = settings.value("window/geometry").toByteArray();
    if (!geometry.isEmpty()) {
        restoreGeometry(geometry);
    } else {
        resize(1000, 760);
    }
    const int tab = settings.value("window/tab", 0).toInt();
    if (tab >= 0 && tab < m_tabs->count()) {
        m_tabs->setCurrentIndex(tab);
    }

    refreshReader();

    // Intro banner in the Identify log, matching the original application.
    appendLog(m_logs[0], 1, QString::fromUtf8(WELCOME_MESSAGE));
}

MainWindow::~MainWindow()
{
    if (m_worker) {
        m_worker->wait();
        delete m_worker;
        m_worker = nullptr;
    }
}

QString MainWindow::dumpsBaseDir() const
{
    QString base = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
    if (base.isEmpty()) {
        base = QDir::homePath();
    }
    return QDir(base).filePath(QStringLiteral("MifareRustTool"));
}

QString MainWindow::dumpsDirectory() const
{
    return QDir(dumpsBaseDir()).filePath(QStringLiteral("dumps"));
}

QPlainTextEdit *MainWindow::createLogView()
{
    auto *view = new QPlainTextEdit;
    view->setReadOnly(true);
    view->setUndoRedoEnabled(false);
    view->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    view->setPlaceholderText(tr("Log output appears here."));
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    if (mono.pointSizeF() <= 0.0) {
        mono.setPointSizeF(10.0);
    }
    view->setFont(mono);
    return view;
}

void MainWindow::appendLog(QPlainTextEdit *view, int level, const QString &message)
{
    if (!view) {
        return;
    }
    const bool dark = view->palette().color(QPalette::Base).lightness() < 128;
    QColor color;
    switch (level) {
    case 0: // trace
        color = dark ? QColor("#9e9e9e") : QColor("#757575");
        break;
    case 1: // debug
        color = dark ? QColor("#64b5f6") : QColor("#1565c0");
        break;
    case 2: // information
        color = dark ? QColor("#81c784") : QColor("#2e7d32");
        break;
    case 3: // warning
        color = dark ? QColor("#ffb74d") : QColor("#e65100");
        break;
    case 4: // error
        color = dark ? QColor("#ef5350") : QColor("#c62828");
        break;
    default: // critical
        color = dark ? QColor("#ff5252") : QColor("#8e0000");
        break;
    }

    QTextCursor cursor(view->document());
    cursor.movePosition(QTextCursor::End);
    if (!view->document()->isEmpty()) {
        cursor.insertBlock();
    }
    const QString timestamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    QTextCharFormat format;
    format.setForeground(color);
    cursor.insertText(QStringLiteral("%1 - %2").arg(timestamp, message), format);

    view->setTextCursor(cursor);
    view->ensureCursorVisible();
    if (QScrollBar *bar = view->verticalScrollBar()) {
        bar->setValue(bar->maximum());
    }
}

void MainWindow::onLogMessage(int level, const QString &message)
{
    if (m_activeTab >= 0 && m_activeTab < 5) {
        appendLog(m_logs[m_activeTab], level, message);
    }
}

void MainWindow::setupUi()
{
    setWindowTitle(tr("MifareRustTool v1.4.0"));
    setWindowIcon(QIcon(QStringLiteral(":/logo.png")));
    setMinimumSize(780, 580);

    auto *central = new QWidget(this);
    auto *root = new QVBoxLayout(central);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    // ---- Header -----------------------------------------------------------
    auto *header = new QWidget(central);
    auto *headerLayout = new QHBoxLayout(header);
    headerLayout->setContentsMargins(18, 14, 18, 12);
    headerLayout->setSpacing(14);

    auto *logo = new QLabel(header);
    const QPixmap pixmap(QStringLiteral(":/logo.png"));
    logo->setPixmap(pixmap.scaled(56, 56, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    logo->setFixedSize(56, 56);
    headerLayout->addWidget(logo, 0, Qt::AlignVCenter);

    auto *titleBox = new QVBoxLayout;
    titleBox->setSpacing(2);
    auto *title = new QLabel(tr("MifareRustTool"), header);
    QFont titleFont = title->font();
    if (titleFont.pointSizeF() > 0.0) {
        titleFont.setPointSizeF(titleFont.pointSizeF() + 5.0);
    }
    titleFont.setBold(true);
    title->setFont(titleFont);
    auto *subtitle = new QLabel(tr("MIFARE Classic S50 1K  -  ACR122U USB / PN532 V2.0"), header);
    applySubtlePalette(subtitle);
    titleBox->addWidget(title);
    titleBox->addWidget(subtitle);
    headerLayout->addLayout(titleBox, 1);

    auto *readerBox = new QVBoxLayout;
    readerBox->setSpacing(3);
    auto *readerRow = new QHBoxLayout;
    readerRow->setSpacing(8);
    m_readerDot = new QLabel(header);
    m_readerDot->setFixedSize(12, 12);
    m_readerDot->setPixmap(dotPixmap(QColor("#9e9e9e")));
    readerRow->addWidget(m_readerDot, 0, Qt::AlignVCenter);
    m_readerLabel = new QLabel(tr("Detecting reader..."), header);
    m_readerLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    readerRow->addWidget(m_readerLabel, 0, Qt::AlignVCenter);
    m_refreshButton = new QPushButton(tr("Rescan"), header);
    m_refreshButton->setToolTip(tr("Scan USB and serial ports for a connected reader"));
    m_refreshButton->setAutoDefault(false);
    connect(m_refreshButton, &QPushButton::clicked, this, &MainWindow::refreshReader);
    readerRow->addWidget(m_refreshButton, 0, Qt::AlignVCenter);
    readerBox->addLayout(readerRow);
    auto *readerCaption = new QLabel(tr("Reader is detected automatically"), header);
    readerCaption->setAlignment(Qt::AlignRight);
    QFont captionFont = readerCaption->font();
    if (captionFont.pointSizeF() > 0.0) {
        captionFont.setPointSizeF(captionFont.pointSizeF() - 1.0);
    }
    readerCaption->setFont(captionFont);
    applySubtlePalette(readerCaption);
    readerBox->addWidget(readerCaption);
    headerLayout->addLayout(readerBox, 0);

    root->addWidget(header);

    auto *separator = new QFrame(central);
    separator->setFrameShape(QFrame::HLine);
    separator->setFrameShadow(QFrame::Sunken);
    root->addWidget(separator);

    // ---- Tabs -------------------------------------------------------------
    m_tabs = new QTabWidget(central);
    m_tabs->setDocumentMode(false);
    root->addWidget(m_tabs, 1);

    auto makeActionButton = [this](const QString &text) {
        auto *button = new QPushButton(text);
        QFont font = button->font();
        font.setBold(true);
        button->setFont(font);
        button->setMinimumHeight(34);
        button->setMinimumWidth(160);
        button->setAutoDefault(false);
        m_busyDisabled.append(button);
        return button;
    };
    auto makeClearButton = [this]() {
        auto *button = new QPushButton(tr("Clear Log"));
        button->setMinimumHeight(34);
        button->setMinimumWidth(110);
        button->setAutoDefault(false);
        return button;
    };
    auto makeButtonRow = [](QWidget *left, QWidget *right) {
        auto *row = new QHBoxLayout;
        row->setSpacing(8);
        if (left) {
            row->addWidget(left);
        }
        row->addStretch(1);
        if (right) {
            row->addWidget(right);
        }
        return row;
    };

    // Identify
    {
        auto *log = createLogView();
        m_logs[0] = log;
        auto *button = makeActionButton(tr("Identify Tag"));
        m_actionButtons[0] = button;
        connect(button, &QPushButton::clicked, this, &MainWindow::startIdentify);
        auto *clear = makeClearButton();
        connect(clear, &QPushButton::clicked, this, &MainWindow::clearCurrentLog);

        auto *controls = new QVBoxLayout;
        controls->addLayout(makeButtonRow(button, clear));

        auto *page = new QWidget;
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 14, 16, 16);
        layout->setSpacing(10);
        auto *desc = new QLabel(tr("Reads the tag UID, BCC, SAK, ATQA and access conditions without modifying the tag."));
        desc->setWordWrap(true);
        layout->addWidget(desc);
        layout->addLayout(controls);
        layout->addWidget(log, 1);
        m_tabs->addTab(page, tr("Identify"));
    }

    // Read
    {
        auto *log = createLogView();
        m_logs[1] = log;
        auto *button = makeActionButton(tr("Read Tag"));
        m_actionButtons[1] = button;
        connect(button, &QPushButton::clicked, this, &MainWindow::startRead);
        m_openDumpsButton = new QPushButton(tr("Open Dumps Folder"));
        m_openDumpsButton->setMinimumHeight(34);
        m_openDumpsButton->setAutoDefault(false);
        m_busyDisabled.append(m_openDumpsButton);
        connect(m_openDumpsButton, &QPushButton::clicked, this, &MainWindow::openDumpsFolder);
        auto *clear = makeClearButton();
        connect(clear, &QPushButton::clicked, this, &MainWindow::clearCurrentLog);

        auto *controls = new QVBoxLayout;
        auto *row = new QHBoxLayout;
        row->setSpacing(8);
        row->addWidget(button);
        row->addWidget(m_openDumpsButton);
        row->addStretch(1);
        row->addWidget(clear);
        controls->addLayout(row);
        m_dumpsLabel = new QLabel(tr("Dumps are saved to %1").arg(QDir::toNativeSeparators(dumpsDirectory())));
        m_dumpsLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        applySubtlePalette(m_dumpsLabel);
        controls->addWidget(m_dumpsLabel);

        auto *page = new QWidget;
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 14, 16, 16);
        layout->setSpacing(10);
        auto *desc = new QLabel(tr("Reads the full 1024-byte tag and saves it as a .dump file. Saved dumps always carry unlocked access conditions."));
        desc->setWordWrap(true);
        layout->addWidget(desc);
        layout->addLayout(controls);
        layout->addWidget(log, 1);
        m_tabs->addTab(page, tr("Read"));
    }

    // Write
    {
        auto *log = createLogView();
        m_logs[2] = log;
        auto *button = makeActionButton(tr("Write Dump"));
        m_actionButtons[2] = button;
        connect(button, &QPushButton::clicked, this, &MainWindow::startWrite);
        auto *clear = makeClearButton();
        connect(clear, &QPushButton::clicked, this, &MainWindow::clearCurrentLog);

        auto *controls = new QVBoxLayout;
        controls->setSpacing(8);

        auto *fileRow = new QHBoxLayout;
        fileRow->setSpacing(8);
        auto *fileLabel = new QLabel(tr("Dump file:"));
        m_dumpPathEdit = new QLineEdit;
        m_dumpPathEdit->setReadOnly(true);
        m_dumpPathEdit->setPlaceholderText(tr("Select a .dump file..."));
        m_browseButton = new QPushButton(tr("Browse..."));
        m_browseButton->setMinimumHeight(30);
        m_browseButton->setAutoDefault(false);
        m_busyDisabled.append(m_browseButton);
        connect(m_browseButton, &QPushButton::clicked, this, &MainWindow::browseDump);
        fileRow->addWidget(fileLabel, 0);
        fileRow->addWidget(m_dumpPathEdit, 1);
        fileRow->addWidget(m_browseButton, 0);
        controls->addLayout(fileRow);

        m_writeSummary = new QLabel(tr("No dump selected."));
        m_writeSummary->setWordWrap(true);
        applySubtlePalette(m_writeSummary);
        controls->addWidget(m_writeSummary);

        controls->addLayout(makeButtonRow(button, clear));

        auto *page = new QWidget;
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 14, 16, 16);
        layout->setSpacing(10);
        auto *desc = new QLabel(tr("Writes a .dump file to the tag. Gen1, Gen1A, Gen1B and Gen2 CUID tags are handled automatically."));
        desc->setWordWrap(true);
        layout->addWidget(desc);
        layout->addLayout(controls);
        layout->addWidget(log, 1);
        m_tabs->addTab(page, tr("Write"));
    }

    // Reset
    {
        auto *log = createLogView();
        m_logs[3] = log;
        auto *button = makeActionButton(tr("Reset Tag"));
        m_actionButtons[3] = button;
        connect(button, &QPushButton::clicked, this, &MainWindow::startReset);
        auto *clear = makeClearButton();
        connect(clear, &QPushButton::clicked, this, &MainWindow::clearCurrentLog);

        auto *controls = new QVBoxLayout;
        controls->addLayout(makeButtonRow(button, clear));

        auto *page = new QWidget;
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 14, 16, 16);
        layout->setSpacing(10);
        auto *desc = new QLabel(tr("Resets the tag by clearing its data blocks. This cannot be undone."));
        desc->setWordWrap(true);
        layout->addWidget(desc);
        layout->addLayout(controls);
        layout->addWidget(log, 1);
        m_tabs->addTab(page, tr("Reset"));
    }

    // Format
    {
        auto *log = createLogView();
        m_logs[4] = log;
        auto *button = makeActionButton(tr("Format Tag"));
        m_actionButtons[4] = button;
        connect(button, &QPushButton::clicked, this, &MainWindow::startFormat);
        auto *clear = makeClearButton();
        connect(clear, &QPushButton::clicked, this, &MainWindow::clearCurrentLog);

        auto *controls = new QVBoxLayout;
        controls->setSpacing(8);

        auto *inputRow = new QHBoxLayout;
        inputRow->setSpacing(8);
        auto *inputLabel = new QLabel(tr("New UID / Block 0:"));
        m_formatInput = new QLineEdit;
        m_formatInput->setPlaceholderText(tr("Optional: 8 hex digits (UID) or 32 hex digits (block 0)"));
        m_formatInput->setMaxLength(32);
        m_formatInput->setValidator(new QRegularExpressionValidator(
            QRegularExpression(QStringLiteral("[0-9A-Fa-f]{0,32}")), m_formatInput));
        m_formatInput->setClearButtonEnabled(true);
        m_busyDisabled.append(m_formatInput);
        inputRow->addWidget(inputLabel, 0);
        inputRow->addWidget(m_formatInput, 1);
        controls->addLayout(inputRow);

        m_wipeCheck = new QCheckBox(tr("Wipe tag and restore blank trailers (factory format)"));
        m_wipeCheck->setChecked(true);
        m_busyDisabled.append(m_wipeCheck);
        controls->addWidget(m_wipeCheck);

        controls->addLayout(makeButtonRow(button, clear));

        auto *page = new QWidget;
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 14, 16, 16);
        layout->setSpacing(10);
        auto *desc = new QLabel(tr("Factory formats a Gen1A or Gen1B UID Changeable tag. Leave the field empty for the default UID 01234567, enter 8 hex digits for a new 4-byte UID, or 32 hex digits for a full 16-byte block 0."));
        desc->setWordWrap(true);
        layout->addWidget(desc);
        layout->addLayout(controls);
        layout->addWidget(log, 1);
        m_tabs->addTab(page, tr("Format"));
    }

    setCentralWidget(central);

    // ---- Status bar -------------------------------------------------------
    m_progress = new QProgressBar(this);
    m_progress->setRange(0, 0);
    m_progress->setTextVisible(false);
    m_progress->setFixedWidth(140);
    m_progress->setFixedHeight(14);
    m_progress->hide();
    statusBar()->addPermanentWidget(m_progress);
    auto *versionLabel = new QLabel(tr("MifareRustTool v%1").arg(YamtClient::version()), this);
    applySubtlePalette(versionLabel);
    statusBar()->addPermanentWidget(versionLabel);
    statusBar()->showMessage(tr("Ready"));
}

void MainWindow::setupMenus()
{
    auto *fileMenu = menuBar()->addMenu(tr("&File"));
    auto *quitAction = fileMenu->addAction(tr("&Quit"));
    quitAction->setShortcut(QKeySequence::Quit);
    connect(quitAction, &QAction::triggered, this, &QWidget::close);

    auto *helpMenu = menuBar()->addMenu(tr("&Help"));
    auto *aboutAction = helpMenu->addAction(tr("&About MifareRustTool"));
    connect(aboutAction, &QAction::triggered, this, [this]() {
        QMessageBox::about(
            this,
            tr("About MifareRustTool"),
            tr("<h3>MifareRustTool</h3>"
               "<p>Version %1</p>"
               "<p>Native Qt6 front-end for MIFARE Classic S50 1K tags on ACR122U (USB) "
               "and PN532 V2.0 (UART) readers.</p>"
               "<p>Supports Gen1 UID Locked, Gen1A UID Changeable, Gen1B UID Changeable and "
               "Gen2 CUID tags.</p>"
               "<p><b>Author:</b> Jeewan<br>"
               "Based on Yet Another Mifare Tool (YAMT) by skylandersNFC.<br>"
               "Developed with the assistance of AI.</p>")
                .arg(YamtClient::version()));
    });
}

void MainWindow::refreshReader()
{
    const QString description = YamtClient::describeReader();
    const bool detected = !description.startsWith(QStringLiteral("No reader detected"), Qt::CaseInsensitive);

    if (m_readerDot) {
        m_readerDot->setPixmap(dotPixmap(detected ? QColor("#2e9e4f") : QColor("#9e9e9e")));
        m_readerDot->setToolTip(detected ? tr("Reader detected") : tr("No reader detected"));
    }
    m_readerLabel->setText(description);
    m_readerLabel->setToolTip(description);
}

void MainWindow::setBusy(bool busy)
{
    m_busy = busy;
    for (QWidget *widget : m_busyDisabled) {
        if (widget) {
            widget->setEnabled(!busy);
        }
    }
    if (m_progress) {
        m_progress->setVisible(busy);
    }
    if (m_refreshButton) {
        m_refreshButton->setEnabled(!busy);
    }
    if (busy) {
        statusBar()->showMessage(tr("Working..."));
    }
}

void MainWindow::startOperation(Op op, const QString &label,
                                std::function<bool(YamtClient &, QString *)> work)
{
    if (m_busy) {
        return;
    }
    m_activeTab = m_tabs->currentIndex();
    m_activeOp = op;
    m_activeLabel = label;
    setBusy(true);

    QThread *worker = QThread::create([this, op, label, work]() {
        QString info;
        bool ok = false;
        try {
            ok = work(*m_client, &info);
        } catch (...) {
            ok = false;
        }
        QMetaObject::invokeMethod(
            this,
            [this, op, label, ok]() { finishOperation(op, label, ok); },
            Qt::QueuedConnection);
    });
    m_worker = worker;
    worker->start();
}

void MainWindow::finishOperation(Op op, const QString &label, bool success)
{
    Q_UNUSED(op);
    if (m_worker) {
        m_worker->wait();
        m_worker->deleteLater();
        m_worker = nullptr;
    }
    setBusy(false);
    refreshReader();
    if (success) {
        statusBar()->showMessage(tr("%1 complete.").arg(label), 5000);
    } else {
        statusBar()->showMessage(tr("%1 failed - see log.").arg(label), 8000);
    }
}

void MainWindow::clearCurrentLog()
{
    const int index = m_tabs->currentIndex();
    if (index >= 0 && index < 5 && m_logs[index]) {
        m_logs[index]->clear();
    }
}

void MainWindow::browseDump()
{
    QSettings settings;
    const QString lastDir = settings.value("write/lastDumpDir", QDir::homePath()).toString();
    const QString path = QFileDialog::getOpenFileName(
        this,
        tr("Select Dump"),
        lastDir,
        tr("Dump files (*.dump);;All files (*)"));
    if (path.isEmpty()) {
        return;
    }
    settings.setValue("write/lastDumpDir", QFileInfo(path).absolutePath());

    QString summary;
    if (YamtClient::validateDump(path, &summary)) {
        m_dumpPathEdit->setText(QDir::toNativeSeparators(path));
        m_dumpPathEdit->setToolTip(path);
        m_writeSummary->setText(tr("Valid dump: %1").arg(summary));
        appendLog(m_logs[2], 2, QStringLiteral("Valid dump loaded: %1").arg(path));
    } else {
        m_dumpPathEdit->clear();
        m_dumpPathEdit->setToolTip(QString());
        m_writeSummary->setText(tr("No valid dump selected."));
        appendLog(m_logs[2], 4,
                  QStringLiteral("Failed to load dump. The file may be corrupted."));
    }
}

void MainWindow::openDumpsFolder()
{
    const QString dir = dumpsDirectory();
    if (!QDir().mkpath(dir)) {
        appendLog(m_logs[1], 4, tr("Error: Unable to create dumps directory %1").arg(QDir::toNativeSeparators(dir)));
        return;
    }
    QDesktopServices::openUrl(QUrl::fromLocalFile(dir));
}

void MainWindow::startIdentify()
{
    startOperation(Op::Identify, tr("Identify"), [](YamtClient &client, QString *) {
        return client.identify();
    });
}

void MainWindow::startRead()
{
    startOperation(Op::Read, tr("Read"), [](YamtClient &client, QString *info) {
        QString saved;
        const bool ok = client.read(&saved);
        if (info) {
            *info = saved;
        }
        return ok;
    });
}

void MainWindow::startWrite()
{
    if (m_busy) {
        return;
    }
    QString path = m_dumpPathEdit->text().trimmed();
    if (path.isEmpty()) {
        appendLog(m_logs[2], 4, QStringLiteral("No dump selected."));
        statusBar()->showMessage(tr("No dump selected."), 5000);
        return;
    }
    // Use the raw path, not the native separators shown in the line edit.
    path = m_dumpPathEdit->toolTip().isEmpty() ? path : m_dumpPathEdit->toolTip();
    startOperation(Op::Write, tr("Write"), [path](YamtClient &client, QString *) {
        return client.write(path);
    });
}

void MainWindow::startReset()
{
    if (m_busy) {
        return;
    }
    const auto answer = QMessageBox::question(
        this,
        tr("Confirm Reset"),
        QString::fromUtf8(RESET_CONFIRM),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (answer != QMessageBox::Yes) {
        return;
    }
    startOperation(Op::Reset, tr("Reset"), [](YamtClient &client, QString *) {
        return client.reset();
    });
}

void MainWindow::startFormat()
{
    if (m_busy) {
        return;
    }
    const QString input = m_formatInput->text().trimmed();
    const bool wipe = m_wipeCheck->isChecked();

    if (!input.isEmpty() && input.size() != 8 && input.size() != 32) {
        appendLog(m_logs[4], 4, QString::fromUtf8(FORMAT_WRONG_LENGTH));
        statusBar()->showMessage(tr("Format failed - see log."), 5000);
        return;
    }

    const auto answer = QMessageBox::question(
        this,
        wipe ? tr("Confirm Factory Format") : tr("Confirm UID Update"),
        QString::fromUtf8(wipe ? FORMAT_CONFIRM : FORMAT_NO_WIPE_CONFIRM),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (answer != QMessageBox::Yes) {
        return;
    }
    startOperation(Op::Format, tr("Format"), [input, wipe](YamtClient &client, QString *) {
        return client.format(input, wipe);
    });
}

bool MainWindow::event(QEvent *event)
{
    const bool handled = QMainWindow::event(event);
    if (event->type() == QEvent::WindowActivate && !m_busy) {
        refreshReader();
    }
    return handled;
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (m_busy) {
        statusBar()->showMessage(tr("An operation is in progress - please wait."), 3000);
        event->ignore();
        return;
    }
    QSettings settings;
    settings.setValue("window/geometry", saveGeometry());
    settings.setValue("window/tab", m_tabs->currentIndex());
    QMainWindow::closeEvent(event);
}
