#include "MainWindow.h"

#include <QApplication>
#include <QIcon>
#include <QStandardPaths>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("MifareLinuxTool"));
    app.setOrganizationName(QStringLiteral("MifareLinuxTool"));
    app.setApplicationVersion(QStringLiteral("1.4.0"));
    // Only advertise a desktop file when one is actually installed; otherwise
    // the xdg-desktop-portal complains about an unknown application id.
    if (!QStandardPaths::locate(QStandardPaths::ApplicationsLocation,
                                QStringLiteral("mifarelinuxtool.desktop")).isEmpty()) {
        app.setDesktopFileName(QStringLiteral("mifarelinuxtool"));
    }
    app.setWindowIcon(QIcon(QStringLiteral(":/logo.png")));

    MainWindow window;
    window.show();
    return app.exec();
}
