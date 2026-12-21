#include "mainwindow.h"
#include "pingworker.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QCloseEvent>
#include <QFontDatabase>
#include <QFile>
#include <QScrollBar>
#include <QMessageBox>
#include <QAbstractButton>
#include <QButtonGroup>
#include <QSettings>
#include <QCoreApplication>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), m_worker(nullptr), m_done(false), m_profileIndex(0)
{
    QSettings settings("AutoIP", "AutoIP");
    m_profileIndex = settings.value("profile", 0).toInt();
    if (m_profileIndex < 0 || m_profileIndex >= PingWorker::profiles().size()) {
        m_profileIndex = 0;
    }

    setWindowTitle("AutoIP - 自动设IP");
    setWindowIcon(QIcon(":/icons/autoip.ico"));
    setFixedSize(620, 610);
    setupUI();

    m_worker = new PingWorker();
    m_worker->setProfile(PingWorker::profiles().at(m_profileIndex));
    m_worker->moveToThread(new QThread(this));
    m_workerThread = qobject_cast<QThread*>(m_worker->thread());

    connect(m_worker, &PingWorker::logMessage, this, &MainWindow::onLogMessage, Qt::QueuedConnection);
    connect(m_worker, &PingWorker::progress, this, &MainWindow::onProgress, Qt::QueuedConnection);
    connect(m_worker, &PingWorker::askUser, this, &MainWindow::onAskUser, Qt::QueuedConnection);
    connect(m_worker, &PingWorker::done, this, &MainWindow::onDone, Qt::QueuedConnection);

    startWork();
}

MainWindow::~MainWindow() {
    if (m_worker) {
        m_worker->cancel();
    }
}

void MainWindow::setupUI() {
    QWidget *central = new QWidget(this);
    central->setObjectName("central");
    QVBoxLayout *layout = new QVBoxLayout(central);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(12);

    QHBoxLayout *profileLayout = new QHBoxLayout();
    profileLayout->setSpacing(8);
    QLabel *envLabel = new QLabel("环境", this);
    envLabel->setStyleSheet("QLabel { color: #374151; font-size: 13px; font-weight: 600; }");
    profileLayout->addWidget(envLabel);

    QButtonGroup *profileGroup = new QButtonGroup(this);
    profileGroup->setExclusive(true);
    const auto &profiles = PingWorker::profiles();
    for (int i = 0; i < profiles.size(); ++i) {
        QPushButton *btn = new QPushButton(profiles.at(i).name, this);
        btn->setCheckable(true);
        btn->setCursor(Qt::PointingHandCursor);
        btn->setChecked(i == m_profileIndex);
        btn->setStyleSheet(
            "QPushButton {"
            "  background-color: #ffffff;"
            "  color: #374151;"
            "  border: 1px solid #c4ccd6;"
            "  border-radius: 3px;"
            "  padding: 6px 20px;"
            "  font-size: 13px;"
            "  min-width: 88px;"
            "}"
            "QPushButton:hover {"
            "  background-color: #f2f5f9;"
            "  border-color: #245a9a;"
            "  color: #245a9a;"
            "}"
            "QPushButton:checked {"
            "  background-color: #245a9a;"
            "  color: #ffffff;"
            "  border: 1px solid #245a9a;"
            "  font-weight: 600;"
            "}"
        );
        profileGroup->addButton(btn, i);
        profileLayout->addWidget(btn);
    }
    profileLayout->addStretch();
    connect(profileGroup, QOverload<int>::of(&QButtonGroup::idClicked), this, &MainWindow::onProfileClicked);
    layout->addLayout(profileLayout);

    m_infoLabel = new QLabel(this);
    m_infoLabel->setWordWrap(true);
    m_infoLabel->setStyleSheet(
        "QLabel {"
        "  background-color: #ffffff;"
        "  color: #374151;"
        "  border: 1px solid #d5dbe3;"
        "  padding: 10px 12px;"
        "  border-radius: 3px;"
        "  font-size: 12px;"
        "}"
    );
    m_infoLabel->setText(PingWorker::configSummary(profiles.at(m_profileIndex)));
    layout->addWidget(m_infoLabel);

    m_log = new QTextEdit(this);
    m_log->setReadOnly(true);
    m_log->setStyleSheet(
        "QTextEdit {"
        "  background-color: #ffffff;"
        "  color: #1f2937;"
        "  border: 1px solid #d5dbe3;"
        "  border-radius: 3px;"
        "  padding: 10px;"
        "  font-family: Consolas, 'Courier New', monospace;"
        "  font-size: 12px;"
        "  selection-background-color: #bcd3ee;"
        "  selection-color: #1f2937;"
        "}"
    );
    layout->addWidget(m_log, 1);

    m_statusLabel = new QLabel("准备中...", this);
    m_statusLabel->setStyleSheet(
        "QLabel {"
        "  color: #5b6573;"
        "  font-size: 12px;"
        "  padding-left: 2px;"
        "}"
    );
    layout->addWidget(m_statusLabel);

    m_progress = new QProgressBar(this);
    m_progress->setRange(0, 100);
    m_progress->setValue(0);
    m_progress->setTextVisible(true);
    m_progress->setStyleSheet(
        "QProgressBar {"
        "  background-color: #e9edf2;"
        "  border: 1px solid #d5dbe3;"
        "  border-radius: 3px;"
        "  text-align: center;"
        "  color: #1f2937;"
        "  height: 20px;"
        "  font-size: 12px;"
        "}"
        "QProgressBar::chunk {"
        "  background-color: #245a9a;"
        "  border-radius: 2px;"
        "}"
    );
    layout->addWidget(m_progress);

    QHBoxLayout *btnLayout = new QHBoxLayout();
    btnLayout->addStretch();

    m_retryBtn = new QPushButton("重试", this);
    m_retryBtn->setStyleSheet(
        "QPushButton {"
        "  background-color: #ffffff;"
        "  color: #374151;"
        "  border: 1px solid #c4ccd6;"
        "  border-radius: 3px;"
        "  padding: 7px 24px;"
        "  font-size: 13px;"
        "  min-width: 80px;"
        "}"
        "QPushButton:hover {"
        "  background-color: #f2f5f9;"
        "  border-color: #a9b6c6;"
        "}"
        "QPushButton:disabled {"
        "  background-color: #f0f2f5;"
        "  border-color: #dfe4ea;"
        "  color: #a0a8b3;"
        "}"
    );
    m_retryBtn->setEnabled(false);
    connect(m_retryBtn, &QPushButton::clicked, this, &MainWindow::restartWork);
    btnLayout->addWidget(m_retryBtn);

    m_closeBtn = new QPushButton("关闭", this);
    m_closeBtn->setStyleSheet(
        "QPushButton {"
        "  background-color: #245a9a;"
        "  color: #ffffff;"
        "  border: 1px solid #245a9a;"
        "  border-radius: 3px;"
        "  padding: 7px 24px;"
        "  font-size: 13px;"
        "  font-weight: 600;"
        "  min-width: 80px;"
        "}"
        "QPushButton:hover {"
        "  background-color: #1d4a80;"
        "  border-color: #1d4a80;"
        "}"
        "QPushButton:disabled {"
        "  background-color: #e8ebef;"
        "  border-color: #d8dee6;"
        "  color: #9aa3ad;"
        "}"
    );
    m_closeBtn->setEnabled(false);
    connect(m_closeBtn, &QPushButton::clicked, this, &QMainWindow::close);
    btnLayout->addWidget(m_closeBtn);

    layout->addLayout(btnLayout);

    setCentralWidget(central);

    setStyleSheet("QMainWindow { background-color: #f4f6f8; } QWidget#central { background-color: #f4f6f8; }");
}

void MainWindow::startWork() {
    m_done = false;
    if (m_worker) {
        m_worker->setProfile(PingWorker::profiles().at(m_profileIndex));
        m_worker->reset();
        m_worker->start();
    }
}

void MainWindow::restartWork() {
    if (m_worker && m_worker->isRunning()) {
        m_worker->cancel();
        m_worker->wait(8000);
        QCoreApplication::processEvents();
    }
    m_infoLabel->setText(PingWorker::configSummary(PingWorker::profiles().at(m_profileIndex)));
    m_log->clear();
    m_progress->setValue(0);
    m_done = false;
    m_closeBtn->setEnabled(false);
    m_closeBtn->setText("关闭");
    m_retryBtn->setEnabled(false);
    m_statusLabel->setText("准备中...");
    startWork();
}

void MainWindow::onProfileClicked(int index) {
    if (index == m_profileIndex) return;
    m_profileIndex = index;
    QSettings("AutoIP", "AutoIP").setValue("profile", index);
    restartWork();
}

void MainWindow::onLogMessage(const QString &msg, const QString &color) {
    if (msg.isEmpty()) {
        m_log->append("");
    } else {
        QString shown = color;
        if (color == "#60a5fa") shown = "#1f4e9a";
        else if (color == "#4ade80") shown = "#1b7a3d";
        else if (color == "#f87171") shown = "#b42318";
        else if (color == "#fbbf24") shown = "#9a6700";
        else if (color == "#a0a0a0") shown = "#5b6573";
        else if (color == "#e0e0e0") shown = "#1f2937";
        m_log->append(QString("<span style='color:%1;'>%2</span>").arg(shown).arg(msg.toHtmlEscaped()));
    }
    QScrollBar *bar = m_log->verticalScrollBar();
    bar->setValue(bar->maximum());
}

void MainWindow::onProgress(int value, const QString &status) {
    m_progress->setValue(value);
    m_statusLabel->setText(status);
}

void MainWindow::onAskUser(const QString &ip, int replies, int total) {
    m_statusLabel->setText(QString("等待选择: %1").arg(ip));

    QMessageBox box(this);
    box.setWindowTitle("验证有丢包");
    box.setIcon(QMessageBox::Question);
    box.setText(QString("IP %1 ping百度只收到 %2/%3 个包，存在丢包。").arg(ip).arg(replies).arg(total));
    box.setInformativeText("要继续使用这个IP，还是换一个？");

    QAbstractButton *keepBtn = box.addButton("继续使用此IP", QMessageBox::AcceptRole);
    QAbstractButton *switchBtn = box.addButton("换一个IP", QMessageBox::RejectRole);
    box.setDefaultButton(static_cast<QPushButton*>(switchBtn));
    box.exec();

    bool keep = (box.clickedButton() == keepBtn);
    m_worker->answer(keep);
    m_statusLabel->setText(keep ? "继续使用当前IP" : "继续寻找可用IP");
}

void MainWindow::onDone(bool success) {
    m_done = true;
    m_closeBtn->setEnabled(true);
    m_retryBtn->setEnabled(true);
    m_closeBtn->setText(success ? "完成" : "关闭");
    m_statusLabel->setText(success ? "成功" : "失败");
}

void MainWindow::closeEvent(QCloseEvent *event) {
    if (m_worker && m_worker->isRunning()) {
        if (!m_done) {
            event->ignore();
            return;
        }
        m_worker->cancel();
        m_worker->wait(3000);
    }
    event->accept();
}
