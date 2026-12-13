//! GUI-приложение: автоматическое развёртывание VPN-ноды.
//!
//! Сценарий работы:
//!   1. выбрать ОС сервера (Ubuntu/Debian или Arch);
//!   2. сгенерировать SSH-ключ (ed25519, без пароля) — публичный ключ и
//!      отпечаток копируются блоками, приватный ключ ложится в каталог,
//!      имя которого вводит пользователь, рядом с программой;
//!   3. указать IP/логин/пароль сервера и домен;
//!   4. запустить развёртывание — программа сама заливает и запускает
//!      нужный скрипт по SSH;
//!   5. получить готовые ссылки для клиента (Throne) с копированием
//!      в буфер обмена.

mod keys;
mod ssh;

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};

use eframe::egui;

/// Операционная система целевого сервера.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Os {
    Ubuntu,
    Arch,
    /// Arch-образ, где pacman непригоден (как Frankfurt: userspace Debian).
    ArchStatic,
}

impl Os {
    fn label(self) -> &'static str {
        match self {
            Os::Ubuntu => "Ubuntu / Debian",
            Os::Arch => "Arch Linux (pacman)",
            Os::ArchStatic => "Arch-образ без pacman (как Франкфурт)",
        }
    }

    /// Скрипт, вшитый в бинарь.
    fn script(self) -> &'static str {
        match self {
            Os::Ubuntu => include_str!("../scripts/deploy-stack-ubuntu.sh"),
            Os::Arch => include_str!("../scripts/deploy-stack-arch.sh"),
            Os::ArchStatic => include_str!("../scripts/deploy-stack-arch-static.sh"),
        }
    }
}

/// Что делаем на сервере.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Полное развёртывание: сайт + LE + 3x-ui + Xray + Hysteria2.
    Full,
    /// Только сайт и сертификат.
    SiteOnly,
}

/// Состояние приложения.
struct App {
    // --- выбор ОС и режима ---
    os: Os,
    mode: Mode,

    // --- ключи ---
    key_name: String,
    key_dir_name: String,
    generated: Option<keys::GeneratedKey>,
    key_status: String,

    // --- параметры сервера ---
    host: String,
    port: String,
    user: String,
    password: String,
    domain: String,
    tag: String,
    use_key_auth: bool,
    key_path: String,

    // --- ход выполнения ---
    log: Vec<String>,
    running: bool,
    rx: Option<Receiver<DeployEvent>>,
    tx: Option<Sender<DeployEvent>>,

    // --- результат ---
    result_links: Vec<(String, String)>,
    toast: Option<String>,
}

/// Событие от фонового потока развёртывания.
enum DeployEvent {
    Log(String),
    Done(Result<Vec<(String, String)>, String>),
}

/// Куда складывать приватные ключи: каталог рядом с программой.
fn app_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

impl Default for App {
    fn default() -> Self {
        App {
            os: Os::Ubuntu,
            mode: Mode::Full,
            key_name: "node".into(),
            key_dir_name: "keys".into(),
            generated: None,
            key_status: String::new(),
            host: String::new(),
            port: "22".into(),
            user: "root".into(),
            password: String::new(),
            domain: String::new(),
            tag: "node".into(),
            use_key_auth: false,
            key_path: String::new(),
            log: Vec::new(),
            running: false,
            rx: None,
            tx: None,
            result_links: Vec::new(),
            toast: None,
        }
    }
}

impl App {
    fn push_log(&mut self, line: impl Into<String>) {
        let line = line.into();
        self.log.push(line);
        if self.log.len() > 500 {
            self.log.drain(0..self.log.len() - 500);
        }
    }

    fn start_deploy(&mut self) {
        if self.running {
            return;
        }
        if self.host.trim().is_empty() {
            self.toast = Some("Укажите IP или адрес сервера".into());
            return;
        }
        if self.domain.trim().is_empty() {
            self.toast = Some("Укажите свой домен (нужен для сертификата и REALITY)".into());
            return;
        }
        let port: u16 = match self.port.trim().parse() {
            Ok(p) => p,
            Err(_) => {
                self.toast = Some("Порт должен быть числом".into());
                return;
            }
        };

        let host = self.host.trim().to_string();
        let user = self.user.trim().to_string();
        let password = self.password.clone();
        let domain = self.domain.trim().to_string();
        let tag = if self.tag.trim().is_empty() {
            "node".to_string()
        } else {
            self.tag.trim().to_string()
        };
        let script = match self.mode {
            Mode::Full => self.os.script().to_string(),
            Mode::SiteOnly => include_str!("../scripts/deploy-site.sh").to_string(),
        };
        let key_path = PathBuf::from(self.key_path.trim().to_string());

        let auth = if self.use_key_auth {
            ssh::Auth::KeyFile(key_path)
        } else {
            ssh::Auth::Password(password)
        };

        let (tx, rx) = channel();
        self.tx = Some(tx.clone());
        self.rx = Some(rx);
        self.running = true;
        self.result_links.clear();
        self.push_log(format!(
            "==> старт: {} -> {}@{}:{} (домен {})",
            self.os.label(),
            user,
            host,
            port,
            domain
        ));

        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = tx.send(DeployEvent::Done(Err(format!("runtime: {e}"))));
                    return;
                }
            };
            rt.block_on(async move {
                let result = deploy(&host, port, &user, &auth, &script, &domain, &tag, &tx).await;
                let _ = tx.send(DeployEvent::Done(result));
            });
        });
    }
}

/// Развёртывание на сервере: залить скрипт, запустить, забрать ссылки.
async fn deploy(
    host: &str,
    port: u16,
    user: &str,
    auth: &ssh::Auth,
    script: &str,
    domain: &str,
    tag: &str,
    tx: &Sender<DeployEvent>,
) -> Result<Vec<(String, String)>, String> {
    let emit = |msg: String| {
        let _ = tx.send(DeployEvent::Log(msg));
    };

    let mut session = ssh::connect(host, port, user, auth)
        .await
        .map_err(|e| e.to_string())?;
    emit(format!("подключение к {host}:{port} — ок"));

    // Подставляем параметры в скрипт.
    let prepared = script
        .replace("${DOMAIN:?задайте DOMAIN}", domain)
        .replace("${DOMAIN}", domain)
        .replace("${TAG:-$(hostname -s)}", tag)
        .replace("${TAG:-frankfurt}", tag)
        .replace("${TAG}", tag)
        .replace("${EMAIL:-admin@${DOMAIN}}", &format!("admin@{domain}"))
        .replace("${EMAIL}", &format!("admin@{domain}"));

    let remote = format!("/root/deploy-{tag}.sh");
    ssh::upload(&mut session, &remote, &prepared, 0o755)
        .await
        .map_err(|e| e.to_string())?;
    emit(format!("скрипт загружен: {remote}"));

    let cmd = format!("DOMAIN='{domain}' TAG='{tag}' EMAIL='admin@{domain}' STAGE=1 bash '{remote}' 2>&1");
    let (out, status) = ssh::run(&mut session, &cmd)
        .await
        .map_err(|e| e.to_string())?;
    for line in out.lines() {
        emit(line.to_string());
    }
    if status != 0 {
        return Err(format!("STAGE=1 завершился с кодом {status}"));
    }

    // Установщик 3x-ui может перезапустить ssh — при обрыве переподключаемся.
    let cmd2 = format!("DOMAIN='{domain}' TAG='{tag}' EMAIL='admin@{domain}' STAGE=2 bash '{remote}' 2>&1");
    let (out2, status2) = match ssh::run(&mut session, &cmd2).await {
        Ok(v) => v,
        Err(e) => {
            emit(format!("связь оборвалась ({e}) — переподключаемся"));
            let mut s2 = ssh::connect(host, port, user, auth)
                .await
                .map_err(|e| e.to_string())?;
            let v = ssh::run(&mut s2, &cmd2)
                .await
                .map_err(|e| e.to_string())?;
            for line in v.0.lines() {
                emit(line.to_string());
            }
            v
        }
    };
    for line in out2.lines() {
        emit(line.to_string());
    }
    if status2 != 0 {
        return Err(format!("STAGE=2 завершился с кодом {status2}"));
    }

    // Забираем готовые ссылки для клиента.
    let links_cmd = format!(
        "cat '/root/{tag}-secrets.env-links.txt' 2>/dev/null || cat '/root/{tag}-links.txt' 2>/dev/null"
    );
    let (links_out, _) = ssh::run(&mut session, &links_cmd)
        .await
        .map_err(|e| e.to_string())?;

    let mut links = Vec::new();
    for line in links_out.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let name = if line.starts_with("vless://") {
            "REALITY (vless)"
        } else if line.starts_with("hysteria2://") {
            "Hysteria2"
        } else {
            "секрет"
        };
        links.push((name.to_string(), line.to_string()));
    }

    // Сертификат — для справки.
    let cert_cmd = format!(
        "openssl x509 -in '/etc/letsencrypt/live/{domain}/fullchain.pem' -noout -subject -issuer -enddate 2>/dev/null | tr '\\n' ' '"
    );
    if let Ok((cert, _)) = ssh::run(&mut session, &cert_cmd).await {
        let cert = cert.trim().to_string();
        if !cert.is_empty() {
            emit(format!("сертификат: {cert}"));
            links.push(("Сертификат".into(), cert));
        }
    }

    if links.is_empty() {
        return Err("развёртывание прошло, но ссылки не найдены".into());
    }
    Ok(links)
}

/// Скопировать текст в буфер обмена.
fn copy_to_clipboard(text: &str) -> bool {
    match arboard::Clipboard::new() {
        Ok(mut cb) => cb.set_text(text.to_string()).is_ok(),
        Err(_) => false,
    }
}

/// Блок с текстом и кнопкой «Копировать».
fn copy_block(ui: &mut egui::Ui, title: &str, value: &str, monospace: bool) {
    ui.strong(title);
    let mut text = value.to_string();
    let font = egui::FontSelection::Style(egui::TextStyle::Monospace);
    let _ = if monospace {
        egui::TextEdit::multiline(&mut text)
            .font(font)
            .desired_width(f32::INFINITY)
            .desired_rows(1)
            .show(ui)
    } else {
        egui::TextEdit::singleline(&mut text)
            .font(font)
            .desired_width(f32::INFINITY)
            .show(ui)
    };
    if ui.button("Копировать").clicked() {
        if copy_to_clipboard(value) {
            ui.label("Скопировано в буфер обмена");
        } else {
            ui.label("Не удалось скопировать");
        }
    }
}

/// Группа-рамка с заголовком.
fn group(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    let style = ui.style().clone();
    egui::Frame::group(&style).show(ui, |ui| {
        ui.strong(title);
        add(ui);
    });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("auto-deploy-normal-inet");
            ui.label(
                "Развёртывание VPN-ноды в схеме self-steal: свой домен, Let's Encrypt, REALITY + Hysteria2.",
            );
            ui.add_space(6.0);

            // ---------- Шаг 1: ОС ----------
            group(ui, "1. Система и режим", |ui| {
                ui.horizontal(|ui| {
                    ui.label("ОС сервера:");
                    ui.selectable_value(&mut self.os, Os::Ubuntu, Os::Ubuntu.label());
                    ui.selectable_value(&mut self.os, Os::Arch, Os::Arch.label());
                    ui.selectable_value(&mut self.os, Os::ArchStatic, Os::ArchStatic.label());
                });
                ui.horizontal(|ui| {
                    ui.label("Режим:");
                    ui.selectable_value(&mut self.mode, Mode::Full, "Полное развёртывание");
                    ui.selectable_value(&mut self.mode, Mode::SiteOnly, "Только сайт + сертификат");
                });
            });

            // ---------- Шаг 2: ключ ----------
            group(ui, "2. SSH-ключ", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Имя ключа:");
                    ui.add(egui::TextEdit::singleline(&mut self.key_name).desired_width(180.0));
                    ui.label("Каталог для ключей:");
                    ui.add(egui::TextEdit::singleline(&mut self.key_dir_name).desired_width(180.0));
                });
                ui.label("Приватный ключ сохранится в подкаталоге с этим именем рядом с программой.");
                if ui.button("Сгенерировать ключ").clicked() {
                    let dir = app_dir().join(self.key_dir_name.trim());
                    match keys::generate(self.key_name.trim(), &dir) {
                        Ok(k) => {
                            self.key_status = format!(
                                "ключ создан: {} (отпечаток {})",
                                k.private_path.display(),
                                k.fingerprint
                            );
                            self.key_path = k.private_path.to_string_lossy().to_string();
                            self.generated = Some(k);
                        }
                        Err(e) => {
                            self.key_status = format!("ошибка: {e}");
                            self.generated = None;
                        }
                    }
                }
                if !self.key_status.is_empty() {
                    ui.label(&self.key_status);
                }
                if let Some(k) = &self.generated {
                    copy_block(ui, "Key name", &k.name, false);
                    copy_block(ui, "Public key (вставить в панель хостинга)", &k.public_line, false);
                    copy_block(ui, "Fingerprint", &k.fingerprint, false);
                }
            });

            // ---------- Шаг 3: сервер ----------
            group(ui, "3. Сервер", |ui| {
                ui.horizontal(|ui| {
                    ui.label("IP / адрес:");
                    ui.add(egui::TextEdit::singleline(&mut self.host).desired_width(220.0));
                    ui.label("Порт:");
                    ui.add(egui::TextEdit::singleline(&mut self.port).desired_width(60.0));
                });
                ui.horizontal(|ui| {
                    ui.label("Логин:");
                    ui.add(egui::TextEdit::singleline(&mut self.user).desired_width(140.0));
                    ui.label("Пароль:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.password)
                            .password(true)
                            .desired_width(180.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("Домен:");
                    ui.add(egui::TextEdit::singleline(&mut self.domain).desired_width(220.0));
                    ui.label("Метка:");
                    ui.add(egui::TextEdit::singleline(&mut self.tag).desired_width(140.0));
                });
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.use_key_auth, "Вход по ключу");
                    ui.add_enabled(
                        self.use_key_auth,
                        egui::TextEdit::singleline(&mut self.key_path)
                            .hint_text("путь к приватному ключу")
                            .desired_width(320.0),
                    );
                });
                ui.label(
                    "Домен нужен свой: Let's Encrypt на чужой домен не выдаст, а сертификат чужого \
                     домена — признак обхода блокировок.",
                );
            });

            // ---------- Шаг 4: запуск ----------
            group(ui, "4. Развёртывание", |ui| {
                let button = ui.add_enabled(!self.running, egui::Button::new("Развернуть на сервере"));
                if button.clicked() {
                    self.start_deploy();
                }
                if self.running {
                    ui.spinner();
                }
            });

            // ---------- Лог ----------
            group(ui, "Ход выполнения", |ui| {
                egui::ScrollArea::vertical()
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for line in &self.log {
                            ui.monospace(line);
                        }
                    });
            });

            // ---------- Результат ----------
            if !self.result_links.is_empty() {
                group(ui, "Готово — настройки для клиента", |ui| {
                    for (name, value) in &self.result_links {
                        copy_block(ui, name, value, true);
                    }
                });
            }

            // ---------- Обработка событий ----------
            let mut finished: Option<Result<Vec<(String, String)>, String>> = None;
            if let Some(rx) = self.rx.take() {
                while let Ok(ev) = rx.try_recv() {
                    match ev {
                        DeployEvent::Log(line) => self.push_log(line),
                        DeployEvent::Done(r) => finished = Some(r),
                    }
                }
                self.rx = Some(rx);
            }
            if let Some(r) = finished {
                self.running = false;
                match r {
                    Ok(links) => {
                        self.result_links = links;
                        self.toast = Some("Развёртывание завершено".into());
                    }
                    Err(e) => {
                        self.toast = Some(format!("Ошибка: {e}"));
                        self.push_log(format!("ОШИБКА: {e}"));
                    }
                }
            }
            if let Some(t) = self.toast.take() {
                ui.colored_label(egui::Color32::LIGHT_GREEN, t);
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 1000.0])
            .with_min_inner_size([640.0, 720.0]),
        ..Default::default()
    };
    eframe::run_native(
        "auto-deploy-normal-inet",
        options,
        Box::new(|_cc| Ok(Box::new(App::default()))),
    )
}
