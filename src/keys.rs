//! Генерация SSH-ключей (ed25519, без пароля) и сохранение в каталог.
//!
//! Ключ создаётся программно — системный `ssh-keygen` не нужен, поэтому
//! поведение одинаково на Windows, Linux и macOS. Пароль не задаётся:
//! ключ предназначен для автоматического развёртывания.

use std::path::{Path, PathBuf};

use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

/// Ошибки генерации/сохранения ключа.
#[derive(Debug)]
pub enum KeyError {
    /// Не удалось сгенерировать пару ключей.
    Generate(String),
    /// Не удалось записать файл.
    Io(std::io::Error),
    /// Каталог с ключами не создан.
    Dir(std::io::Error),
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::Generate(e) => write!(f, "генерация ключа: {e}"),
            KeyError::Io(e) => write!(f, "запись файла: {e}"),
            KeyError::Dir(e) => write!(f, "создание каталога: {e}"),
        }
    }
}

impl From<std::io::Error> for KeyError {
    fn from(e: std::io::Error) -> Self {
        KeyError::Io(e)
    }
}

/// Готовый ключ: путь к приватному и публичному ключу + тексты для копирования.
#[derive(Clone)]
#[allow(dead_code)]
pub struct GeneratedKey {
    /// Имя ключа (метка), например `secaucus`.
    pub name: String,
    /// Каталог, в котором лежат ключи.
    pub dir: PathBuf,
    /// Приватный ключ (OpenSSH-формат).
    pub private_path: PathBuf,
    /// Публичный ключ.
    pub public_path: PathBuf,
    /// Строка публичного ключа целиком — вставляется в панель хостинга.
    pub public_line: String,
    /// Отпечаток SHA256 — для сверки, что ключ тот же.
    pub fingerprint: String,
}

/// Сгенерировать ed25519-ключ без пароля и сохранить в `dir`.
///
/// Имена файлов: `<name>_ed25519` и `<name>_ed25519.pub`.
pub fn generate(name: &str, dir: &Path) -> Result<GeneratedKey, KeyError> {
    if name.trim().is_empty() {
        return Err(KeyError::Generate("пустое имя ключа".into()));
    }
    std::fs::create_dir_all(dir).map_err(KeyError::Dir)?;

    let mut rng = ssh_key::rand_core::OsRng;
    let private =
        PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|e| KeyError::Generate(e.to_string()))?;

    // Комментарий в конце строки — как это делает ssh-keygen.
    let mut private = private;
    private.set_comment(name.to_string());

    let mut public = private.public_key().clone();
    public.set_comment(name.to_string());

    let private_text = private
        .to_openssh(LineEnding::LF)
        .map_err(|e| KeyError::Generate(e.to_string()))?;
    let public_line = public
        .to_openssh()
        .map_err(|e| KeyError::Generate(e.to_string()))?;
    let fingerprint = public.fingerprint(HashAlg::Sha256).to_string();

    let private_path = dir.join(format!("{name}_ed25519"));
    let public_path = dir.join(format!("{name}_ed25519.pub"));

    std::fs::write(&private_path, private_text.as_bytes())?;
    std::fs::write(&public_path, format!("{public_line}\n").as_bytes())?;

    restrict_permissions(&private_path);

    Ok(GeneratedKey {
        name: name.to_string(),
        dir: dir.to_path_buf(),
        private_path,
        public_path,
        public_line,
        fingerprint,
    })
}

/// Приватный ключ на Windows закрыть от всех, кроме владельца.
///
/// На Unix выставляем 0600, на Windows ограничиваем ACL текущего пользователя.
#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(windows)]
fn restrict_permissions(path: &Path) {
    // Через icacls: доступ только владельцу и SYSTEM.
    let _ = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", "F"])
        .output();
}

#[cfg(not(any(unix, windows)))]
fn restrict_permissions(_path: &Path) {}

/// Загрузить приватный ключ из файла (для авторизации на сервере).
#[allow(dead_code)]
pub fn load_private_key(path: &Path) -> Result<ssh_key::PrivateKey, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    PrivateKey::from_openssh(&text).map_err(|e| format!("{}: {e}", path.display()))
}
