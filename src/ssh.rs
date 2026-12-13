//! SSH-клиент на `russh`: подключение, выполнение команды, загрузка файла.
//!
//! Нужен для автоматического развёртывания: скрипт уходит на сервер по SSH
//! и запускается там, вывод возвращается в GUI.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{Config, Handle};
use russh::keys::key::KeyPair;
use russh::ChannelMsg;

/// Ошибки SSH-операций.
#[derive(Debug)]
pub enum SshError {
    /// Не удалось подключиться.
    Connect(String),
    /// Ошибка аутентификации.
    Auth(String),
    /// Ошибка выполнения команды.
    Exec(String),
    /// Прочие.
    Io(std::io::Error),
}

impl std::fmt::Display for SshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshError::Connect(e) => write!(f, "подключение: {e}"),
            SshError::Auth(e) => write!(f, "аутентификация: {e}"),
            SshError::Exec(e) => write!(f, "выполнение: {e}"),
            SshError::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl From<std::io::Error> for SshError {
    fn from(e: std::io::Error) -> Self {
        SshError::Io(e)
    }
}

/// Обработчик сессии: принимаем ключ сервера (мы подключаемся к своему VPS).
pub struct ClientHandler;

#[async_trait::async_trait]
impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::key::PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Учётные данные для подключения.
#[derive(Clone)]
pub enum Auth {
    /// Логин и пароль.
    Password(String),
    /// Путь к приватному ключу.
    KeyFile(std::path::PathBuf),
}

/// Подключиться к серверу.
pub async fn connect(
    host: &str,
    port: u16,
    user: &str,
    auth: &Auth,
) -> Result<Handle<ClientHandler>, SshError> {
    let config = Arc::new(Config {
        inactivity_timeout: Some(Duration::from_secs(600)),
        keepalive_interval: Some(Duration::from_secs(30)),
        ..Default::default()
    });

    let addr = format!("{host}:{port}");
    let mut session = russh::client::connect(config, addr.as_str(), ClientHandler)
        .await
        .map_err(|e| SshError::Connect(e.to_string()))?;

    let ok = match auth {
        Auth::Password(password) => session
            .authenticate_password(user, password.clone())
            .await
            .map_err(|e| SshError::Auth(e.to_string()))?,
        Auth::KeyFile(path) => {
            let key = load_keypair(path)?;
            session
                .authenticate_publickey(user, Arc::new(key))
                .await
                .map_err(|e| SshError::Auth(e.to_string()))?
        }
    };

    if !ok {
        return Err(SshError::Auth("сервер отклонил авторизацию".into()));
    }
    Ok(session)
}

/// Загрузить приватный ключ в формате russh.
fn load_keypair(path: &Path) -> Result<KeyPair, SshError> {
    let text = std::fs::read_to_string(path).map_err(|e| SshError::Auth(format!("{}: {e}", path.display())))?;
    russh::keys::decode_secret_key(&text, None)
        .map_err(|e| SshError::Auth(format!("{}: {e}", path.display())))
}

/// Выполнить команду и вернуть (stdout+stderr, код возврата).
pub async fn run(session: &mut Handle<ClientHandler>, command: &str) -> Result<(String, i32), SshError> {
    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| SshError::Exec(e.to_string()))?;
    let mut channel = channel;

    channel
        .exec(true, command)
        .await
        .map_err(|e| SshError::Exec(e.to_string()))?;

    let mut output = String::new();
    let mut status = 0;

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                output.push_str(&String::from_utf8_lossy(&data));
            }
            ChannelMsg::ExtendedData { data, .. } => {
                output.push_str(&String::from_utf8_lossy(&data));
            }
            ChannelMsg::ExitStatus { exit_status } => {
                status = exit_status as i32;
            }
            ChannelMsg::Eof => break,
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    Ok((output, status))
}

/// Загрузить файл на сервер через `cat > путь` и выставить права.
pub async fn upload(
    session: &mut Handle<ClientHandler>,
    remote_path: &str,
    content: &str,
    mode: u32,
) -> Result<(), SshError> {
    // Содержимое передаём в base64, чтобы не сломаться на переводах строк и кавычках.
    let encoded = base64_encode(content.as_bytes());
    let command = format!(
        "printf '%s' '{encoded}' | base64 -d > '{remote_path}' && chmod {mode:o} '{remote_path}' && echo OK"
    );
    let (out, status) = run(session, &command).await?;
    if status != 0 || !out.contains("OK") {
        return Err(SshError::Exec(format!("загрузка {remote_path} не удалась: {out}")));
    }
    Ok(())
}

/// base64 без внешних зависимостей.
fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
