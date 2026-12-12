//! Именованный канал с явным дескриптором безопасности.
//!
//! Демон работает с правами системы, и всё доступное через канал доступно тому,
//! кто до него дотянулся; умолчание Windows для канала щедрее нужного.

// Win32-вызовы для SDDL и атрибутов канала; безопасного API в tokio нет.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows::Win32::Foundation::{FALSE, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
};
use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows::core::PCWSTR;

use crate::error::{IpcError, IpcResult};

#[path = "windows_security.rs"]
mod security;

pub(crate) use security::current_sid;

// GENERIC_WRITE включает FILE_CREATE_PIPE_INSTANCE. Клиенту нужен только WRITE_DATA.
const CLIENT_RIGHTS: u32 = FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0;

fn channel_sddl(owner: &str, controller: Option<&str>) -> IpcResult<String> {
    let mut sddl = format!("O:{owner}D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if owner != security::SYSTEM_SID {
        sddl.push_str(&format!("(A;;GA;;;{owner})"));
    } else if let Some(sid) = controller {
        if !penguin_core::identity::valid_controller_sid(sid) {
            return Err(IpcError::InvalidController("invalid controller SID"));
        }
        sddl.push_str(&format!("(A;;0x{CLIENT_RIGHTS:x};;;{sid})"));
    }
    Ok(sddl)
}

/// `ERROR_PIPE_BUSY`: все экземпляры канала заняты.
const PIPE_BUSY: i32 = 231;

/// Сколько клиент ждёт свободного экземпляра канала.
const BUSY_WAIT: Duration = Duration::from_secs(2);

/// Дескриптор безопасности, выделенный системой.
struct Descriptor(PSECURITY_DESCRIPTOR);

// SAFETY: после создания дескриптор только читается.
unsafe impl Send for Descriptor {}
// SAFETY: см. выше.
unsafe impl Sync for Descriptor {}

impl Descriptor {
    fn new(sddl: &str) -> IpcResult<Self> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut raw = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` оканчивается нулём и живёт до конца вызова.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut raw,
                None,
            )
        }
        .map_err(|e| IpcError::Transport(format!("дескриптор безопасности: {e}")))?;
        Ok(Self(raw))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: память выделена системой в `new` и больше не используется.
        unsafe { LocalFree(HLOCAL(self.0.0)) };
    }
}

/// Принимающая сторона: следующий свободный экземпляр канала.
pub struct Listener {
    path: String,
    descriptor: Descriptor,
    next: NamedPipeServer,
}

impl Listener {
    /// Занимает имя канала; `AlreadyRunning`, если оно уже занято.
    pub(crate) fn bind(name: &str) -> IpcResult<Self> {
        let path = pipe_path(name);
        let owner = current_sid()?;
        let controller = if owner == security::SYSTEM_SID && name == super::CHANNEL_NAME {
            crate::controller::approved()?
        } else {
            None
        };
        let descriptor = Descriptor::new(&channel_sddl(&owner, controller.as_deref())?)?;
        let next = instance(&path, &descriptor, true).map_err(|e| match e.kind() {
            // Чужой канал с тем же именем даёт «отказано в доступе», а не «занято».
            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied => IpcError::AlreadyRunning,
            _ => IpcError::Transport(format!("не удалось открыть канал управления: {e}")),
        })?;
        Ok(Self {
            path,
            descriptor,
            next,
        })
    }

    /// Ждёт клиента и подставляет новый свободный экземпляр; сломанный заменяется и при ошибке.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        let connected = self.next.connect().await;
        let next = instance(&self.path, &self.descriptor, false)?;
        let current = std::mem::replace(&mut self.next, next);
        connected.map(|()| Stream::Server(current))
    }
}

fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

fn instance(path: &str, descriptor: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: FALSE,
    };
    // SAFETY: атрибуты и дескриптор живут до конца вызова.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(path, (&raw mut attributes).cast::<c_void>())
    }
}

/// Открывает канал клиентом, пережидая занятость экземпляров не дольше [`BUSY_WAIT`].
pub(crate) async fn connect_to(name: &str, service_only: bool) -> io::Result<Stream> {
    let path = pipe_path(name);
    let deadline = tokio::time::Instant::now() + BUSY_WAIT;
    loop {
        match open_client(&path, service_only) {
            Err(e)
                if e.raw_os_error() == Some(PIPE_BUSY)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            other => return other.map(Stream::Client),
        }
    }
}

fn open_client(path: &str, service_only: bool) -> io::Result<NamedPipeClient> {
    let pipe = std::fs::OpenOptions::new()
        .access_mode(CLIENT_RIGHTS)
        .custom_flags(FILE_FLAG_OVERLAPPED.0)
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(path)?;
    security::check_owner(&pipe, service_only)?;
    // SAFETY: передаём единственный дескриптор с FILE_FLAG_OVERLAPPED.
    unsafe { NamedPipeClient::from_raw_handle(pipe.into_raw_handle()) }
}

/// Соединение с любой из сторон канала.
pub enum Stream {
    /// Принятое сервером.
    Server(NamedPipeServer),
    /// Открытое клиентом.
    Client(NamedPipeClient),
}

pub(crate) fn peer_pid(stream: &Stream) -> Option<u32> {
    let Stream::Server(server) = stream else {
        return None;
    };
    let mut pid = 0;
    // SAFETY: принятый канал открыт весь вызов, pid указывает на локальную переменную.
    unsafe { GetNamedPipeClientProcessId(HANDLE(server.as_raw_handle()), &mut pid) }.ok()?;
    Some(pid)
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(s) => Pin::new(s).poll_read(cx, buf),
            Self::Client(c) => Pin::new(c).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Server(s) => Pin::new(s).poll_write(cx, data),
            Self::Client(c) => Pin::new(c).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(s) => Pin::new(s).poll_flush(cx),
            Self::Client(c) => Pin::new(c).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(s) => Pin::new(s).poll_shutdown(cx),
            Self::Client(c) => Pin::new(c).poll_shutdown(cx),
        }
    }
}

/// Открывает канал на приём.
pub fn listen() -> IpcResult<Listener> {
    Listener::bind(super::CHANNEL_NAME)
}

/// Подключается к службе.
pub async fn connect_service() -> IpcResult<Stream> {
    connect_to(super::CHANNEL_NAME, true)
        .await
        .map_err(super::classify)
}

pub(super) async fn connect() -> IpcResult<Stream> {
    connect_to(super::CHANNEL_NAME, false)
        .await
        .map_err(super::classify)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_approved_user_gets_client_access_without_creating_instances() {
        use windows::Win32::Storage::FileSystem::FILE_CREATE_PIPE_INSTANCE;

        let sid = "S-1-5-21-1-2-3-1001";
        let sddl = channel_sddl(security::SYSTEM_SID, Some(sid)).expect("SID");
        Descriptor::new(&sddl).expect("дескриптор разбирается");
        assert!(sddl.contains("(A;;GA;;;SY)(A;;GA;;;BA)"));
        assert!(sddl.contains(&format!("(A;;0x{CLIENT_RIGHTS:x};;;{sid})")));
        assert_eq!(CLIENT_RIGHTS & FILE_CREATE_PIPE_INSTANCE.0, 0);
        assert!(!sddl.contains(";;;IU)"));
        assert!(!sddl.contains(";;;WD)"));
        assert!(channel_sddl(security::SYSTEM_SID, Some("WD")).is_err());
        assert!(
            !channel_sddl(security::SYSTEM_SID, None)
                .unwrap()
                .contains(sid)
        );
    }

    #[tokio::test]
    async fn a_foreground_pipe_cannot_pose_as_local_system() {
        if current_sid().expect("user") == security::SYSTEM_SID {
            return;
        }
        let name = format!("penguin-service-owner-test-{}", std::process::id());
        let _listener = Listener::bind(&name).expect("local pipe");
        let denied = connect_to(&name, true).await;
        assert!(denied.is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied));
    }

    #[tokio::test]
    async fn listen_and_connect_meet() {
        let name = format!("penguin-transport-test-{}", std::process::id());
        let mut listener = Listener::bind(&name).unwrap();
        assert!(matches!(
            Listener::bind(&name),
            Err(IpcError::AlreadyRunning)
        ));
        let (connected, accepted) = tokio::join!(connect_to(&name, false), listener.accept());
        assert!(connected.is_ok());
        assert!(accepted.is_ok());
    }
}
