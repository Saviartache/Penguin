//! Защита каталогов службы до первой записи.

#![allow(unsafe_code, reason = "дескриптор безопасности каталога Windows")]

use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::Win32::Foundation::{BOOL, ERROR_ALREADY_EXISTS, FALSE, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
};
use windows::core::{HSTRING, PCWSTR, w};

mod ownership;

pub use ownership::verify_import_owner;

/// Права на каталог и наследуемые права его содержимого.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Только SYSTEM и администраторы.
    Private,
    /// Обычные пользователи также могут читать и запускать программу.
    Executable,
    /// Существующий общий каталог издателя сохраняет свой ACL.
    SharedParent,
}

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: буфер выделен Win32, освобождается единожды.
        unsafe { LocalFree(HLOCAL(self.0.0)) };
    }
}

impl Descriptor {
    fn new(access: Access) -> io::Result<Self> {
        let sddl: PCWSTR = match access {
            Access::Private => w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            _ => w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"),
        };
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: константа завершена нулём, указатель результата действителен.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )?;
        }
        Ok(Self(descriptor))
    }

    fn apply(&self, handle: HANDLE) -> io::Result<()> {
        let mut acl = std::ptr::null_mut();
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        // SAFETY: ACL живёт вместе с self, handle принадлежит открытому каталогу.
        unsafe {
            GetSecurityDescriptorDacl(self.0, &mut present, &mut acl, &mut defaulted)?;
            if !present.as_bool() || acl.is_null() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                PSID::default(),
                PSID::default(),
                Some(acl),
                None,
            )
            .ok()?;
        }
        Ok(())
    }
}

/// Создаёт один уровень под доверенным родителем. Ссылки и чужие каталоги запрещены.
pub fn protect(path: &Path, access: Access) -> io::Result<()> {
    let descriptor = Descriptor::new(access)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: FALSE,
    };
    // SAFETY: строка, атрибуты и дескриптор живут до возврата из Win32.
    let created = unsafe { CreateDirectoryW(&HSTRING::from(path), Some(&attributes)) };
    let existing = created.is_err();
    if let Err(err) = created
        && err.code() != ERROR_ALREADY_EXISTS.to_hresult()
    {
        return Err(err.into());
    }
    let mut rights = READ_CONTROL | FILE_READ_ATTRIBUTES;
    if access != Access::SharedParent {
        rights |= WRITE_DAC;
    }
    let file = OpenOptions::new()
        .access_mode(rights.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)?;
    let metadata = file.metadata()?;
    let handle = HANDLE(file.as_raw_handle());
    if !metadata.is_dir()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || !ownership::trusted_directory(handle, access == Access::SharedParent)?
    {
        tracing::error!("небезопасный каталог службы Windows");
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if access != Access::SharedParent && existing {
        descriptor.apply(handle)?;
    }
    tracing::debug!(
        existing,
        private = access == Access::Private,
        "проверены права каталога"
    );
    Ok(())
}
