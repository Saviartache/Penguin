//! Проверка дескрипторов уже открытых объектов NTFS.

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use windows::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSidToSidW, DENY_ACCESS, GetExplicitEntriesFromAclW, GetSecurityInfo,
    SE_FILE_OBJECT, TRUSTEE_IS_SID,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, EqualSid, INHERIT_ONLY_ACE, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER,
};
use windows::core::HSTRING;

use super::Descriptor;

/// Допускает импорт только из файла назначенного пользователя.
pub fn verify_import_owner(file: &File, sid: &str) -> io::Result<()> {
    if !penguin_core::identity::valid_controller_sid(sid) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let security = Security::read(HANDLE(file.as_raw_handle()))?;
    let mut expected = PSID::default();
    // SAFETY: оба SID живы до сравнения, память Win32 освобождается единожды.
    let matches = unsafe {
        ConvertStringSidToSidW(&HSTRING::from(sid), &mut expected)?;
        let matches = EqualSid(security.owner, expected).is_ok();
        LocalFree(HLOCAL(expected.0));
        matches
    };
    if !matches {
        tracing::warn!("отклонён импорт чужого файла");
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(super) fn trusted_directory(handle: HANDLE, shared: bool) -> io::Result<bool> {
    let security = Security::read(handle)?;
    // SAFETY: SID принадлежит security.
    if !unsafe { privileged(security.owner) } {
        return Ok(false);
    }
    if !shared {
        return Ok(true);
    }
    security.protects_children()
}

struct Security {
    _descriptor: Descriptor,
    owner: PSID,
    dacl: *mut ACL,
}

impl Security {
    fn read(handle: HANDLE) -> io::Result<Self> {
        let mut owner = PSID::default();
        let mut dacl = std::ptr::null_mut();
        let mut raw = PSECURITY_DESCRIPTOR::default();
        // SAFETY: система возвращает копию, оба указателя принадлежат raw.
        unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut dacl),
                None,
                Some(&mut raw),
            )
            .ok()?;
        }
        let descriptor = Descriptor(raw);
        if owner.0.is_null() || dacl.is_null() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            _descriptor: descriptor,
            owner,
            dacl,
        })
    }

    fn protects_children(&self) -> io::Result<bool> {
        let mut count = 0;
        let mut entries = std::ptr::null_mut();
        // SAFETY: указатели ACE и SID действуют до LocalFree, DACL принадлежит self.
        unsafe {
            GetExplicitEntriesFromAclW(self.dacl, &mut count, &mut entries).ok()?;
            if entries.is_null() {
                return Ok(false);
            }
            let list = std::slice::from_raw_parts(entries, count as usize);
            let trusted = list.iter().all(|entry| {
                entry.grfAccessMode == DENY_ACCESS
                    || entry.grfInheritance.contains(INHERIT_ONLY_ACE)
                    || !can_replace(entry.grfAccessPermissions)
                    || (entry.Trustee.TrusteeForm == TRUSTEE_IS_SID
                        && privileged(PSID(entry.Trustee.ptstrName.0.cast())))
            });
            LocalFree(HLOCAL(entries.cast()));
            Ok(trusted)
        }
    }
}

unsafe fn privileged(sid: PSID) -> bool {
    // SAFETY: вызывающий владеет дескриптором либо списком ACE.
    !sid.0.is_null()
        && unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
        }
}

fn can_replace(mask: u32) -> bool {
    let rights = DELETE
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | FILE_WRITE_DATA
        | WRITE_DAC
        | WRITE_OWNER;
    mask & (rights.0 | GENERIC_ALL.0 | GENERIC_WRITE.0) != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Storage::FileSystem::{FILE_ADD_SUBDIRECTORY, FILE_GENERIC_READ};

    #[test]
    fn creating_siblings_cannot_replace_the_protected_child() {
        assert!(!can_replace(FILE_ADD_SUBDIRECTORY.0 | FILE_GENERIC_READ.0));
        assert!(can_replace(FILE_DELETE_CHILD.0));
        assert!(can_replace(WRITE_DAC.0));
        assert!(can_replace(GENERIC_ALL.0));
    }
}
