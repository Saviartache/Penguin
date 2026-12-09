//! SID токена и проверка владельца открытого канала.

#![allow(unsafe_code, reason = "чтение дескрипторов Win32")]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PWSTR;

pub(super) const SYSTEM_SID: &str = "S-1-5-18";

pub(crate) fn current_sid() -> io::Result<String> {
    let mut raw = HANDLE::default();
    // SAFETY: дескриптор процесса заимствован, токен передаётся OwnedHandle.
    let token = unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw)?;
        OwnedHandle::from_raw_handle(raw.0)
    };
    // TOKEN_USER и SID (максимум 68 байт) с выравниванием по указателю.
    let mut buffer = [0usize; 32];
    let mut returned = 0;
    // SAFETY: буфер жив до конца преобразования SID и достаточен при успехе вызова.
    unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            size_of_val(&buffer) as u32,
            &mut returned,
        )?;
        sid_string((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

pub(super) fn check_owner(pipe: &impl AsRawHandle, service_only: bool) -> io::Result<()> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: owner принадлежит буферу descriptor до LocalFree.
    let sid = unsafe {
        GetSecurityInfo(
            HANDLE(pipe.as_raw_handle()),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
        .ok()?;
        let sid = sid_string(owner);
        LocalFree(HLOCAL(descriptor.0));
        sid?
    };
    if sid == SYSTEM_SID || (!service_only && sid == current_sid()?) {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    if sid.0.is_null() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut raw = PWSTR::null();
    // SAFETY: вызывающий владеет SID, строку выделяет и завершает нулём Windows.
    unsafe {
        ConvertSidToStringSidW(sid, &mut raw)?;
        let result = raw.to_string();
        LocalFree(HLOCAL(raw.0.cast()));
        result.map_err(io::Error::other)
    }
}
