use crate::Result;
use std::fs::File;

#[cfg(target_os = "macos")]
pub(crate) fn require_no_acl(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd;

    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
        fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
    }
    // The borrowed File keeps this descriptor live. The extended ACL, if
    // present, is an owned copy allocated by libc for us to free.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if !acl.is_null() {
        // acl_get_fd_np returned a non-null allocation; this is its only free.
        unsafe { acl_free(acl) };
        return Err("scope state must not have an extended access-control list".into());
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ENOENT | libc::ENOATTR) => Ok(()),
        _ => Err("could not verify scope state access-control list".into()),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn require_no_acl(file: &File) -> Result<()> {
    use rustix::{fs::fgetxattr, io::Errno};

    let mut keys = vec!["system.posix_acl_access"];
    if file.metadata()?.is_dir() {
        keys.push("system.posix_acl_default");
    }
    for key in keys {
        match fgetxattr(file, key, &mut [0; 1][..]) {
            Err(Errno::NODATA) => {}
            Ok(_) | Err(Errno::RANGE) => {
                return Err("scope state must not have an extended access-control list".into());
            }
            Err(_) => return Err("could not verify scope state access-control list".into()),
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn require_no_acl(_file: &File) -> Result<()> {
    Err("scope state ACL verification requires macOS or Linux".into())
}
