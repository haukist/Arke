// Copyright (C) 2026 Koimsurai
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under section 7 of the license: see NOTICE.

//! "Get access permanently" for a folder the user has no permission to open (#1069, #1085), as
//! File Explorer's Continue does.
//!
//! What File Explorer does, per Microsoft's "Continue dialog box for folder access in Windows
//! Explorer when user only has access with elevated token" (KB 950934,
//! <https://learn.microsoft.com/troubleshoot/windows-server/windows-security/dont-have-permission-access-folder>):
//! with UAC on, opening a folder the user can't read that isn't both Hidden and System asks
//! "You don't currently have permission to access this folder. Click Continue to permanently get
//! access to this folder." Continue asks for administrator approval, and a background process then
//! changes the permissions of the folder and of all its subfolders and files to grant the user's
//! account access: Read and Execute on Windows Vista and Server 2008, Full Control on every later
//! version.
//!
//! [`grant_if_unprotected`] does the same: one explicit allow entry for the user's SID with `FILE_ALL_ACCESS`
//! (Full control), inherited by subfolders and files (`CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE`),
//! merged into the folder's own entries. `SetSecurityInfo` passes it on to everything inside
//! that inherits from the folder; an item below that doesn't inherit keeps its own permissions, as
//! it does after File Explorer's Continue. It runs in an elevated copy of Arke (the app's
//! `folder_continue.rs`), never in Arke itself.
//!
//! Some folders are Windows' own, and Arke offers nothing there ([`protection`]):
//!
//! - Hidden and System both set (`System Volume Information`, `$Recycle.Bin` and the bins of other
//!   accounts inside it, `Config.Msi`, `Recovery`, compatibility junctions such as `Documents and
//!   Settings`): File Explorer doesn't offer Continue for these either (the article above).
//! - Owned by TrustedInstaller (`C:\Program Files\WindowsApps`, much of `C:\Windows`): Windows'
//!   servicing keeps them, and administrators may not change their permissions; File Explorer's
//!   Continue ends in "You have been denied permission" there.
//! - A place Windows keeps for itself at a drive's root (`System Volume Information`,
//!   `$Recycle.Bin`, `WindowsApps`, also under `Program Files`): known by path for when the owner
//!   can't be read.
//!
//! The rest of the Windows folder isn't among them (#1718): what refuses the user there, such as
//! `C:\Windows\Prefetch`, `Temp` or `System32\config`, belongs to the system or the administrators,
//! who may change its permissions, and File Explorer offers Continue there too.
//!
//! The checks only run once a folder failed to list (the error path), on a background thread.

use std::ffi::{OsStr, OsString, c_void};
use std::os::windows::ffi::OsStringExt as _;
use std::path::{Component, Path, PathBuf};

use arke_core::wide;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DIRECTORY, ERROR_INVALID_OWNER, GENERIC_ALL, GENERIC_WRITE, HANDLE,
    HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
    GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW,
    SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
    INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
    FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_NAME_NORMALIZED, FILE_NAME_OPENED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    GETFINALPATHNAMEBYHANDLE_FLAGS, GetFileAttributesW, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE,
    VOLUME_NAME_DOS, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE,
    SYSTEM_AUDIT_ACE_TYPE, SYSTEM_MANDATORY_LABEL_ACE_TYPE,
};
use windows::core::{Owned, PCWSTR, PWSTR};

/// `NT SERVICE\TrustedInstaller`, the account Windows' servicing (Windows Modules Installer)
/// owns its files as.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// `NT AUTHORITY\SYSTEM`.
const SYSTEM_SID: &str = "S-1-5-18";
/// `BUILTIN\Administrators`.
const ADMINS_SID: &str = "S-1-5-32-544";

/// The refusal, when `folder`'s permissions keep the user from making files (`files`) or folders
/// (`folders`) in it: it is opened for those rights alone, which writes nothing. `None` when they
/// don't, and when it can't be told (the folder is gone).
pub fn refuses_new(folder: &Path, files: bool, folders: bool) -> Option<std::io::Error> {
    use std::os::windows::fs::OpenOptionsExt as _;
    let mut rights = 0;
    if files {
        rights |= FILE_ADD_FILE.0;
    }
    if folders {
        rights |= FILE_ADD_SUBDIRECTORY.0;
    }
    std::fs::OpenOptions::new()
        .access_mode(rights)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(folder)
        .err()
        .filter(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// How a local folder that couldn't be listed stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Its permissions don't refuse listing it (it failed for another reason, it is gone, or it
    /// lists now): nothing to offer.
    NotDenied,
    /// Its permissions refuse the user, and it isn't one of Windows' own: an administrator can add
    /// the user to them, as File Explorer's Continue does.
    Grantable,
    /// Its permissions refuse the user, and it is Windows' own: File Explorer can't open it
    /// either.
    Protected(Why),
}

/// Why a folder is Windows' own (see the module's notes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Hidden and System are both set: File Explorer doesn't offer Continue.
    HiddenSystem,
    /// TrustedInstaller owns it.
    TrustedInstaller,
    /// A place Windows keeps for itself at a drive's root (`System Volume Information`,
    /// `$Recycle.Bin`, `WindowsApps`).
    SystemPlace,
    /// A reparse point (junction or symlink), which could redirect an elevated ACL change onto a
    /// protected system folder.
    ReparsePoint,
}

/// Outcome of [`grant_if_unprotected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// Refused because the folder is protected or is a reparse point.
    Protected(Why),
    /// A Win32 call failed with this error code.
    Failed(u32),
}

/// What is known of a folder, for [`Facts::why`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Facts {
    /// Target itself is a reparse point (junction or symlink).
    reparse_point: bool,
    /// Hidden and System are both set.
    hidden_system: bool,
    /// TrustedInstaller owns it (`false` when the owner couldn't be read).
    trusted_installer: bool,
    /// Where it is, when that alone makes it Windows' own.
    place: Option<Why>,
}

impl Facts {
    /// Why the folder is Windows' own, if it is.
    const fn why(self) -> Option<Why> {
        if self.reparse_point {
            Some(Why::ReparsePoint)
        } else if self.hidden_system {
            Some(Why::HiddenSystem)
        } else if self.trusted_installer {
            Some(Why::TrustedInstaller)
        } else {
            self.place
        }
    }
}

/// How `path`, a local folder that failed to list, stands: whether its permissions refuse listing
/// it and, if so, whether it is Windows' own. Opens it once to list it, and only when that is
/// refused reads its attributes and owner. Background thread.
pub fn check(path: &Path) -> Access {
    let long = arke_core::path::verbatim(path);
    if !super::purge::access::refused(&long, (FILE_LIST_DIRECTORY | SYNCHRONIZE).0) {
        return Access::NotDenied;
    }
    protection(path).map_or(Access::Grantable, Access::Protected)
}

/// Why `path` is Windows' own folder, which Arke never changes the permissions of; `None` for any
/// other. Reads its attributes and owner (an owner that can't be read counts as not
/// TrustedInstaller; the path still decides). The elevated run asks this again before it changes
/// anything.
pub fn protection(path: &Path) -> Option<Why> {
    let long = arke_core::path::verbatim(path);
    let attrs = file_attributes(&long);
    let reparse_point = attrs.is_some_and(|a| a & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0);
    let both = (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM).0;
    let hidden_system = attrs.is_some_and(|a| a & both == both);
    Facts {
        reparse_point,
        hidden_system,
        trusted_installer: owned_by_trusted_installer(&long),
        place: system_place(path),
    }
    .why()
}

/// File attributes of `path` (or `None` when unreadable).
fn file_attributes(path: &Path) -> Option<u32> {
    let name = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path that outlives the call.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(name.as_ptr())) };
    (attrs != INVALID_FILE_ATTRIBUTES).then_some(attrs)
}

/// Memory a system call allocated with `LocalAlloc`, freed once when dropped.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the call that handed it over, and freed only here.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0))) };
        }
    }
}

/// Whether TrustedInstaller owns `path`; `false` when its owner can't be read (no permission to
/// read its permissions).
fn owned_by_trusted_installer(path: &Path) -> bool {
    let name = wide(path.as_os_str());
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: a NUL-terminated path; the owner and descriptor are valid out pointers.
    let read = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            None,
            None,
            &raw mut descriptor,
        )
    };
    if read.is_err() {
        return false;
    }
    // The owner points into the descriptor, which lives until the end of this function.
    let _descriptor = Local(descriptor.0);
    !owner.is_invalid()
        && super::elevation::sid_text(owner).is_some_and(|sid| sid == TRUSTED_INSTALLER)
}

/// Whether `path` is at a place Windows keeps for itself at a drive's root: `System Volume
/// Information`, `$Recycle.Bin`, `WindowsApps` (also under `Program Files` and `Program Files
/// (x86)`). Names only; letter case aside.
fn system_place(path: &Path) -> Option<Why> {
    fn is(name: &OsStr, text: &str) -> bool {
        name.eq_ignore_ascii_case(text)
    }
    let mut names: Vec<&OsStr> = Vec::new();
    for part in path.components() {
        match part {
            Component::Normal(name) => names.push(name),
            Component::ParentDir => {
                names.pop();
            }
            _ => {}
        }
    }
    let kept = match names.as_slice() {
        [programs, apps, ..]
            if (is(programs, "Program Files") || is(programs, "Program Files (x86)"))
                && is(apps, "WindowsApps") =>
        {
            true
        }
        [first, ..] => {
            is(first, "System Volume Information")
                || is(first, "$Recycle.Bin")
                || is(first, "WindowsApps")
        }
        [] => false,
    };
    kept.then_some(Why::SystemPlace)
}

/// Reads the canonical DOS path of an open directory `handle`.
fn final_path_of(handle: HANDLE) -> Result<PathBuf, u32> {
    let query = |name_flag: GETFINALPATHNAMEBYHANDLE_FLAGS| -> Result<PathBuf, u32> {
        let flags = GETFINALPATHNAMEBYHANDLE_FLAGS(name_flag.0 | VOLUME_NAME_DOS.0);
        // SAFETY: `handle` is valid; zero-length probe asks for the required buffer length.
        let needed = unsafe { GetFinalPathNameByHandleW(handle, &mut [], flags) };
        if needed == 0 || needed > 32_768 {
            return Err(win32_code(&windows::core::Error::from_thread()));
        }
        let mut buf = vec![0u16; needed as usize];
        // SAFETY: `buf` has space for `needed` UTF-16 units including the NUL terminator.
        let written = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, flags) };
        if written == 0 || (written as usize) >= buf.len() {
            return Err(win32_code(&windows::core::Error::from_thread()));
        }
        Ok(PathBuf::from(OsString::from_wide(&buf[..written as usize])))
    };
    query(FILE_NAME_NORMALIZED).or_else(|_| query(FILE_NAME_OPENED))
}

/// Whether `path` or any of its ancestor directories is a reparse point (junction or symlink).
/// Uses `GetFileAttributesW`, which reads from the parent directory entry and works even when a
/// folder's own DACL denies `FILE_READ_ATTRIBUTES`.
fn has_reparse_point_in_chain(path: &Path) -> bool {
    let mut cur = Some(path);
    while let Some(dir) = cur {
        // Stop at the drive root (e.g. `\\?\C:\`), whose parent is None.
        if dir.parent().is_none() {
            break;
        }
        if file_attributes(dir).is_some_and(|a| a & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0) {
            return true;
        }
        cur = dir.parent();
    }
    false
}

/// Target verified as neither a reparse point nor a protected Windows folder.
struct CheckedTarget {
    handle: Option<Owned<HANDLE>>,
    resolved_path: PathBuf,
    long: PathBuf,
}

/// Opens `path` (when permitted) without following a trailing reparse point and verifies that it
/// is an ordinary directory that is neither a reparse point, Hidden+System, nor a protected
/// system place.
fn open_checked_target(path: &Path) -> Result<CheckedTarget, GrantError> {
    if let Some(why) = system_place(path) {
        return Err(GrantError::Protected(why));
    }
    let long = arke_core::path::verbatim(path);
    if has_reparse_point_in_chain(&long) {
        return Err(GrantError::Protected(Why::ReparsePoint));
    }
    let name = wide(long.as_os_str());
    // Omit FILE_SHARE_DELETE so the directory cannot be renamed or replaced while open.
    // `CreateFileW` implicitly adds `FILE_READ_ATTRIBUTES | SYNCHRONIZE` to any non-zero access
    // mask, which fails with `ERROR_ACCESS_DENIED` on an empty-DACL folder where the owner holds
    // only implicit `READ_CONTROL | WRITE_DAC`. When that happens, fall back to verifying via
    // parent-directory attributes + `GetNamedSecurityInfoW` (which uses `NtOpenFile` directly).
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let handle = match unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            (READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    } {
        Ok(h) => {
            // SAFETY: CreateFileW returned a newly owned handle.
            Some(unsafe { Owned::new(h) })
        }
        Err(err) if win32_code(&err) == ERROR_ACCESS_DENIED.0 => None,
        Err(err) => return Err(GrantError::Failed(win32_code(&err))),
    };

    let (resolved_path, attrs) = if let Some(handle) = &handle {
        // Resolve the kernel canonical path of the opened handle to catch ancestor junctions
        // pointing into protected system locations or network shares (`\\?\UNC\...`).
        let final_path = final_path_of(**handle).map_err(GrantError::Failed)?;
        if arke_core::path::is_remote_path(&final_path) {
            return Err(GrantError::Protected(Why::SystemPlace));
        }
        if let Some(why) = system_place(&final_path) {
            return Err(GrantError::Protected(why));
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is valid and `info` is a valid out struct.
        unsafe { GetFileInformationByHandle(**handle, &raw mut info) }
            .map_err(|e| GrantError::Failed(win32_code(&e)))?;
        (final_path, info.dwFileAttributes)
    } else {
        if has_reparse_point_in_chain(&long) {
            return Err(GrantError::Protected(Why::ReparsePoint));
        }
        let attrs = file_attributes(&long)
            .ok_or_else(|| GrantError::Failed(win32_code(&windows::core::Error::from_thread())))?;
        (long.clone(), attrs)
    };
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(GrantError::Protected(Why::ReparsePoint));
    }
    if attrs & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err(GrantError::Failed(ERROR_DIRECTORY.0));
    }
    let both = (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM).0;
    if attrs & both == both {
        return Err(GrantError::Protected(Why::HiddenSystem));
    }
    Ok(CheckedTarget {
        handle,
        resolved_path,
        long,
    })
}

/// Applies `merged` as the DACL of `target` (preserving its `keep` inheritance bit).
fn write_dacl(
    target: &CheckedTarget,
    keep: windows::Win32::Security::OBJECT_SECURITY_INFORMATION,
    merged: *const ACL,
) -> Result<(), GrantError> {
    if let Some(handle) = &target.handle {
        // SAFETY: `handle` has WRITE_DAC and `merged` lives for the call.
        let written = unsafe {
            SetSecurityInfo(
                **handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | keep,
                None,
                None,
                Some(merged),
                None,
            )
        };
        if written.is_err() {
            if written == ERROR_ACCESS_DENIED {
                let final_wide = wide(target.resolved_path.as_os_str());
                // SAFETY: `final_wide` is NUL-terminated and `merged` lives for the call.
                let named = unsafe {
                    SetNamedSecurityInfoW(
                        PCWSTR(final_wide.as_ptr()),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | keep,
                        None,
                        None,
                        Some(merged),
                        None,
                    )
                };
                if named.is_err() {
                    return Err(GrantError::Failed(named.0));
                }
            } else {
                return Err(GrantError::Failed(written.0));
            }
        }
        return Ok(());
    }
    // Re-check for any newly planted reparse point right before writing on the empty-DACL
    // fallback path.
    if has_reparse_point_in_chain(&target.long) {
        return Err(GrantError::Protected(Why::ReparsePoint));
    }
    let name = wide(target.long.as_os_str());
    // SAFETY: `name` is NUL-terminated and `merged` lives for the call.
    let written = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | keep,
            None,
            None,
            Some(merged),
            None,
        )
    };
    if written.is_err() {
        return Err(GrantError::Failed(written.0));
    }
    Ok(())
}

/// Verifies `path` is not a reparse point or protected Windows folder and grants `sid` inherited
/// Full Control on the same open handle, preventing junction/symlink and path-swap TOCTOU
/// bypasses.
pub fn grant_if_unprotected(path: &Path, sid: &str) -> Result<(), GrantError> {
    let target = open_checked_target(path)?;

    let sid_text = wide(sid);
    let mut user = PSID::default();
    // SAFETY: a NUL-terminated string; `user` is a valid out pointer.
    unsafe { ConvertStringSidToSidW(PCWSTR(sid_text.as_ptr()), &raw mut user) }
        .map_err(|e| GrantError::Failed(win32_code(&e)))?;
    let _user = Local(user.0);

    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let read = if let Some(handle) = &target.handle {
        // SAFETY: `handle` has READ_CONTROL; owner, dacl, and descriptor are valid out pointers.
        unsafe {
            GetSecurityInfo(
                **handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&raw mut owner),
                None,
                Some(&raw mut dacl),
                None,
                Some(&raw mut descriptor),
            )
        }
    } else {
        let name = wide(target.long.as_os_str());
        // SAFETY: `name` is NUL-terminated; owner, dacl, and descriptor are valid out pointers.
        unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(name.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&raw mut owner),
                None,
                Some(&raw mut dacl),
                None,
                &raw mut descriptor,
            )
        }
    };
    if read.is_err() {
        return Err(GrantError::Failed(read.0));
    }
    // `owner` and `dacl` point into `descriptor`, which lives until the end of this function.
    let _descriptor = Local(descriptor.0);
    if owner.is_invalid() {
        return Err(GrantError::Failed(ERROR_INVALID_OWNER.0));
    }
    if super::elevation::sid_text(owner).is_some_and(|s| s == TRUSTED_INSTALLER) {
        return Err(GrantError::Protected(Why::TrustedInstaller));
    }

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `descriptor` came from GetSecurityInfo/GetNamedSecurityInfoW above; both out
    // pointers are valid.
    unsafe { GetSecurityDescriptorControl(descriptor, &raw mut control, &raw mut revision) }
        .map_err(|e| GrantError::Failed(win32_code(&e)))?;
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS.0,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            // With TRUSTEE_IS_SID the name is the SID.
            ptstrName: PWSTR(user.0.cast()),
        },
    };
    let mut merged: *mut ACL = std::ptr::null_mut();
    // SAFETY: one entry whose SID lives until the end of this function; the old list (or null)
    // is the descriptor's; `merged` is a valid out pointer.
    let built = unsafe {
        SetEntriesInAclW(
            Some(std::slice::from_ref(&entry)),
            Some(dacl.cast_const()),
            &raw mut merged,
        )
    };
    if built.is_err() {
        return Err(GrantError::Failed(built.0));
    }
    let _merged = Local(merged.cast());
    // Say whether it inherits from the folder above, as it did.
    let keep = if control & SE_DACL_PROTECTED.0 != 0 {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    write_dacl(&target, keep, merged.cast_const())
}

/// Whether `sid` is one of the trusted machine principals (SYSTEM, Administrators,
/// TrustedInstaller).
fn is_admin_sid(sid: PSID) -> bool {
    !sid.is_invalid()
        && super::elevation::sid_text(sid).is_some_and(|text| {
            matches!(text.as_str(), SYSTEM_SID | ADMINS_SID | TRUSTED_INSTALLER)
        })
}

/// Whether `path` (a file or directory) is owned by SYSTEM, Administrators, or TrustedInstaller
/// and has a non-null DACL that grants write/modify/ACL rights only to those principals.
/// Fails closed (`false`) on any Win32 or parsing error.
fn is_admin_protected_object(path: &Path) -> bool {
    const WRITE_MASK: u32 = FILE_WRITE_DATA.0
        | FILE_APPEND_DATA.0
        | FILE_WRITE_EA.0
        | FILE_WRITE_ATTRIBUTES.0
        | FILE_DELETE_CHILD.0
        | DELETE.0
        | WRITE_DAC.0
        | WRITE_OWNER.0
        | GENERIC_WRITE.0
        | GENERIC_ALL.0;

    let name = wide(path.as_os_str());
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `name` is NUL-terminated; out pointers are valid for the call.
    let read = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            Some(&raw mut dacl),
            None,
            &raw mut descriptor,
        )
    };
    if read.is_err() {
        return false;
    }
    let _descriptor = Local(descriptor.0);
    if dacl.is_null() || !is_admin_sid(owner) {
        return false;
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` is a valid non-null ACL owned by `_descriptor`; `info` matches
    // `AclSizeInformation`.
    let got_info = unsafe {
        GetAclInformation(
            dacl.cast_const(),
            (&raw mut info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if got_info.is_err() {
        return false;
    }
    for i in 0..info.AceCount {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: `dacl` is valid and `i < info.AceCount`.
        if unsafe { GetAce(dacl.cast_const(), i, &raw mut ace_ptr) }.is_err() || ace_ptr.is_null() {
            return false;
        }
        // SAFETY: `GetAce` returned a valid ACE pointer within `_descriptor`.
        let header = unsafe { &*ace_ptr.cast::<ACE_HEADER>() };
        match u32::from(header.AceType) {
            ACCESS_ALLOWED_ACE_TYPE => {}
            ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | SYSTEM_AUDIT_ACE_TYPE
            | SYSTEM_MANDATORY_LABEL_ACE_TYPE => continue,
            // Fail closed on object, callback, or unknown granting ACE types.
            _ => return false,
        }
        if header.AceFlags & (INHERIT_ONLY_ACE.0 as u8) != 0 {
            continue;
        }
        if (header.AceSize as usize) < size_of::<ACCESS_ALLOWED_ACE>() {
            return false;
        }
        // SAFETY: `header.AceType == ACCESS_ALLOWED_ACE_TYPE` and `AceSize` covers the struct.
        let ace = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };
        if ace.Mask & WRITE_MASK == 0 {
            continue;
        }
        let trustee = PSID((&raw const ace.SidStart).cast_mut().cast());
        if !is_admin_sid(trustee) {
            return false;
        }
    }
    true
}

/// Whether `path` is a local, non-reparse executable protected from modification by non-admin
/// users along the canonical file path and every ancestor directory below the drive root.
///
/// The drive root itself (e.g. `C:\`) is excluded because Windows grants `Users` `FILE_APPEND_DATA`
/// there by default; requiring at least one directory below the root prevents registering an
/// executable placed directly at `C:\arke.exe`.
pub fn is_admin_protected_exe(path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle as _;
    if !path.is_absolute() || arke_core::path::is_remote_path(path) {
        return false;
    }
    let long = arke_core::path::verbatim(path);
    if !long.is_file() || has_reparse_point_in_chain(&long) {
        return false;
    }
    // Resolve canonical DOS path to close SUBST, mapped-drive, and 8.3 short-name mismatches.
    let Ok(file) = std::fs::File::open(&long) else {
        return false;
    };
    let Ok(resolved) = final_path_of(HANDLE(file.as_raw_handle())) else {
        return false;
    };
    drop(file);
    if arke_core::path::is_remote_path(&resolved) || has_reparse_point_in_chain(&resolved) {
        return false;
    }
    // Must live inside at least one directory below the drive root.
    if resolved.parent().and_then(Path::parent).is_none() {
        return false;
    }
    let mut cur = Some(resolved.as_path());
    while let Some(dir) = cur {
        if dir.parent().is_none() {
            break;
        }
        if !is_admin_protected_object(dir) {
            return false;
        }
        cur = dir.parent();
    }
    true
}

/// The Win32 error code inside `err`'s HRESULT (`0x8007xxxx`), or the HRESULT's bits.
fn win32_code(err: &windows::core::Error) -> u32 {
    let bits = err.code().0.cast_unsigned();
    if bits & 0xFFFF_0000 == 0x8007_0000 {
        bits & 0xFFFF
    } else {
        bits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use windows::Win32::Security::{ACL_REVISION, InitializeAcl};

    /// On this Windows: its component store is TrustedInstaller's, the folder for temporary files
    /// isn't.
    #[test]
    fn trusted_installer_is_known_as_the_owner() {
        let windows = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        assert_eq!(
            protection(&windows.join("WinSxS")),
            Some(Why::TrustedInstaller)
        );
        assert!(!owned_by_trusted_installer(&std::env::temp_dir()));
    }

    /// The folder for temporary files takes anything new. (What an administrator's own test run is
    /// refused can't be told here.)
    #[test]
    fn a_folder_of_the_users_own_refuses_nothing_new() {
        let temp = std::env::temp_dir();
        assert!(refuses_new(&temp, true, true).is_none());
        assert!(refuses_new(&temp.join("arke-not-there"), true, true).is_none());
    }

    /// Hidden and System decide first, then the owner, then the place.
    #[test]
    fn windows_own_folders_are_told_by_attributes_owner_then_place() {
        let any = Facts::default();
        assert_eq!(any.why(), None);
        let hidden = Facts {
            reparse_point: false,
            hidden_system: true,
            trusted_installer: true,
            place: Some(Why::SystemPlace),
        };
        assert_eq!(hidden.why(), Some(Why::HiddenSystem));
        let reparse = Facts {
            reparse_point: true,
            ..any
        };
        assert_eq!(reparse.why(), Some(Why::ReparsePoint));
        let servicing = Facts {
            trusted_installer: true,
            place: Some(Why::SystemPlace),
            ..any
        };
        assert_eq!(servicing.why(), Some(Why::TrustedInstaller));
        let place = Facts {
            place: Some(Why::SystemPlace),
            ..any
        };
        assert_eq!(place.why(), Some(Why::SystemPlace));
    }

    #[test]
    fn the_places_windows_keeps_are_known_by_path() {
        let place = |path: &str| system_place(Path::new(path));
        for path in [
            r"C:\System Volume Information",
            r"D:\System Volume Information\x",
            r"C:\$Recycle.Bin\S-1-5-18",
            r"E:\$RECYCLE.BIN\S-1-5-21-1-2-3-1001",
            r"C:\Program Files\WindowsApps",
            r"C:\Program Files (x86)\WindowsApps\Some.App_1.0_x64",
            r"D:\WindowsApps",
            r"\\?\C:\Program Files\WindowsApps",
            r"C:\foo\..\$Recycle.Bin",
            r"C:\foo\..\Program Files\WindowsApps",
        ] {
            assert_eq!(place(path), Some(Why::SystemPlace), "{path}");
        }
        for path in [
            r"C:\Users\other",
            r"C:\Program Files\App",
            // File Explorer offers Continue in the Windows folder too (#1718).
            r"C:\Windows\Prefetch",
            r"c:\windows\system32\config",
            r"C:\Data\WindowsApps",
            r"C:\Data\System Volume Information",
            r"D:\Projects",
        ] {
            assert_eq!(place(path), None, "{path}");
        }
    }

    #[test]
    fn a_win32_error_is_read_out_of_its_hresult() {
        let code = windows::core::HRESULT(0x8007_0005_u32.cast_signed());
        assert_eq!(win32_code(&windows::core::Error::from_hresult(code)), 5);
    }

    /// A folder made here, with permissions that grant nobody anything; its owner (this test)
    /// can still change them. Removed again, with its permissions, however the test ends.
    struct Locked(PathBuf);

    impl Locked {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("arke-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("inside.txt"), "x").unwrap();
            // An empty list that doesn't inherit: nobody is granted anything.
            let mut empty = [0u64; 2];
            // SAFETY: the buffer holds an ACL header (8 bytes) and the size passed is its own.
            unsafe {
                InitializeAcl(
                    empty.as_mut_ptr().cast(),
                    size_of_val(&empty) as u32,
                    ACL_REVISION,
                )
            }
            .unwrap();
            let name = wide(dir.as_os_str());
            // SAFETY: a NUL-terminated path and the list above, alive for the call.
            let set = unsafe {
                SetNamedSecurityInfoW(
                    PCWSTR(name.as_ptr()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(empty.as_ptr().cast::<ACL>()),
                    None,
                )
            };
            assert!(set.is_ok(), "{set:?}");
            Self(dir)
        }
    }

    impl Drop for Locked {
        fn drop(&mut self) {
            if let Some(sid) = super::super::elevation::user_sid() {
                let _ = grant_if_unprotected(&self.0, &sid);
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A folder whose permissions refuse the user, in a temporary folder of its own, can be granted
    /// (it is no folder of Windows'); granting the user lists it and what is inside, and no
    /// administrator is needed, as the user owns it. Nothing outside it is touched.
    #[test]
    fn a_refused_folder_is_granted_and_lists() {
        let locked = Locked::new("folder-access");
        assert!(std::fs::read_dir(&locked.0).is_err(), "refused before");
        assert_eq!(check(&locked.0), Access::Grantable);
        let sid = super::super::elevation::user_sid().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
        assert_eq!(grant_if_unprotected(&locked.0, &sid), Ok(()));
        assert_eq!(check(&locked.0), Access::NotDenied);
        let names: Vec<_> = std::fs::read_dir(&locked.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["inside.txt"]);
        // Inherited by what is inside.
        assert_eq!(std::fs::read(locked.0.join("inside.txt")).unwrap(), b"x");
    }

    /// A folder marked Hidden+System is refused atomically by both `protection` and
    /// `grant_if_unprotected`.
    #[test]
    fn hidden_and_system_folder_is_refused() {
        use windows::Win32::Storage::FileSystem::SetFileAttributesW;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secret");
        std::fs::create_dir(&target).unwrap();
        let w = wide(target.as_os_str());
        // SAFETY: `w` is NUL-terminated and outlives the call.
        unsafe {
            SetFileAttributesW(
                PCWSTR(w.as_ptr()),
                FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
            )
        }
        .unwrap();
        let sid = super::super::elevation::user_sid().unwrap();
        assert_eq!(protection(&target), Some(Why::HiddenSystem));
        assert_eq!(
            grant_if_unprotected(&target, &sid),
            Err(GrantError::Protected(Why::HiddenSystem))
        );
    }

    /// A directory junction is refused as a reparse point so it cannot redirect an elevated ACL
    /// grant onto a protected system folder.
    #[test]
    fn junction_is_refused_as_reparse_point() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("link");
        std::fs::create_dir(&real).unwrap();
        let system = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let status = std::process::Command::new(system.join(r"System32\cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let sid = super::super::elevation::user_sid().unwrap();
        assert_eq!(protection(&link), Some(Why::ReparsePoint));
        assert_eq!(
            grant_if_unprotected(&link, &sid),
            Err(GrantError::Protected(Why::ReparsePoint))
        );
    }

    /// A folder that lists, or isn't there, isn't refused.
    #[test]
    fn what_lists_or_is_gone_is_not_denied() {
        let dir = std::env::temp_dir().join(format!("arke-folder-open-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(check(&dir), Access::NotDenied);
        assert_eq!(check(&dir.join("not there")), Access::NotDenied);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A string that isn't a SID is refused before anything changes.
    #[test]
    fn a_bad_sid_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("arke-folder-sid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(grant_if_unprotected(&dir, "not a sid").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn admin_protected_exe_accepts_system32_and_rejects_temp_and_unc() {
        let windows = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let cmd = windows.join(r"System32\cmd.exe");
        assert!(is_admin_protected_exe(&cmd), "{}", cmd.display());

        let dir = tempfile::tempdir().unwrap();
        let temp_exe = dir.path().join("arke.exe");
        std::fs::write(&temp_exe, b"mz").unwrap();
        assert!(!is_admin_protected_exe(&temp_exe));
        assert!(!is_admin_protected_exe(Path::new(
            r"\\server\share\arke.exe"
        )));
        assert!(!is_admin_protected_exe(Path::new(r"arke.exe")));
    }
}
