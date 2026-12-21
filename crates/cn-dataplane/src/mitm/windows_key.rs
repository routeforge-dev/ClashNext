//! Create with a protected, single-user DACL. Never write first and tighten later.
use std::{
    fs::File,
    io,
    mem::{size_of, size_of_val, zeroed},
    os::windows::{ffi::OsStrExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}},
    path::Path,
    ptr::{addr_of, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        AddAccessAllowedAce, EqualSid, GetAce, GetSecurityDescriptorControl, GetTokenInformation,
        InitializeAcl, InitializeSecurityDescriptor, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        SetSecurityDescriptorOwner, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        CREATE_NEW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT},
    System::{SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION},
        Threading::{GetCurrentProcess, OpenProcessToken}},
};

// TOKEN_USER points into the caller's buffer. Do not move that buffer while using its SID.
fn with_user<T>(f: impl FnOnce(PSID) -> io::Result<T>) -> io::Result<T> {
    #[repr(C)]
    struct User {
        token: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut user: User = zeroed();
        let mut len = 0;
        if GetTokenInformation(token.as_raw_handle(), TokenUser, (&mut user as *mut User).cast(),
                               size_of::<User>() as u32, &mut len) == 0 {
            return Err(io::Error::last_os_error());
        }
        f(user.token.User.Sid)
    }
}

pub(super) fn create(path: &Path) -> io::Result<File> {
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) { return Err(io::ErrorKind::InvalidInput.into()); }
    name.push(0);
    with_user(|sid| unsafe {
        // DWORD-aligned storage for an ACL, one allow ACE and a maximum-length SID.
        const SPACE: usize = size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() + SECURITY_MAX_SID_SIZE as usize;
        let mut storage = [0u32; SPACE.div_ceil(4)];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        let mut descriptor: SECURITY_DESCRIPTOR = zeroed();
        let sd = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast();
        if InitializeAcl(acl, size_of_val(&storage) as u32, ACL_REVISION) == 0
            || AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, sid) == 0
            || InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) == 0
            || SetSecurityDescriptorOwner(sd, sid, 0) == 0
            || SetSecurityDescriptorDacl(sd, 1, acl, 0) == 0
            || SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0 {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let handle = CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, &attrs,
                                 CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut());
        if handle == INVALID_HANDLE_VALUE { return Err(io::Error::last_os_error()); }
        Ok(File::from_raw_handle(handle))
    })
}

pub(super) fn safe(file: &File) -> io::Result<bool> {
    with_user(|sid| unsafe {
        let handle = file.as_raw_handle();
        let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
        if GetFileInformationByHandle(handle, &mut info) == 0 { return Err(io::Error::last_os_error()); }
        if info.nNumberOfLinks != 1 || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(false);
        }
        let (mut owner, mut acl, mut sd) = (null_mut(), null_mut(), null_mut());
        let result = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                     &mut owner, null_mut(), &mut acl, null_mut(), &mut sd);
        if result != 0 { return Err(io::Error::from_raw_os_error(result as i32)); }
        // Owner, ACL and ACE pointers all borrow this OS-allocated descriptor.
        let (mut control, mut revision, mut ace) = (0, 0, null_mut());
        let safe = !sd.is_null() && !owner.is_null() && !acl.is_null()
            && EqualSid(owner, sid) != 0
            && GetSecurityDescriptorControl(sd, &mut control, &mut revision) != 0
            && control & SE_DACL_PROTECTED != 0 && (*acl).AceCount == 1
            && GetAce(acl, 0, &mut ace) != 0 && !ace.is_null()
            && (*ace.cast::<ACE_HEADER>()).AceType as u32 == ACCESS_ALLOWED_ACE_TYPE
            && (*ace.cast::<ACE_HEADER>()).AceFlags == 0
            && (*ace.cast::<ACCESS_ALLOWED_ACE>()).Mask == FILE_ALL_ACCESS
            && EqualSid(addr_of!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast_mut().cast(), sid) != 0;
        LocalFree(sd);
        Ok(safe)
    })
}
