use crate::{tun_ffi, CNRuntimeHandle, CNTunHandle};
use cn_dataplane::runtime::ProxyRuntime;
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Component, Path},
    slice, str,
};

const INVALID: i32 = -1;
const FAILED: i32 = -2;

unsafe fn bind(runtime: &ProxyRuntime, directory: *const u8, len: usize) -> i32 {
    if directory.is_null() || !(1..=4096).contains(&len) {
        return INVALID;
    }
    let Ok(text) = str::from_utf8(unsafe { slice::from_raw_parts(directory, len) }) else {
        return INVALID;
    };
    let path = Path::new(text);
    if text.contains('\0')
        || !path.is_absolute()
        || path.file_name().is_none()
        || path.components().any(|part| part == Component::ParentDir)
    {
        return INVALID;
    }
    match runtime.enable_traffic_history(path) {
        Ok(()) => 0,
        Err(_) => FAILED,
    }
}

/// # Safety
/// Keep the runtime live until return. The directory must be trusted app-private
/// storage, readable as `len` UTF-8 bytes for this call. Never take it from a profile.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_history_dir(
    handle: *const CNRuntimeHandle,
    directory: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(handle) = (unsafe { handle.as_ref() }) else {
            return INVALID;
        };
        unsafe { bind(&handle.proxy_runtime, directory, len) }
    }))
    .unwrap_or(FAILED)
}

/// # Safety
/// The directory must meet the same trust and buffer requirements as
/// `cn_runtime_history_dir`. Bind before starting the packet pump.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_history_dir(
    handle: CNTunHandle,
    directory: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(runtime) = tun_ffi::history_runtime(handle) else {
            return INVALID;
        };
        unsafe { bind(&runtime, directory, len) }
    }))
    .unwrap_or(FAILED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cn_runtime_close, cn_runtime_open, cn_runtime_snapshot_json, CN_FORMAT_CLASH};
    use std::{ffi::CStr, ptr};

    #[test]
    fn bad_history_directory_does_not_disable_the_listener_or_claim_persistence() {
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("流量");
        let dir = private.to_str().unwrap().as_bytes();
        let file = root.path().join("not-a-directory");
        std::fs::write(&file, b"unchanged").unwrap();
        let profile = b"rules: ['MATCH,DIRECT']\n";
        let mut port = 0;
        unsafe {
            assert_ne!(cn_runtime_history_dir(ptr::null(), dir.as_ptr(), dir.len()), 0);
            assert_ne!(cn_tun_history_dir(0, dir.as_ptr(), dir.len()), 0);
            let mut handle = cn_runtime_open(
                CN_FORMAT_CLASH, profile.as_ptr(), profile.len(), ptr::null(), 0, 0, 0, &mut port,
            );
            assert!(!handle.is_null());
            assert_ne!(cn_runtime_history_dir(handle, ptr::null(), 1), 0);
            assert_ne!(cn_runtime_history_dir(handle, dir.as_ptr(), dir.len()), 0);
            assert!(!private.exists());
            for bad in [
                b"".as_slice(), b"relative", b"/\xff", b"/private\0suffix", &[b'a'; 4097],
                file.to_str().unwrap().as_bytes(),
            ] {
                assert_ne!(cn_runtime_history_dir(handle, bad.as_ptr(), bad.len()), 0);
            }
            assert_eq!(std::fs::read(&file).unwrap(), b"unchanged");
            let snapshot = cn_runtime_snapshot_json(handle);
            assert!(!snapshot.is_null());
            let view: serde_json::Value = serde_json::from_slice(CStr::from_ptr(snapshot).to_bytes()).unwrap();
            crate::cn_json_free(snapshot);
            assert_eq!(view["takeover"]["proxy_listening"], true);
            assert_eq!(view["traffic"]["daily"]["persisted"], false);

            std::fs::create_dir(&private).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            assert_eq!(cn_runtime_history_dir(handle, dir.as_ptr(), dir.len()), 0);
            let snapshot = cn_runtime_snapshot_json(handle);
            assert!(!snapshot.is_null());
            let view: serde_json::Value = serde_json::from_slice(CStr::from_ptr(snapshot).to_bytes()).unwrap();
            crate::cn_json_free(snapshot);
            assert_eq!(view["traffic"]["daily"]["persisted"], true);
            assert_eq!(cn_runtime_close(&mut handle), 0);
        }
    }
}
