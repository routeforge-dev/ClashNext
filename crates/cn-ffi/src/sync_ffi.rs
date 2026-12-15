mod endpoint;
use crate::inspect_ffi::json_result;
use cn_sync::{
    backend::{webpki_roots, RemoteVault, S3Client, SyncError, WebDavAuth, WebDavClient},
    profile::{sync, Action, Settings, Status},
};
use serde::Deserialize;
use serde_json::json;
use std::{ffi::c_char, path::Path, slice, str, sync::Mutex};
use zeroize::Zeroize;

static ACTIVE: Mutex<()> = Mutex::new(());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: String,
    provider: String,
    endpoint: String,
    username: String,
    secret: String,
    password: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    bucket: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    path_style: bool,
}

impl Drop for Request {
    fn drop(&mut self) {
        self.password.zeroize();
        self.secret.zeroize();
        self.username.zeroize();
    }
}

fn run(root: &Path, req: &Request) -> Result<Status, SyncError> {
    let action = match req.action.as_str() {
        "push" => Action::Push,
        "pull" => Action::Pull,
        "status" => Action::Inspect,
        _ => return Err(SyncError::InvalidState),
    };
    if !root.is_absolute() || !root.is_dir() || root.is_symlink()
        || req.password.is_empty() || req.password.len() > cn_sync::MAX_PASSWORD_LEN
        || req.username.is_empty() || req.secret.is_empty()
    {
        return Err(SyncError::InvalidState);
    }
    for name in ["profile.yaml", "profile.yaml.sync.json"] {
        let file = root.join(name);
        if file.is_symlink() || (file.exists() && !file.is_file()) {
            return Err(SyncError::InvalidState);
        }
    }
    let (remote, path): (Box<dyn RemoteVault>, String) = match req.provider.as_str() {
        "webdav" => {
            let target = endpoint::https_endpoint(&req.endpoint).map_err(|_| SyncError::InvalidEndpoint)?;
            let auth = WebDavAuth::basic(&req.username, &req.secret)?;
            (Box::new(WebDavClient::new(target, Some(auth))?), target.to_owned())
        }
        "s3" => {
            let origin = req.endpoint.trim_end_matches('/');
            let target = format!("{origin}/{}/{}", req.bucket, req.key);
            endpoint::https_endpoint(&target).map_err(|_| SyncError::InvalidEndpoint)?;
            let client = S3Client::with_roots(
                origin, &req.region, &req.bucket, &req.key, req.path_style,
                req.username.clone(), req.secret.clone(), webpki_roots(),
            )?;
            (Box::new(client), target)
        }
        _ => return Err(SyncError::InvalidEndpoint),
    };
    let settings = Settings {
        provider: req.provider.clone(),
        path,
        enabled: true,
        credential_ref: "native:session".into(),
    };
    sync(&*remote, &root.join("profile.yaml"), settings, req.password.as_bytes(), action)
}

/// # Safety
/// Buffers must be readable for the supplied lengths. Use a trusted app-private directory
/// reserved for this profile and do not mutate it concurrently with this blocking call.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_sync_json(
    directory: *const u8,
    directory_len: usize,
    request: *const u8,
    request_len: usize,
) -> *mut c_char {
    json_result(|| {
        if directory.is_null() || request.is_null() || !(1..=4096).contains(&directory_len)
            || !(1..=65536).contains(&request_len)
        {
            return None;
        }
        let dir = str::from_utf8(unsafe { slice::from_raw_parts(directory, directory_len) }).ok()?;
        let req: Request = serde_json::from_slice(unsafe { slice::from_raw_parts(request, request_len) }).ok()?;
        let Ok(_lock) = ACTIVE.try_lock() else {
            return Some(json!({"error":"busy"}));
        };
        Some(match run(Path::new(dir), &req) {
            Ok(status) => json!({"status":status}),
            Err(SyncError::Conflict) => json!({"status":"conflict"}),
            Err(e) => json!({"error":e.to_string()}),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn rejects_unsafe_target_without_leaking_credentials_or_writing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap().as_bytes();
        let input = json!({"action":"push", "provider":"webdav", "endpoint":"http://host/file",
                           "username":"user", "secret":"sensitive", "password":"private"}).to_string();
        unsafe {
            let ptr = cn_profile_sync_json(root.as_ptr(), root.len(), input.as_ptr(), input.len());
            assert!(!ptr.is_null());
            let result = CStr::from_ptr(ptr).to_str().unwrap().to_owned();
            crate::cn_json_free(ptr);
            assert!(result.contains("error"));
            assert!(!result.contains("sensitive") && !result.contains("private"));
            assert!(cn_profile_sync_json(root.as_ptr(), root.len(), input.as_ptr(), 65537).is_null());
        }
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }
}
