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
            Err(e @ SyncError::Unauthorized) => json!({"error":e.to_string(), "code":"access_denied"}),
            Err(e) => json!({"error":e.to_string()}),
        })
    })
}

/// # Safety
/// Inputs must remain readable and `out` must be writable for their respective
/// lengths. The output buffer must not overlap either input.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_backup(
    restore: bool, input: *const u8, input_len: usize, password: *const u8, password_len: usize,
    out: *mut u8, capacity: usize,
) -> usize {
    use cn_sync::{profile::{decrypt_backup, encrypt_backup}, MAX_PASSWORD_LEN, MIN_VAULT_LEN};
    if input.is_null() || password.is_null() || out.is_null() || !(1..=MAX_PASSWORD_LEN).contains(&password_len) {
        return 0;
    }
    let size = if restore { input_len.saturating_sub(MIN_VAULT_LEN) } else { input_len };
    if !(1..=crate::MAX_BYTES).contains(&size) { return 0; }
    let needed = if restore { size } else { size + MIN_VAULT_LEN };
    if capacity < needed { return 0; }
    std::panic::catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(input, input_len) };
        let key = unsafe { slice::from_raw_parts(password, password_len) };
        let publish = |result: &[u8]| {
            if result.len() != needed { return None; }
            unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, needed) };
            Some(needed)
        };
        if restore {
            publish(&decrypt_backup(bytes, key).ok()?)
        } else {
            publish(&encrypt_backup(bytes, key).ok()?)
        }
    }).ok().flatten().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn call(restore: bool, input: &[u8], password: &[u8], output: &mut [u8]) -> usize {
        unsafe {
            cn_profile_backup(restore, input.as_ptr(), input.len(), password.as_ptr(), password.len(),
                              output.as_mut_ptr(), output.len())
        }
    }

    #[test]
    fn native_backup_restores_desktop_exports_without_partial_output() {
        let mut fixture: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/client-contract/backup/desktop.json")).unwrap();
        for host in ["Windows", "Linux"] {
            let mut sample = fixture["samples"][host].take();
            let mut vault: Vec<u8> = serde_json::from_value(sample["vault"].take()).unwrap();
            let key = fixture["test_password"].as_str().unwrap().as_bytes();
            let yaml = sample["profile_utf8"].as_str().unwrap().as_bytes();
            let mut output = vec![0xa5; yaml.len()];
            assert_eq!(call(true, &vault, b"wrong", &mut output), 0);
            assert!(output.iter().all(|&b| b == 0xa5));
            assert_eq!(call(true, &vault, key, &mut output), yaml.len());
            assert_eq!(output, yaml);
            *vault.last_mut().unwrap() ^= 1;
            assert_eq!(call(true, &vault, key, &mut output), 0);
            assert_eq!(output, yaml);
        }
    }

    #[test]
    fn native_backup_interoperates_and_never_publishes_unreviewable_bytes() {
        let yaml = b"# keep this comment\nmode: rule\nrules: ['MATCH,REJECT']\n";
        let key = b"test-only";
        let mut saved = vec![0; yaml.len() + cn_sync::MIN_VAULT_LEN];
        assert_eq!(call(false, yaml, key, &mut saved), saved.len());
        assert_eq!(cn_sync::decrypt(&saved, key).unwrap().as_slice(), yaml);
        let mut plain = [0; 256];
        let other = cn_sync::encrypt(yaml, key).unwrap();
        assert_eq!(call(true, &other, key, &mut plain), yaml.len());
        assert_eq!(&plain[..yaml.len()], yaml);
        let before = plain;
        assert_eq!(call(true, &saved, b"wrong", &mut plain), 0);
        assert_eq!(call(true, &saved, key, &mut plain[..yaml.len()-1]), 0);
        assert_eq!(call(false, yaml, key, &mut plain[..saved.len()-1]), 0);
        assert_eq!(call(false, yaml, b"", &mut plain), 0);
        assert_eq!(call(false, yaml, &[1; 1025], &mut plain), 0);
        *saved.last_mut().unwrap() ^= 1;
        assert_eq!(call(true, &saved, key, &mut plain), 0);
        for bad in [b"password: test-only\n".as_slice(),
                    b"proxies: [{name: x, type: http, server: host.test, port: 80, routing-mark: 0}]\n",
                    b"proxies: [{name: x, type: snell, server: host.test, port: 443, psk: test-only}]\n",
                    b"rules: ["] {
            assert_eq!(call(false, bad, key, &mut plain), 0);
            let sealed = cn_sync::encrypt(bad, key).unwrap();
            assert_eq!(call(true, &sealed, key, &mut plain), 0);
        }
        assert_eq!(plain, before);
    }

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
