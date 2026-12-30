//! Native hosts own the session and local settings transaction. There is no
//! profile path, sidecar or retained authorization in this exchange.
use super::{json_result, storage, webpki_roots, Request, SyncError};
use cn_client::runtime_config::{
    parse_settings,
    portable::{Preferences, KEYS, MAX_BYTES},
    settings_revision,
};
use cn_sync::backend::{put_reviewed, verify_vault_envelope};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{ffi::c_char, slice, sync::Mutex};
use zeroize::Zeroizing;

static ACTIVE: Mutex<()> = Mutex::new(());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    storage: Request,
    selection: Vec<String>,
    // Keep the original JSON until the strict settings parser checks duplicate keys.
    local: String,
    context: String,
    expect_revision: Option<String>,
}

fn revision(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn exchange(mut input: Transfer, roots: rustls::RootCertStore) -> Result<Value, SyncError> {
    let req = &input.storage;
    let push = match req.action.as_str() {
        "push" => true,
        "pull" => false,
        _ => return Err(SyncError::InvalidState),
    };
    let keys = &mut input.selection;
    if keys.is_empty() || keys.len() > KEYS.len() || keys.iter().any(|k| !KEYS.contains(&k.as_str()))
        || input.local.len() > 512 || !revision(&input.context)
        || input.expect_revision.as_deref().is_some_and(|v| !revision(v))
    {
        return Err(SyncError::InvalidState);
    }
    keys.sort_unstable();
    if keys.windows(2).any(|pair| pair[0] == pair[1]) { return Err(SyncError::InvalidState); }
    let local = parse_settings(input.local.as_bytes()).map_err(|_| SyncError::InvalidState)?;
    let fields = local.as_object().ok_or(SyncError::InvalidState)?;
    if fields.keys().any(|key| !keys.contains(key)) || (push && fields.len() != keys.len()) {
        return Err(SyncError::InvalidState);
    }
    let (remote, _) = storage(req, roots)?;
    let (prior, tag, fingerprint) = match remote.get()? {
        None if push => (json!({}), None, None),
        None => return Err(SyncError::NotFound),
        Some((sealed, tag)) => {
            if sealed.len() > MAX_BYTES + cn_sync::MIN_VAULT_LEN { return Err(SyncError::InvalidVault); }
            let fingerprint = verify_vault_envelope(&sealed)?;
            let clear = Zeroizing::new(cn_sync::decrypt(&sealed, req.password.as_bytes())?);
            let full = Preferences::decode(&clear).map_err(|_| SyncError::InvalidVault)?;
            let subset = Preferences::select(full.values(), keys).map_err(|_| SyncError::InvalidState)?;
            if push && full != subset { return Err(SyncError::Conflict); }
            (subset.values().clone(), Some(tag), Some(fingerprint))
        }
    };
    let (before, selected) = if push { (prior, local) } else { (local, prior) };
    let changed = before != selected;
    let binding = json!([req.action, req.provider, req.endpoint, req.username, req.region, req.bucket,
        req.key, req.path_style, input.context, keys, before, selected, fingerprint]);
    let version = tag.as_ref().map(|t| t.as_bytes()).unwrap_or_default();
    let token = settings_revision("native-preferences-v1", version, &binding);
    let Some(expected) = input.expect_revision else {
        return Ok(json!({"status":"preview", "revision":token, "before":before,
            "selected":selected, "changed":changed, "applied":false}));
    };
    if expected != token { return Err(SyncError::Conflict); }
    let status = if !changed {
        "unchanged"
    } else if push {
        let snapshot = Preferences::select(&selected, keys).map_err(|_| SyncError::InvalidState)?;
        let clear = Zeroizing::new(snapshot.encode().map_err(|_| SyncError::InvalidState)?);
        let sealed = cn_sync::encrypt(&clear, req.password.as_bytes())?;
        let written = put_reviewed(&*remote, &sealed, tag)?;
        match remote.get()? {
            Some((bytes, tag)) if bytes == sealed && tag == written => "pushed",
            _ => return Err(SyncError::Conflict),
        }
    } else {
        "pulled"
    };
    Ok(json!({"status":status, "selected":selected, "applied":false}))
}

fn reply(bytes: &[u8], roots: rustls::RootCertStore) -> Option<Value> {
    let input = serde_json::from_slice(bytes).ok()?;
    Some(match exchange(input, roots) {
        Ok(result) => result,
        Err(SyncError::Unauthorized) => json!({"error":"unauthorized sync request", "code":"access_denied"}),
        Err(SyncError::Conflict) => json!({"status":"conflict"}),
        Err(error) => json!({"error":error.to_string()}),
    })
}

/// # Safety
/// `request` must be readable for `request_len` bytes for the entire blocking
/// call. The caller must erase credentials and free the result with cn_json_free.
#[no_mangle]
pub unsafe extern "C" fn cn_preferences_sync_json(request: *const u8, request_len: usize) -> *mut c_char {
    json_result(|| {
        if request.is_null() || !(1..=65536).contains(&request_len) { return None; }
        let Ok(_lock) = ACTIVE.try_lock() else { return Some(json!({"error":"busy"})); };
        reply(unsafe { slice::from_raw_parts(request, request_len) }, webpki_roots())
    })
}

#[cfg(test)]
mod tests;
