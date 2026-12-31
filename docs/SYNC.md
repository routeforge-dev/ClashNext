# User-owned profile backups

`cn sync` stores one client-encrypted `CNS1` snapshot in an object you choose.
There is no ClashNext-hosted service. WebDAV and S3 sync runs on request,
not in the background. These examples use the CLI. iCloud Drive, OneDrive and Google Drive are
host-side document providers and are not implemented in the core.

## Standalone profile documents

Use `cn sync file push --profile work.yaml --target copy.cns` to create a new
portable backup. Use `cn sync file pull --target copy.cns --profile restored.yaml`
to authenticate and validate it before writing a new **plaintext** profile.
Choose a private directory. Both commands use `CN_SYNC_PASSWORD`, enforce the
native 8 MiB profile limit, and reject non-portable YAML. They never replace an
existing file, save a checkpoint or activate the profile. The result includes
`profile_sha256` and `vault_sha256` for the bytes transferred. On push, pass
`--expected` with the reviewed profile SHA-256 to reject an external edit.
The generic binary vault commands `cn sync push` and `cn sync pull` do not
validate profile content.

On iOS and macOS, review a downloaded profile in **配置同步 → WebDAV / S3**. **核对并采用** reads the same destination again and compares its strong version and authenticated profile to what you reviewed. If the read fails or the object changes, pull again to review a fresh copy. The current session and saved baseline stay unchanged. **确认离线撤销** restores the previous session without contacting storage or rolling back the baseline. Closing the panel or sending the app to the background clears the credentials.

On Apple devices enter the destination before the account. Use **Next** to advance through the fields; **Done** dismisses the keyboard without contacting storage. The encryption password is limited to 1024 UTF-8 bytes. Changing the endpoint, S3 region, bucket, key or addressing style clears the account and both passwords. Returning to the account field keeps the account but clears both passwords before typing. A change to the account also requires fresh passwords, even when only the text encoding differs. The displayed destination includes any non-default port and a short identifier, not the full object path. Rule comparisons distinguish edits and reordering from unchanged rules, even when the counts match.

## Encrypted documents on iOS and macOS

In **配置同步**, leave **WebDAV / S3** closed. Disconnect first and finish any
pending edits. Use a portable Clash YAML profile (up to 8 MiB in the Apple
app), not the teaching sample or a rendered module. Comments are included.

- **新建加密备份…** opens the system folder picker. Choose a writable folder
  on your device or in iCloud Drive, check the generated `.cns` name, then
  enter and repeat an independent password. Only ciphertext is written.
  A matching name is never replaced. The provider must support exclusive
  file publication. A successful local save does not confirm cloud upload.
- **从加密文件恢复…** opens the file picker. Choose a `.cns` document and enter
  its password. Compare the YAML and effective routing mode before accepting.
  The app reads the same file again and rejects a changed, missing or replaced
  document, even a byte-for-byte copy. Reopen it to review again.
- Restore replaces only the offline session. It does not edit the original,
  start a listener or tunnel, or change any WebDAV/S3 baseline. With an existing
  profile you can review and undo the replacement once without the document.
  To keep the restored profile across launches, explicitly save a managed copy
  on this device. That copy is plaintext, not an encrypted backup.

The system handles provider sign-in. No folder permission or password is saved
for a later transfer. Keep a recovery copy of the password outside the document.

## Set up

Inject `CN_SYNC_PASSWORD` from a password manager into the process environment
on each device. Use a separate, strong vault password and keep a recovery copy
offline. There is no password reset. Never put credentials in a URL, profile,
command argument, object name or shell history. The `webdav` and `s3` subcommands
read passwords and access keys from the environment. The separate `cn sync push`,
`pull` and `serve` commands work with raw vaults. They do not implement the
profile checks, sidecar or conflict workflow below.

WebDAV also reads `CN_WEBDAV_PASSWORD` for Basic authentication. Supply the
HTTPS **file** URL. On first upload a depth-zero PROPFIND checks its immediate
parent and MKCOL creates it if missing. Higher collections must already exist.

```sh
cn sync webdav push --profile work.yaml --username alice \
  --target https://dav.example.org/files/alice/backups/work.cns
cn sync webdav pull --profile laptop.yaml --username alice \
  --target https://dav.example.org/files/alice/backups/work.cns
```

S3 reads `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` for SigV4, without
an AWS SDK or session tokens. Use an existing bucket and an unescaped key.
Grant read/write access and permission to distinguish missing keys (404)
from denied access (403). The default is virtual-hosted regional AWS S3.
For compatible storage specify a bare origin and optionally `--path-style`.

```sh
cn sync s3 push --profile work.yaml --region us-east-1 \
  --bucket my-backups --key profiles/work.cns
cn sync s3 status --profile work.yaml --region us-east-1 \
  --endpoint https://storage.example.org --path-style \
  --bucket my-backups --key profiles/work.cns
```

Use the **same target options** for `push`, `pull` and `status` on a given
profile. Both providers use WebPKI roots and support an additional private CA
with `--tls-ca-cert ca.der`. Redirects are not followed. S3 also accepts HTTP
on a literal loopback IP for local testing only. The server must issue one
nonempty strong ETag per revision and atomically enforce conditional PUT.
S3 signs the write condition along with the payload. A network I/O error is
retried once with the same ciphertext and condition. If the first PUT succeeded
but its reply was lost, an exact read-back of that ciphertext with a new strong
ETag can confirm the write. When WebDAV accepts a PUT without a usable tag and
its immediate read-back returns a weak tag, the client waits one second and
reads once more. It still requires the exact uploaded ciphertext and a strong
revision. After an unresolved error, check `status` before
retrying: lack of a reply does not mean the server left the object untouched.

## Selected preferences

On iOS and macOS disconnect first and open **配置同步 → 选择偏好**.
No items are preselected. **导出偏好** writes a new encrypted file in the
chosen folder. Only explicitly saved values can be exported. To restore,
select the keys to take from the file, choose **导入偏好**, then review the
old and proposed values. **确认导入** checks the encrypted bytes again and
saves the selected overrides for the next connection. **撤销导入** reviews
the previous values without reopening the backup, while the same session
and settings revision are still available. Profile and preference documents
are separate even though both use the `.cns` extension.

To use storage instead, select the keys and choose **通过 WebDAV / S3 同步偏好**.
Enter a separate object and its credentials, then **推送偏好** or **拉取偏好**.
Check the service, object identifier and each change. The approval expires
after two minutes or on leaving the foreground. A push only changes the remote
object. An import preserves a temporary routing mode for the next connection.
Return to the selection to undo locally, without a storage password.
The confirmation is tied to the local settings folder, not just its name or
contents. If the folder is moved or replaced, review the transfer again.
Replacing a selected backup file also requires a fresh review, even if the
replacement contains identical bytes. Offline undo requires the original
settings folder and saved version, but not the backup file or network account.
Undo removes a settings file created by the import and preserves a pre-existing
empty settings file.

Use a **separate** `.cns` file or WebDAV/S3 object for preferences. A normal
profile backup never includes them. Choose one or more explicitly saved keys:
`mode`, `ipv6` (node addresses), `dns.ipv6` (AAAA), `dns.enhanced-mode` or
`dns.x-clashnext-exclude-simple-hostnames`. `false` is a value. A missing local
key is inherited and cannot be pushed. Resolver addresses, hosts, listeners,
network interfaces, takeover permissions, credentials, group selections and
runtime profiles are not portable preferences.

```sh
cn sync preferences push --profile work.yaml --settings-file local.json \
  --select mode,dns.ipv6 --preview file --target prefs.cns
cn sync preferences pull --profile laptop.yaml --settings-file laptop.json \
  --select dns.ipv6 --preview file --target prefs.cns
```

For each command first inspect `before`, `selected` and `changed`, then repeat
it with `--expect-revision REVISION` **instead of** `--preview`, using that
preview's `revision`. Omitting confirmation cancels without changing the settings
or destination. The pull example imports only `dns.ipv6`; it keeps the laptop's
mode, unrelated overrides, global defaults and source. `saved` is an offline
save (`applied: false`), not a live switch. Use `cn profile get` with the same
profile and settings paths to check the result. To undo a pin use `cn profile
set` with the previous value, or `--inherit` if its previous source was global
or inherited. Review and confirm that edit separately.

Use the same `CN_SYNC_PASSWORD` mechanism as for profiles. Replace `file
--target prefs.cns` with `webdav --username alice --target
https://dav.example.org/backup/prefs.cns` or `s3 --region us-east-1 --bucket
my-backups --key prefs.cns` for network storage. Use the provider credentials
and TLS options above. Files are create-only; choose a new name for each push.
A network update requires the same key set and a fresh preview of the existing
object. A changed account, target, version, ciphertext, selection or local edit
invalidates confirmation. If the profile, local settings, global defaults or
backup folder is replaced, a drive changes, or a directory link points elsewhere, review again
with the new location even if the files look identical. Do not use the profile's
`.sync.json` checkpoint or `.bak` recovery file as a settings file.
Before reporting `pushed`, the client reads the
object back and checks both the encrypted bytes and the new strong ETag.
If the CLI reports that the snapshot was written but the local inputs changed
or became unavailable, the destination holds the version you reviewed. Check
the newer local edits, then preview again before sending another version.
A refused or interrupted write may also have reached the provider: preview again.
An identical snapshot is not uploaded twice. This manual exchange does not
update a profile checkpoint or store a plaintext copy
of the remote preferences.

On Windows, disconnect first. In **配置文件 → 选择偏好**, select the keys to
transfer, then choose **通过 WebDAV / S3 同步偏好**. Supply an independent
WebDAV URL or S3 key, not the one used for the profile. Check the destination
and each change before confirming. The client reads the encrypted object back
after a push. If access expires, re-enter the credentials and review again;
an identical object is not written twice. **撤销导入** restores the previous
selected values offline if local settings have not changed since the import.
Use **返回配置同步** for profile actions. Switching modes clears credentials.

## Data and conflicts

WebDAV and S3 store profiles and selected preferences in separate encrypted
objects. Profile uploads contain Clash YAML (up to 16 MiB with the CLI).
Native clients and standalone documents require a profile of at most 8 MiB.
The provider can observe the object name, size and access times.
Sync credentials are never injected into YAML. Profiles with inline passwords,
proxy UUIDs, authentication lists, tokens, cookies, private or pre-shared keys,
and URLs with credentials or queries are rejected, including on download.
This includes Snell PSKs, Tailscale auth keys, SSH private-key passphrases
and Hysteria 1 XPlus keys. Nodes with `interface-name` or `routing-mark` bind
to one device. Sync rejects the whole file rather than silently removing a
binding or creating a plaintext conflict copy of an unsafe remote profile.
Use a separate portable file. `tun.auto-detect-interface` does not name a device.
Use a credential-free profile: comments and arbitrary strings are not a secret
store and are included verbatim. The profile's local `work.yaml.sync.json`
sidecar holds provider, path, enabled flag, credential reference, strong ETag
and local SHA-256. Never replicate the sidecar between devices. A disabled or
mismatched sidecar stops sync. To switch destinations, archive it first.

- Start by pushing from one device, then pull to a missing file on the other.
  Creation uses `If-None-Match: *`; updates use `If-Match` with the saved ETag.
- `status` reports `unchanged`, `local_changed`, `remote_changed` or `conflict`.
  Push local changes; pull remote changes. Pull authenticates and parses the
  snapshot before replacing the file atomically. An explicit pull can discard
  local-only edits; the previous file is saved as `work.yaml.bak`.
- A GET without a usable revision (missing, weak, empty or duplicate ETag)
  stops sync before any PUT or local replacement. An access denial is not a
  missing object. A missing object with an existing baseline is not recreated
  automatically. Check the target and restore its version from storage, or
  deliberately archive the sidecar before starting a new backup.
- If the server reuses a saved ETag for different authenticated contents,
  even a pull stops with a conflict. A PUT that reports the old tag cannot
  advance the baseline. Fix the server's revision handling or move to a
  conforming provider before continuing.

## Recover access

An HTTP 401 or 403 means the provider denied access. Check the account and its
permissions for the object and, on WebDAV, the parent directory. Do not change
the independent backup password to fix a storage permission error. The CLI
reports `unauthorized sync request` without printing the server's reply. Linux,
iOS and macOS clear the rejected credentials instead of retrying with them.

A denial during the read after an upload does **not** mean the write failed.
Restore access, run `status` first and compare the versions. If the contents
already match, an explicit `push` confirms the latest strong revision without
writing again. Resolve a conflict before sending further changes.

## Resolve a conflict

If the local file changes during a successful upload, the remote already has
another version. Sync reports a conflict, keeps the new local edits and prior
baseline, and saves the uploaded snapshot as a local plaintext conflict copy.

If a second operation changes, creates or removes the local `.sync.json` baseline
during a remote read or write, a stale response cannot approve the new baseline.
Check the target and run `status` again before retrying, even if the profile bytes
are identical. This check does not replace serializing local edits and sync operations.

A stale push, two different files without a baseline, divergent edits or a
racing PUT leave the local file and sidecar untouched. Push and pull exit
nonzero. When the remote is available, versioned, authenticated and valid,
the CLI saves `work.remote-<etag>.yaml` beside the profile. CLI `status` also
saves a copy on conflict. Unsafe tags use their SHA-256. A different existing
copy is preserved; look for a numbered sibling such as `work.remote-v3-1.yaml`.

1. Set aside the local edits and compare them with the remote copy. Nothing
   is merged automatically. If only the remote changed, pull it directly.
2. For divergent edits, put the reviewed remote bytes at `work.yaml`, then
   `pull` with the original target options to establish the reviewed baseline.
   If the remote changed again, review the new copy before continuing.
3. Merge the saved edits into `work.yaml`, check `status` and `push`. The
   update is conditional on the revision you just pulled.

Backups and conflict files are **plaintext**. Protect the local directory,
serialize local edits and sync operations, and remove old copies securely.
Storage versioning is recommended; ETags do not prevent server rollback.

## Native clients

Opening a standalone file does not contact a server or require a storage
account. Sync never authorizes a VPN or starts a connection.

The `cn-sync` `http` feature is on by default, including in the `cn-ffi` Store
Edition. Run the [blocking sync calls](../crates/cn-ffi/include/cn_profile.h) on
a worker thread. Supply credentials for the operation, never through a profile.

- **Profiles:** `cn_profile_sync_json` uses a private staging directory. Its
  `status` action reports a conflict without saving a plaintext remote copy,
  unlike CLI `status`. Review the downloaded profile before adopting it.
- **Selected preferences:** `cn_preferences_sync_json` needs a separate object,
  not the profile directory. Omit `expect_revision` for a read-only preview.
  Confirm the reviewed revision before transfer. After a pull, recheck the local
  settings before applying just the selected overrides.
