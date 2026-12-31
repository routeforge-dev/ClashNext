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

## Set up

Inject `CN_SYNC_PASSWORD` from a password manager into the process environment
on each device. Use a separate, strong vault password and keep a recovery copy
offline. There is no password reset. Never put credentials in a URL, profile,
command argument, object name or shell history. The CLI takes no secret flags.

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
reports `unauthorized sync request` without printing the server's reply. Linux
clears the rejected credentials and does not offer a retry with them.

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

The `cn-sync` `http` feature gates the transport and profile API. Opening a
standalone file does not contact a server or require a storage account.
