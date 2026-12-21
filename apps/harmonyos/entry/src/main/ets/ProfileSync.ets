import fs from '@ohos.file.fs';
import util from '@ohos.util';
import core from 'libclashnext.so';
import { encodeText, readImport, readProfile, revisionOf } from './Profile';
import { reviewRewrites } from './SourceEdit';

// Reopen the saved source here: transferring the UI session's ArrayBuffer would detach it.
@Concurrent
export function rewriteWorker(dir: string, path: string, importScope: string, sourceRevision: string,
  revision: string, test: boolean, input: string): string {
  let profile: ArrayBuffer;
  if (importScope) {
    const imported = readImport(path);
    if (imported.scope !== importScope) throw new Error('stale import');
    profile = imported.data;
  } else {
    if (!fs.lstatSync(path).isFile()) throw new Error('invalid copy');
    profile = readProfile(path);
  }
  if (revisionOf(profile) !== sourceRevision) throw new Error('stale source');
  return reviewRewrites(test ? input : null, revision, (request: ArrayBuffer, expected: string): string => {
    return core.moduleLibrary(dir, profile, request, expected);
  }, encodeText);
}

export interface SyncRequest {
  action: string;
  provider: string;
  endpoint: string;
  username: string;
  secret: string;
  password: string;
  region: string;
  bucket: string;
  key: string;
  path_style: boolean;
}

interface SyncResult {
  status?: string;
  error?: string;
}

@Concurrent
export function syncWorker(dir: string, request: string): string {
  const req = JSON.parse(request) as SyncRequest;
  if (!fs.accessSync(dir)) fs.mkdirSync(dir);
  if (!fs.lstatSync(dir).isDirectory()) return 'failed';
  // Pull may replace a local-only edit. Refuse that case before calling it.
  const actions: string[] = req.action === 'pull' ? ['status', 'pull'] : [req.action];
  let status = 'failed';
  for (const action of actions) {
    req.action = action;
    const bytes = new util.TextEncoder().encodeInto(JSON.stringify(req));
    try {
      const reply = JSON.parse(core.syncProfile(dir, bytes.buffer)) as SyncResult;
      if (reply.error) return reply.error === 'busy' ? 'busy' : 'failed';
      status = reply.status ?? 'failed';
      if (status !== 'remote_changed' && status !== 'unchanged') break;
    } finally {
      bytes.fill(0);
    }
  }
  return status;
}
