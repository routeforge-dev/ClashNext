import fs from '@ohos.file.fs';
import util from '@ohos.util';
import core from 'libclashnext.so';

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
