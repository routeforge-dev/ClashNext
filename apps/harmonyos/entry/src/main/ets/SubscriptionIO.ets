import { asset } from '@kit.AssetStoreKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { rcp } from '@kit.RemoteCommunicationKit';
import fs from '@ohos.file.fs';
import util from '@ohos.util';
import { checkedScope, sameBytes } from './SourceEdit';
import { decodeText, encodeText, PROFILE, readImport, readProfile, replaceFile, revisionOf } from './Profile';
import { SubscriptionBody, SubscriptionReview, SubscriptionStore } from './Subscriptions';

export class SubscriptionDownload {
  private session?: rcp.Session;

  cancel(): void {
    try { this.session?.cancel(); } catch { /* A completed request cannot be cancelled. */ }
  }

  async fetch(address: string): Promise<ArrayBuffer> {
    // One request per session, with neither a cookie repository nor supplied cookies.
    const session = rcp.createSession({ requestConfiguration: {
      transfer: { autoRedirect: false, timeout: { connectMs: 10000, transferMs: 30000 } },
      tracing: { verbose: false }
    } });
    this.session = session;
    const body = new SubscriptionBody();
    try {
      const response = await session.get(address, (chunk: ArrayBuffer): void => {
        if (!body.append(chunk) && this.session === session) this.cancel();
      });
      return body.finish(response.statusCode);
    } finally {
      this.session = undefined;
      session.close();
    }
  }
}

function lookup(scope: string): asset.AssetMap {
  const query: asset.AssetMap = new Map();
  query.set(asset.Tag.ALIAS, new Uint8Array(encodeText('subscription:' + checkedScope(scope))));
  return query;
}

export class PrivateSubscriptions implements SubscriptionStore {
  private files: string;
  private cache: string;
  private path: string;

  constructor(files: string, cache: string) {
    this.files = files;
    this.cache = cache;
    this.path = files + '/subscriptions.json';
  }

  remember(scope: string, address: string): boolean {
    const query = lookup(scope);
    const bytes = new Uint8Array(encodeText(address));
    query.set(asset.Tag.SECRET, bytes);
    query.set(asset.Tag.ACCESSIBILITY, asset.Accessibility.DEVICE_UNLOCKED);
    query.set(asset.Tag.SYNC_TYPE, asset.SyncType.NEVER);
    try {
      asset.addSync(query);
      return true;
    } catch {
      return false;
    } finally {
      bytes.fill(0);
    }
  }

  address(scope: string): string {
    const query = lookup(scope);
    query.set(asset.Tag.RETURN_TYPE, asset.ReturnType.ALL);
    const bytes = asset.querySync(query)[0].get(asset.Tag.SECRET) as Uint8Array;
    try {
      return util.TextDecoder.create('utf-8', { fatal: true, ignoreBOM: true }).decodeToString(bytes);
    } finally { bytes.fill(0); }
  }

  forget(scope: string): void {
    try { asset.removeSync(lookup(scope)); } catch (error) {
      if ((error as BusinessError).code !== asset.ErrorCode.NOT_FOUND) throw new Error('vault');
    }
  }

  index(): string {
    if (!fs.accessSync(this.path)) return '[]';
    if (!fs.lstatSync(this.path).isFile()) throw new Error('index');
    return decodeText(readProfile(this.path, 65536));
  }

  private version(scope: string, revision: string): string {
    return this.files + '/subscription-' + checkedScope(scope) + '-' + checkedScope(revision) + '.yaml';
  }

  digest(bytes: ArrayBuffer): string { return revisionOf(bytes); }

  read(scope: string, revision: string): ArrayBuffer {
    const path = this.version(scope, revision);
    if (!fs.lstatSync(path).isFile()) throw new Error('version');
    return readProfile(path);
  }

  discard(scope: string, revision: string): void {
    const path = this.version(scope, revision);
    try { if (fs.accessSync(path)) fs.unlinkSync(path); } catch { /* Never undo a published import during cleanup. */ }
  }

  save(expected: string, next: string, review?: SubscriptionReview): void {
    const lock = fs.openSync(this.files + '/subscriptions.lock', fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE);
    try {
      lock.tryLock(true);
      if (this.index() !== expected) throw new Error('conflict');
      if (!review) {
        if (next !== expected) replaceFile(this.path, next);
        return;
      }
      const target = this.version(review.scope, review.revision);
      const created = !fs.accessSync(target);
      const staging = this.cache + '/import-' + util.generateRandomUUID();
      let indexed = false;
      try {
        if (created || review.candidate) replaceFile(target, review.data);
        if (!sameBytes(this.read(review.scope, review.revision), review.data)) throw new Error('version');
        replaceFile(staging, review.data, review.scope);
        const checked = readImport(staging);
        if (checked.scope !== review.scope || !sameBytes(checked.data, review.data)) throw new Error('readback');
        if (next !== expected) {
          replaceFile(this.path, next);
          indexed = true;
        }
        // This is the same scoped import used by the document picker. Publish it last.
        fs.renameSync(staging, this.cache + PROFILE);
      } catch {
        if (indexed) replaceFile(this.path, expected);
        if (created) this.discard(review.scope, review.revision);
        if (fs.accessSync(staging)) fs.unlinkSync(staging);
        throw new Error('import');
      }
    } finally {
      fs.closeSync(lock);
    }
  }
}
