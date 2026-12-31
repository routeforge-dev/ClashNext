import fs from '@ohos.file.fs';
import systemDateTime from '@ohos.systemDateTime';
import taskpool from '@ohos.taskpool';
import { certificateCurrent } from './LocalCertificate';
import util from '@ohos.util';
import core from 'libclashnext.so';
import { decodeText, encodeText, moduleProfile, readProfile, replaceFile, revisionOf } from './Profile';
import { SyncFiles, syncStatus } from './SyncSlot';
import { reviewRewrites } from './SourceEdit';

@Concurrent
export function certificateWorker(filesDir: string, request: string, opened: number): string {
  // Module-private storage, not distributedFilesDir. No BackupExtensionAbility is registered.
  if (!fs.lstatSync(filesDir).isDirectory()) throw new Error('directory');
  if (request !== '{"op":"status"}' && (taskpool.Task.isCanceled() ||
    !certificateCurrent(opened, systemDateTime.getUptime(systemDateTime.TimeType.STARTUP)))) {
    return '{"status":"expired"}';
  }
  return core.manageCa(filesDir + '/local-certificate', encodeText(request));
}

@Concurrent
export function remoteModuleWorker(dir: string, path: string, importScope: string, sourceRevision: string,
  request: string, expected: string): string {
  const profile = moduleProfile(path, importScope, sourceRevision);
  if (!fs.lstatSync(dir).isDirectory()) throw new Error('directory');
  const bytes = encodeText(request);
  try {
    return core.moduleRemote(dir, profile, bytes, expected);
  } finally {
    new Uint8Array(bytes).fill(0);
  }
}

@Concurrent
export function rewriteWorker(dir: string, path: string, importScope: string, sourceRevision: string,
  revision: string, test: boolean, input: string): string {
  const profile = moduleProfile(path, importScope, sourceRevision);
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

export class PrivateSyncFiles implements SyncFiles {
  exists(path: string): boolean { return fs.accessSync(path); }

  directory(path: string): void {
    if (!fs.lstatSync(path).isDirectory()) throw new Error('invalid directory');
  }

  create(path: string): void { fs.mkdirSync(path); }

  discard(path: string): void {
    // Only generated private directories, never a slot root or an imported path.
    try { fs.rmdirSync(path); } catch { /* Cleanup cannot undo a published generation. */ }
  }

  replace(path: string, data: ArrayBuffer | string): void { replaceFile(path, data); }

  read(path: string, limit: number): ArrayBuffer {
    if (!fs.lstatSync(path).isFile()) throw new Error('invalid copy');
    return readProfile(path, limit);
  }

  text(data: ArrayBuffer): string { return decodeText(data); }
  digest(data: ArrayBuffer): string { return revisionOf(data); }
  unique(): string { return util.generateRandomUUID(); }

  locked(root: string, write: () => void): void {
    if (!fs.accessSync(root)) fs.mkdirSync(root);
    this.directory(root);
    const lock = fs.openSync(root + '/sync.lock', fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE);
    try {
      lock.tryLock(true);
      write();
    } finally {
      fs.closeSync(lock);
    }
  }
}

@Concurrent
export function syncWorker(dir: string, request: ArrayBuffer): string {
  try {
    if (!fs.lstatSync(dir).isDirectory()) return 'failed';
    return syncStatus(core.syncProfile(dir, request));
  } catch {
    return 'failed';
  } finally {
    new Uint8Array(request).fill(0);
  }
}
