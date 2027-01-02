import fs from '@ohos.file.fs';
import systemDateTime from '@ohos.systemDateTime';
import taskpool from '@ohos.taskpool';
import { certificateCurrent } from './LocalCertificate';
import { CaptureLease, verifyCaptureLease } from './TunCapture';
import util from '@ohos.util';
import core from 'libclashnext.so';
import { decodeText, encodeText, hashText, moduleProfile, readBoundedFile, readPrivateText, readProfile, replaceFile, revisionOf } from './Profile';
import { SyncFiles, syncStatus } from './SyncSlot';
import { reviewRewrites } from './SourceEdit';
import { NodeInput, NodeReply, RECIPE_LIMIT, recipeFilename } from './NodeLists';
import { documentReply, DocumentReply, documentRequest } from './ReviewedDocuments';

// Recipe names never address picker, subscription or distributed storage.
@Concurrent
export function nodeRecipeWorker(dir: string, name: string, document: string): string {
  const filename = recipeFilename(name);
  if (!fs.lstatSync(dir).isDirectory() || taskpool.Task.isCanceled()) throw new Error('invalid directory');
  if (!document) {
    const path = dir + '/' + filename;
    if (!fs.lstatSync(path).isFile()) throw new Error('invalid recipe');
    const data = readProfile(path, RECIPE_LIMIT);
    try {
      return decodeText(data);
    } finally {
      new Uint8Array(data).fill(0);
    }
  }
  const data = encodeText(document);
  try {
    if (data.byteLength > RECIPE_LIMIT) throw new Error('invalid size');
    const folder = fs.openSync(dir, fs.OpenMode.READ_ONLY);
    try {
      if (taskpool.Task.isCanceled()) throw new Error('cancelled');
      core.publishNodes(folder.fd, filename, data);
      return '';
    } finally {
      fs.closeSync(folder);
    }
  } finally {
    new Uint8Array(data).fill(0);
  }
}

@Concurrent
export function readNodesWorker(uri: string, limit: number): NodeInput {
  return readPrivateText(uri, limit);
}

@Concurrent
export function reviewedDocumentWorker(uri: string, artifact: boolean, from: string, to: string,
  expected: string): DocumentReply {
  const source = readPrivateText(uri, (artifact ? 16 : 8) * 1024 * 1024);
  const bytes = encodeText(documentRequest(source.text, artifact, from, to));
  try {
    if (taskpool.Task.isCanceled()) throw new Error('cancelled');
    const raw = artifact ? core.subArtifact(bytes, expected) : core.profileConversion(bytes, expected);
    return documentReply(raw, artifact ? source.text : '');
  } finally {
    new Uint8Array(bytes).fill(0);
  }
}

@Concurrent
export function nodeListWorker(request: string, expected: string): NodeReply {
  const bytes = encodeText(request);
  try {
    return JSON.parse(core.nodeList(bytes, expected)) as NodeReply;
  } finally {
    new Uint8Array(bytes).fill(0);
  }
}

@Concurrent
export function dnsLabWorker(fakeIp: boolean, capture: boolean): string {
  if (taskpool.Task.isCanceled()) throw new Error('cancelled');
  return core.dnsLab(fakeIp, capture);
}

@Concurrent
export function tunCaptureWorker(cache: string, session: string, request: string, issued: number): string {
  const age = systemDateTime.getUptime(systemDateTime.TimeType.STARTUP) - issued;
  if (taskpool.Task.isCanceled() || age < 0 || age > 3000) throw new Error('expired');
  const data = encodeText(request);
  try {
    return core.tunCapture(cache, session, data);
  } finally {
    new Uint8Array(data).fill(0);
  }
}

@Concurrent
export function networkWorker(cache: string, session: string, request: string, issued: number): string {
  const age = systemDateTime.getUptime(systemDateTime.TimeType.STARTUP) - issued;
  if (taskpool.Task.isCanceled() || age < 0 || age > 3000) throw new Error('expired');
  const data = encodeText(request);
  try {
    return core.tunNetwork(cache, session, data);
  } finally {
    new Uint8Array(data).fill(0);
  }
}

@Concurrent
export function measurementWorker(cache: string, session: string, request: string, issued: number, expires: number): string {
  const now = systemDateTime.getUptime(systemDateTime.TimeType.STARTUP);
  if (taskpool.Task.isCanceled() || now < issued || now - issued > 3000 || now >= expires) throw new Error('expired');
  const data = encodeText(request);
  try {
    return core.tunMeasurements(cache, session, data);
  } finally {
    new Uint8Array(data).fill(0);
  }
}

// The same exclusive directory-relative publication works for text and binary documents.
@Concurrent
export function writeNewFileWorker(uri: string, name: string, document: string | ArrayBuffer, size: number,
  expires: number = 0, cache: string = '', lease?: CaptureLease): void {
  const bytes = typeof document === 'string' ? encodeText(document) : document;
  try {
    if (!uri.startsWith('file://') || bytes.byteLength !== size || taskpool.Task.isCanceled()) throw new Error('invalid document');
    const directory = fs.openSync(uri, fs.OpenMode.READ_ONLY);
    try {
      if (lease) verifyCaptureLease(core.tunCapture(cache, lease.session, encodeText('{"op":"status"}')), lease);
      if (expires && systemDateTime.getUptime(systemDateTime.TimeType.STARTUP) >= expires) throw new Error('expired');
      if (taskpool.Task.isCanceled()) throw new Error('cancelled');
      core.publishNodes(directory.fd, name, bytes);
    } finally {
      fs.closeSync(directory);
    }
  } finally {
    new Uint8Array(bytes).fill(0);
  }
}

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
export function remoteModuleWorker(dir: string, path: string | ArrayBuffer, importScope: string, sourceRevision: string,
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
export function rewriteWorker(dir: string, path: string | ArrayBuffer, importScope: string, sourceRevision: string,
  revision: string, test: boolean, input: string): string {
  const profile = moduleProfile(path, importScope, sourceRevision);
  return reviewRewrites(test ? input : null, revision, (request: ArrayBuffer, expected: string): string => {
    return core.moduleLibrary(dir, profile, request, expected);
  }, encodeText);
}

@Concurrent
export function backupWorker(restore: boolean, data: ArrayBuffer, key: ArrayBuffer, selection?: ArrayBuffer): ArrayBuffer {
  try {
    if (selection !== undefined) return core.preferencesBackup(restore, data, selection, key);
    return core.profileBackup(restore, data, key);
  } finally {
    new Uint8Array(key).fill(0);
    if (!restore) new Uint8Array(data).fill(0);
  }
}

// Only system picker URIs reach these workers. No path is derived from them.
@Concurrent
export function readBackupWorker(uri: string): ArrayBuffer {
  if (!uri.startsWith('file://')) throw new Error('invalid document');
  const vault = readProfile(uri, 8 * 1024 * 1024 + 61);
  if (vault.byteLength <= 61) throw new Error('invalid document');
  return vault;
}

export interface PreferenceFile {
  vault: ArrayBuffer;
  identity: string;
}

@Concurrent
export function readPreferenceWorker(uri: string): PreferenceFile {
  if (!uri.startsWith('file://')) throw new Error('invalid document');
  const file = fs.openSync(uri, fs.OpenMode.READ_ONLY);
  try {
    const stat = fs.statSync(file.fd);
    if (!stat.isFile() || stat.size <= 61) throw new Error('invalid preference file');
    const vault = readBoundedFile(file.fd, stat.size, 65620);
    // Bind the bytes and the provider's file identity from the same open handle.
    return { vault: vault, identity: `${hashText(uri)}:${core.documentIdentity(file.fd)}:${revisionOf(vault)}` };
  } finally {
    fs.closeSync(file);
  }
}

@Concurrent
export function writeBackupWorker(uri: string, vault: ArrayBuffer): string {
  if (!uri.startsWith('file://') || vault.byteLength <= 61 || vault.byteLength > 8 * 1024 * 1024 + 61) {
    throw new Error('invalid document');
  }
  // Do not open with TRUNC: the provider may have returned a pre-existing file.
  const file = fs.openSync(uri, fs.OpenMode.READ_WRITE | fs.OpenMode.APPEND);
  try {
    file.tryLock(true);
    const stat = fs.statSync(file.fd);
    if (!stat.isFile() || stat.size !== 0 || fs.writeSync(file.fd, vault) !== vault.byteLength) throw new Error('not empty');
    fs.fsyncSync(file.fd);
    if (fs.statSync(file.fd).size !== vault.byteLength) throw new Error('write not confirmed');
  } finally {
    fs.closeSync(file);
  }
  return revisionOf(readProfile(uri, 8 * 1024 * 1024 + 61));
}

@Concurrent
export function preferenceSyncWorker(request: ArrayBuffer): string {
  try {
    return core.syncPreferences(request);
  } finally {
    new Uint8Array(request).fill(0);
  }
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
