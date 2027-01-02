import util from '@ohos.util';
import fs from '@ohos.file.fs';
import Want from '@ohos.app.ability.Want';
import cryptoFramework from '@ohos.security.cryptoFramework';
import { checkedScope, ImportedProfile, Selections, unpackImport, sameBytes } from './SourceEdit';
import { NodeInput } from './NodeLists';

export const BUNDLE: string = 'zone.routeforge.clashnext';
export const VPN_WANT: Want = { bundleName: BUNDLE, abilityName: 'ClashNextVpn' };
export const PROFILE = '/profile.yaml';
export const RUNTIME = '/vpn-runtime.yaml';
export const DNS_SETTINGS = '/dns-settings.json';
export const OBSERVATION = '/vpn-observation.txt';
const MAX_BYTES: number = 8 * 1024 * 1024;

export function revisionOf(data: ArrayBuffer): string {
  const md = cryptoFramework.createMd('SHA256');
  md.updateSync({ data: new Uint8Array(data) });
  let revision = '';
  for (const byte of md.digestSync().data) revision += byte.toString(16).padStart(2, '0');
  return revision;
}

export function encodeText(text: string): ArrayBuffer {
  return new util.TextEncoder().encodeInto(text).buffer;
}

export function decodeText(data: ArrayBuffer): string {
  const text = util.TextDecoder.create('utf-8', { fatal: true, ignoreBOM: true }).decodeToString(new Uint8Array(data));
  if (!sameBytes(data, encodeText(text))) throw new Error('encoding');
  return text;
}

export function hashText(text: string): string {
  return revisionOf(encodeText(text));
}

export function reviewedWant(runtime: ArrayBuffer, routing: string, mtu: number, saved: Selections,
  sourceRevision: string, launchId: string): Want {
  return { bundleName: BUNDLE, abilityName: 'ClashNextVpn',
    parameters: { runtimeRevision: revisionOf(runtime), routingMode: routing, mtu: mtu, launchId: launchId,
      selectionScope: saved.scope, sourceRevision: sourceRevision, selectionRevision: revisionOf(saved.launch()) } };
}

export function readImport(path: string): ImportedProfile {
  const imported = unpackImport(readProfile(path, MAX_BYTES + 65), hashText, decodeText);
  if (imported.data.byteLength > MAX_BYTES) throw new Error('invalid import');
  return imported;
}

// Reopen the exact saved revision for file-backed sessions. A temporary
// document can only be sent as a dedicated copy for this worker.
export function moduleProfile(path: string | ArrayBuffer, importScope: string, sourceRevision: string): ArrayBuffer {
  let profile: ArrayBuffer;
  if (typeof path !== 'string') {
    // An explicitly restored document has no plaintext path. This is a
    // transferred copy, never the UI's live ArrayBuffer.
    profile = path;
  } else if (importScope) {
    const imported = readImport(path);
    if (imported.scope !== importScope) throw new Error('stale import');
    profile = imported.data;
  } else {
    if (!fs.lstatSync(path).isFile()) throw new Error('invalid copy');
    profile = readProfile(path);
  }
  if (revisionOf(profile) !== sourceRevision) throw new Error('stale source');
  return profile;
}

export function readSelections(dir: string, scope: string): Selections {
  const path = dir + '/selections-' + checkedScope(scope) + '.json';
  if (!fs.accessSync(path)) return new Selections(scope, encodeText('{}'), decodeText);
  const stat = fs.lstatSync(path);
  if (!stat.isFile()) throw new Error('invalid selection file');
  return new Selections(scope, stat.size === 0 ? new ArrayBuffer(0) : readProfile(path), decodeText);
}

export function saveSelections(dir: string, original: Selections, next: Selections,
  current: () => boolean, published: () => void): Selections {
  // Lock a stable inode: the JSON inode is replaced on each commit.
  const lock = fs.openSync(dir + '/selections.lock', fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE);
  try {
    lock.tryLock(true);
    return original.save(next, current, (): Selections => readSelections(dir, original.scope),
      (bytes: ArrayBuffer): void => {
        replaceFile(dir + '/selections-' + checkedScope(original.scope) + '.json', bytes);
        published();
      });
  } finally {
    fs.closeSync(lock);
  }
}

export function readPrivateText(uri: string, limit: number): NodeInput {
  if (!uri.startsWith('file://')) throw new Error('invalid document');
  const file = fs.openSync(uri, fs.OpenMode.READ_ONLY);
  try {
    const stat = fs.statSync(file.fd);
    if (!stat.isFile()) throw new Error('invalid document');
    const data = readBoundedFile(file.fd, stat.size, limit);
    try {
      return { text: decodeText(data), bytes: data.byteLength };
    } finally {
      new Uint8Array(data).fill(0);
    }
  } finally {
    fs.closeSync(file);
  }
}

export function readProfile(path: string, limit: number = MAX_BYTES): ArrayBuffer {
  const file = fs.openSync(path, fs.OpenMode.READ_ONLY);
  try {
    return readBoundedFile(file.fd, fs.statSync(file.fd).size, limit);
  } finally {
    fs.closeSync(file);
  }
}

export function readBoundedFile(fd: number, size: number, limit: number): ArrayBuffer {
  if (size < 1 || size > limit) throw new Error('Private file size out of bounds.');
  const data = new ArrayBuffer(size);
  if (fs.readSync(fd, data) !== size || fs.readSync(fd, new ArrayBuffer(1)) !== 0) {
    throw new Error('Profile changed during import.');
  }
  return data;
}

// Both abilities use the entry module's sandbox. Rename publishes a complete file.
export function replaceFile(path: string, data: ArrayBuffer | string, importScope?: string): void {
  const temp = path + '.' + util.generateRandomUUID() + '.tmp';
  try {
    const file = fs.openSync(temp, fs.OpenMode.CREATE | fs.OpenMode.TRUNC | fs.OpenMode.WRITE_ONLY);
    try {
      if (importScope !== undefined && fs.writeSync(file.fd, encodeText('\0' + checkedScope(importScope))) !== 65) {
        throw new Error('Incomplete import header.');
      }
      const bytes = typeof data === 'string' ? encodeText(data) : data;
      if (fs.writeSync(file.fd, bytes) !== bytes.byteLength) {
        throw new Error('Incomplete private file write.');
      }
    } finally {
      fs.closeSync(file);
    }
    fs.renameSync(temp, path);
  } finally {
    if (fs.accessSync(temp)) {
      fs.unlinkSync(temp);
    }
  }
}
