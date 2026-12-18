import util from '@ohos.util';
import fs from '@ohos.file.fs';
import Want from '@ohos.app.ability.Want';
import cryptoFramework from '@ohos.security.cryptoFramework';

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

export function reviewedWant(runtime: ArrayBuffer, routing: string): Want {
  return { bundleName: BUNDLE, abilityName: 'ClashNextVpn',
    parameters: { runtimeRevision: revisionOf(runtime), routingMode: routing } };
}

export function readProfile(path: string, limit: number = MAX_BYTES): ArrayBuffer {
  const file = fs.openSync(path, fs.OpenMode.READ_ONLY);
  try {
    const size = fs.statSync(file.fd).size;
    if (size < 1 || size > limit) {
      throw new Error('Private file size out of bounds.');
    }
    const data = new ArrayBuffer(size);
    if (fs.readSync(file.fd, data) !== size || fs.readSync(file.fd, new ArrayBuffer(1)) !== 0) {
      throw new Error('Profile changed during import.');
    }
    return data;
  } finally {
    fs.closeSync(file);
  }
}

// Both abilities use the entry module's sandbox. Rename publishes a complete file.
export function replaceFile(path: string, data: ArrayBuffer | string): void {
  const temp = path + '.tmp';
  try {
    const file = fs.openSync(temp, fs.OpenMode.CREATE | fs.OpenMode.TRUNC | fs.OpenMode.WRITE_ONLY);
    try {
      const bytes = typeof data === 'string' ? new util.TextEncoder().encodeInto(data).buffer : data;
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
