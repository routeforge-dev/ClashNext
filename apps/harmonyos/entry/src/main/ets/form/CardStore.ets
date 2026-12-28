import fs from '@ohos.file.fs';
import { formBindingData, formProvider } from '@kit.FormKit';
import { cardDisplay, CardFrame } from '../ConnectionState';

export const FRAME: string = '/connection-card.json';
const DIR: string = '/connection-forms';
const ID: RegExp = new RegExp('^[0-9]{1,20}$');

// One empty marker file per placed card, so the VPN extension knows which ids to push to.
export function subscribe(filesDir: string, id: string): void {
  if (!ID.test(id)) return;
  const dir = filesDir + DIR;
  try {
    if (!fs.accessSync(dir)) fs.mkdirSync(dir);
    const f = fs.openSync(dir + '/' + id, fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY);
    fs.closeSync(f);
  } catch (_) {
    // The next provider update can restore the subscription.
  }
}

export function unsubscribe(filesDir: string, id: string): void {
  if (!ID.test(id)) return;
  try {
    fs.unlinkSync(filesDir + DIR + '/' + id);
  } catch (_) {
    // Removing an already absent marker is harmless.
  }
}

export function readCard(cacheDir: string, wide?: boolean, request?: string): formBindingData.FormBindingData {
  const path = cacheDir + FRAME;
  let saved: CardFrame | null = null;
  let readFailed = false;
  try {
    if (fs.accessSync(path)) saved = JSON.parse(fs.readTextSync(path)) as CardFrame;
  } catch (_) {
    readFailed = true;
  }
  const display = cardDisplay(saved, Date.now(), readFailed, request);
  if (wide !== undefined) display.wide = wide;
  return formBindingData.createFormBindingData(JSON.stringify(display));
}

async function deliver(id: string, data: formBindingData.FormBindingData): Promise<void> {
  try {
    await formProvider.updateForm(id, data);
  } catch (_) {
    // The host can throttle updates. Only onRemoveForm unsubscribes.
  }
}

export async function updateOne(cacheDir: string, id: string, request?: string): Promise<void> {
  if (ID.test(id)) await deliver(id, readCard(cacheDir, undefined, request));
}

let pushing: boolean = false;
let pendingFailure: boolean | undefined;

export async function updateAll(filesDir: string, cacheDir: string, failed: boolean): Promise<void> {
  pendingFailure = failed;
  if (pushing) return;
  pushing = true;
  try {
    // Coalesce overlapping pushes. Each batch uses one read and one expiry for
    // both sizes. A failed replace must not re-publish a previous live frame.
    while (pendingFailure !== undefined) {
      const unavailable = pendingFailure;
      pendingFailure = undefined;
      const ids = fs.listFileSync(filesDir + DIR).filter((id: string): boolean => ID.test(id));
      if (ids.length === 0) continue;
      const data = unavailable ? formBindingData.createFormBindingData(JSON.stringify(cardDisplay(null, Date.now(), true))) :
        readCard(cacheDir);
      await Promise.all(ids.map((id: string): Promise<void> => deliver(id, data)));
    }
  } catch (_) {
    // A device without cards has no registry directory.
  } finally {
    pushing = false;
  }
}
