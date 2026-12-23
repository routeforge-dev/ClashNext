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

export function readCard(cacheDir: string): formBindingData.FormBindingData {
  const path = cacheDir + FRAME;
  let saved: CardFrame | null = null;
  let readFailed = false;
  try {
    if (fs.accessSync(path)) saved = JSON.parse(fs.readTextSync(path)) as CardFrame;
  } catch (_) {
    readFailed = true;
  }
  return formBindingData.createFormBindingData(JSON.stringify(cardDisplay(saved, Date.now(), readFailed)));
}

export async function updateOne(cacheDir: string, id: string): Promise<void> {
  if (!ID.test(id)) return;
  try {
    await formProvider.updateForm(id, readCard(cacheDir));
  } catch (_) {
    // The host can throttle updates. Only onRemoveForm unsubscribes.
  }
}

let pushing: boolean = false;
let pending: boolean = false;

export async function updateAll(filesDir: string, cacheDir: string): Promise<void> {
  if (pushing) {
    pending = true;
    return;
  }
  pushing = true;
  try {
    do {
      pending = false;
      const ids = fs.listFileSync(filesDir + DIR);
      await Promise.all(ids.map((id: string): Promise<void> => updateOne(cacheDir, id)));
    } while (pending);
  } catch (_) {
    // A device without cards has no registry directory.
  } finally {
    pushing = false;
  }
}
