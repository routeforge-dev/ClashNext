import fs from '@ohos.file.fs';
import { formBindingData, formProvider } from '@kit.FormKit';
import { fresh } from '../Live';

export const FRAME: string = '/connection-card.json';
export const EMPTY: string = '未采样';
const DIR: string = '/connection-forms';
const ID: RegExp = new RegExp('^[0-9]{1,20}$');

export class CardFrame {
  sampled: number = 0;
  phase: string = EMPTY;
  policy: string = EMPTY;
  up: string = EMPTY;
  down: string = EMPTY;
  stamp: string = '点此刷新';
}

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

function two(n: number): string {
  return n < 10 ? '0' + n : n.toString();
}

// Expired or missing frames render as "未采样", never as "disconnected".
export function readCard(cacheDir: string): formBindingData.FormBindingData {
  const data = new CardFrame();
  try {
    const saved = JSON.parse(fs.readTextSync(cacheDir + FRAME)) as CardFrame;
    if (Number.isSafeInteger(saved.sampled) && fresh(saved.sampled, Date.now()) &&
      typeof saved.phase === 'string' && typeof saved.policy === 'string' &&
      typeof saved.up === 'string' && typeof saved.down === 'string') {
      const date = new Date(saved.sampled);
      data.sampled = saved.sampled;
      data.stamp = two(date.getHours()) + ':' + two(date.getMinutes()) + ':' + two(date.getSeconds());
      data.phase = saved.phase;
      data.policy = saved.policy;
      data.up = saved.up;
      data.down = saved.down;
    }
  } catch (_) {
    // A missing cache is not evidence of disconnection.
  }
  return formBindingData.createFormBindingData(JSON.stringify(data));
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
