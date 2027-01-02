// Only the running VPN can answer the same-UID request. Neither the revision
// nor the review is part of the heartbeat, preferences or UI state.
type Channel = (session: string, request: string) => Promise<string>;
interface Operation { op: string; revision: string }
interface Status {
  status: string;
  revision: string;
  kill_switch: boolean;
  kill_switch_tripped: boolean;
  health_probes: boolean;
  dns_enabled: boolean;
  dns_mode: string | null;
  sniff_enabled: boolean;
}

export function guardOperation(guard?: string): string {
  if (guard === 'blocked') return 'reset';
  if (guard === 'armed') return 'disarm';
  return guard === 'off' ? 'arm' : '';
}

export function guardAction(guard?: string): string {
  switch (guardOperation(guard)) {
    case 'arm': return '开启故障阻断';
    case 'disarm': return '关闭故障阻断';
    case 'reset': return '解除阻断并保留待命';
    default: return '';
  }
}

function guard(state: Status): string {
  return state.kill_switch_tripped ? 'blocked' : state.kill_switch ? 'armed' : 'off';
}

function decode(text: string): Status | null {
  const state = JSON.parse(text) as Status;
  if (state.status !== 'ok' || typeof state.revision !== 'string' ||
    !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(state.revision) ||
    typeof state.kill_switch !== 'boolean' || typeof state.kill_switch_tripped !== 'boolean' ||
    typeof state.health_probes !== 'boolean' || typeof state.sniff_enabled !== 'boolean' ||
    typeof state.dns_enabled !== 'boolean' || (state.dns_enabled ?
      state.dns_mode !== 'fake-ip' && state.dns_mode !== 'redir-host' : state.dns_mode !== null) ||
    (state.kill_switch_tripped && (!state.kill_switch || state.health_probes))) return null;
  return state;
}

function allowed(state: Status, op: string): boolean {
  if (op === 'start') return !state.health_probes && !state.kill_switch_tripped;
  if (op === 'stop') return state.health_probes;
  return op === guardOperation(guard(state));
}

function matches(before: Status, op: string, after: Status): boolean {
  const probes = op === 'start' || op === 'stop';
  return before.revision !== after.revision && !after.kill_switch_tripped &&
    after.kill_switch === (probes ? before.kill_switch : op !== 'disarm') &&
    after.health_probes === (probes ? op === 'start' : before.health_probes) &&
    after.dns_enabled === before.dns_enabled && after.dns_mode === before.dns_mode &&
    after.sniff_enabled === before.sniff_enabled;
}

// One object per user action. The status is read BEFORE the dialog, so even
// a change away and back during review cannot authorize a newer revision.
export class NetworkReview {
  readonly session: string;
  readonly op: string;
  private channel: Channel;
  private now: () => number;
  private issued: number;
  private before: Status | null = null;
  private closed: boolean = false;
  guard?: string;
  probes?: boolean;
  readStarted: number = 0;

  constructor(session: string, op: string, channel: Channel, now: () => number) {
    this.session = session;
    this.op = op;
    this.channel = channel;
    this.now = now;
    this.issued = now();
  }

  private async read(): Promise<Status | null> {
    try {
      this.readStarted = Date.now();
      const state = decode(await this.channel(this.session, '{"op":"status"}'));
      if (state) {
        this.guard = guard(state);
        this.probes = state.health_probes;
      }
      return state;
    } catch {
      return null;
    }
  }

  private current(): boolean {
    const age = this.now() - this.issued;
    return !this.closed && !!this.session && age >= 0 && age <= 30000;
  }

  async begin(): Promise<boolean> {
    if (!this.current() || this.before) return false;
    const state = await this.read();
    if (!state || !this.current() || this.before || !allowed(state, this.op)) return false;
    this.before = state;
    return true;
  }

  cancel(): void {
    this.closed = true;
    this.before = null;
  }

  async confirm(session: string): Promise<boolean> {
    const before = this.before;
    const valid = this.current() && session === this.session;
    this.cancel();
    this.guard = undefined;
    this.probes = undefined;
    if (!before || session !== this.session) return false;
    if (!valid) {
      await this.read();
      return false;
    }
    const request: Operation = { op: this.op, revision: before.revision };
    let reply: Status | null = null;
    try {
      reply = decode(await this.channel(session, JSON.stringify(request)));
    } catch {
      // The write may have reached the VPN. Refresh, never repeat the grant.
    }
    const after = await this.read();
    return !!reply && !!after && reply.revision === after.revision &&
      matches(before, this.op, reply) && matches(before, this.op, after);
  }
}
