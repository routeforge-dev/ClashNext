import VpnExtensionAbility from '@ohos.app.ability.VpnExtensionAbility';
import Want from '@ohos.app.ability.Want';
import vpnExtension from '@ohos.net.vpnExtension';
import core from 'libclashnext.so';
import { BUNDLE, encodeText, OBSERVATION, RUNTIME, readProfile, readSelections, replaceFile, revisionOf, VPN_WANT } from './Profile';
import { checkedSelection, checkedScope, verifiedLaunch } from './SourceEdit';
import { checkedMtu, checkedRouting, stagedVpnBlock } from './DnsSettings';
import { queryDns } from './DnsQuery';

import fs from '@ohos.file.fs';
import taskpool from '@ohos.taskpool';
import { historyNotice } from './DailyStats';
import { CardPublisher } from './form/CardPublisher';
import util from '@ohos.util';
import { COMMAND, Command, LIVE, Snapshot, TUN_V4, TUN_V6, describeRoute, project } from './Live';
import { fresh, releasePhase, VpnPublication } from './ConnectionState';
import { READ_CAPTURE, REQUEST_REPLY, requestReply, START_CAPTURE, STOP_CAPTURE } from './RequestCapture';
import { START_PROBES, STOP_PROBES } from './HealthProbes';

@Concurrent
function historyWorker(filesDir: string): boolean {
  if (!fs.lstatSync(filesDir).isDirectory()) return false;
  return core.bindHistory(filesDir + '/traffic-history');
}

export default class ClashNextVpn extends VpnExtensionAbility {
  private session: string = util.generateRandomUUID();
  private launchId: string = '';
  private received: string = '';
  private replyId: string = '';
  private reply: string = '';
  private requestRead: string = '';
  private postedRequests: boolean = false;
  private connection?: vpnExtension.VpnConnection;
  private closing: boolean = false;
  private timer: number = -1;
  private prepared: boolean = false;
  private historyBound: boolean = false;
  private expectedRouting: string = '';
  private selectionScope: string = '';
  private sourceRevision: string = '';
  private runtimeRevision: string = '';
  private mtu: number = 0;
  private startedAt: number = 0;
  private cards: CardPublisher = new CardPublisher();
  private setup?: Promise<void>;

  onCreate(want: Want): void {
    this.clearMailbox();
    const expected = want.parameters?.['runtimeRevision'];
    const routing = want.parameters?.['routingMode'];
    const mtu = want.parameters?.['mtu'];
    this.mtu = typeof mtu === 'number' ? mtu : 0;
    this.expectedRouting = typeof routing === 'string' ? routing : '';
    const scope = want.parameters?.['selectionScope'];
    const source = want.parameters?.['sourceRevision'];
    const selections = want.parameters?.['selectionRevision'];
    const launch = want.parameters?.['launchId'];
    this.launchId = typeof launch === 'string' ? launch : '';
    this.publishPhase('正在连接');
    this.selectionScope = typeof scope === 'string' ? scope : '';
    this.sourceRevision = typeof source === 'string' ? source : '';
    this.setup = this.connect(typeof expected === 'string' ? expected : '',
      typeof selections === 'string' ? selections : '');
  }

  private publishPhase(phase: string, block: string = ''): void {
    const event: VpnPublication = { session: this.session, launchId: this.launchId, sampled: Date.now(),
      phase: phase, block: block };
    try {
      replaceFile(this.context.cacheDir + LIVE, JSON.stringify(event));
    } catch (_) {
      // The UI must time out without an acknowledgement. Never interrupt teardown.
    }
    this.cards.state(this.context.filesDir, this.context.cacheDir, phase);
  }

  private record(message: string): void {
    replaceFile(this.context.cacheDir + OBSERVATION, new Date().toISOString() + '\n' + message);
  }

  private async connect(expected: string, expectedSelections: string): Promise<void> {
    try {
      checkedRouting(this.expectedRouting, 'follow');
      const path = this.context.cacheDir + RUNTIME;
      const profile = verifiedLaunch(readProfile(path), expected, revisionOf);
      fs.unlinkSync(path);
      // The verified bytes already contain local overrides. Never read or apply them again.
      const block = stagedVpnBlock(core.settingsProfile(profile, encodeText('{}')));
      if (block) {
        this.fail(block);
        return;
      }
      checkedScope(this.sourceRevision);
      const saved = readSelections(this.context.filesDir, this.selectionScope);
      const selections = verifiedLaunch(saved.launch(), expectedSelections, revisionOf);
      checkedMtu(this.mtu);
      core.prepare(profile, selections, this.mtu);
      this.prepared = true;
      try {
        const task = new taskpool.Task(historyWorker, this.context.filesDir);
        this.historyBound = await taskpool.execute(task) as boolean;
      } catch (_) {
        this.historyBound = false;
      }
      if (this.closing) return;
      // The digest verified above identifies the bytes this session now runs.
      this.runtimeRevision = expected;
      saved.verify(this.checkedSnapshot().groups);
      this.connection = vpnExtension.createVpnConnection(this.context);
      const config: vpnExtension.VpnConfig = {
        addresses: [
          { address: { address: TUN_V4, family: 1 }, prefixLength: 24 },
          { address: { address: TUN_V6, family: 2 }, prefixLength: 64 }
        ],
        routes: [
          { interface: 'tun0', destination: { address: { address: '0.0.0.0', family: 1 }, prefixLength: 0 },
            gateway: { address: '0.0.0.0', family: 1 }, hasGateway: false, isDefaultRoute: true },
          { interface: 'tun0', destination: { address: { address: '::', family: 2 }, prefixLength: 0 },
            gateway: { address: '::', family: 2 }, hasGateway: false, isDefaultRoute: true }
        ],
        dnsAddresses: ['192.0.2.53', '2001:2:0:1::53'],
        mtu: this.mtu, isBlocking: false, isIPv4Accepted: true, isIPv6Accepted: true,
        blockedApplications: [BUNDLE]
      };
      const fd = await this.connection.create(config);
      if (this.closing) {
        return; // onDestroy waits for create before releasing the connection.
      }
      core.start(fd);
      // Unsupported private IPC disables just this tool, never VPN forwarding.
      core.bindTunCapture(this.context.cacheDir, this.session);
      this.startedAt = Date.now();
      this.sample();
      this.timer = setInterval(() => {
        try {
          this.sample();
        } catch (_) {
          this.fail();
        }
      }, 3000);
    } catch (_) {
      if (!this.closing) {
        this.fail();
      }
    }
  }

  private clearMailbox(): void {
    this.clearRequestReply();
    for (const file of [COMMAND, COMMAND + '.claimed']) {
      try {
        const path = this.context.cacheDir + file;
        if (fs.accessSync(path)) fs.unlinkSync(path);
      } catch (_) { /* A future session rejects commands bound to this one. */ }
    }
  }

  private clearRequestReply(): void {
    this.requestRead = '';
    this.postedRequests = false;
    try {
      const path = this.context.cacheDir + REQUEST_REPLY;
      if (fs.accessSync(path)) fs.unlinkSync(path);
    } catch (_) {
      this.postedRequests = true; // Retry at the next heartbeat; never fail the tunnel for a missing UI reply.
    }
  }

  private async consume(): Promise<void> {
    const path = this.context.cacheDir + COMMAND;
    let cmd: Command;
    try {
      if (!fs.accessSync(path)) return;
      // A stop can supersede a page poll. Claim the old file before reading so we never unlink the new command.
      const claimed = path + '.claimed';
      fs.renameSync(path, claimed);
      try {
        cmd = JSON.parse(fs.readTextSync(claimed)) as Command;
      } finally {
        fs.unlinkSync(claimed);
      }
      if (cmd.session !== this.session || !cmd.id || cmd.id === this.received || !fresh(cmd.issued, Date.now())) return;
    } catch (_) {
      return;
    }
    if (cmd.op === READ_CAPTURE) {
      this.requestRead = cmd.id;
      return;
    }
    this.received = cmd.id;
    let reply: string;
    try {
      if (cmd.op === START_CAPTURE || cmd.op === STOP_CAPTURE) {
        this.clearRequestReply();
        reply = core.setRequestCapture(cmd.op === START_CAPTURE) ? '' : '请求观测切换被拒绝。';
      } else if (cmd.op === START_PROBES || cmd.op === STOP_PROBES) {
        reply = core.setHealthProbes(cmd.op === START_PROBES) ? '' : '定期测速切换被拒绝。';
      } else if (cmd.op === 'select') {
        if (core.selectGroup(cmd.group, cmd.member)) {
          checkedSelection(this.checkedSnapshot().groups[cmd.group], cmd.group, cmd.member);
          reply = '已临时切换，未修改下次连接的选择。';
        } else {
          reply = '运行时拒绝了本次选择。';
        }
      } else if (cmd.op === 'trace') {
        reply = describeRoute(core.traceConnection(cmd.connection), cmd.connection);
      } else if (cmd.op === 'dns-clear') {
        reply = core.clearDnsCache() ? '已清空 DNS 上游缓存。Fake-IP 映射和已有连接不变。' : '清空 DNS 缓存失败，请刷新后重试。';
      } else if (cmd.op === 'dns' && cmd.dns) {
        reply = await queryDns(cmd.dns, (name: string, kind: number): Promise<string> => core.dnsQuery(name, kind));
      } else {
        return;
      }
    } catch (_) {
      reply = '操作不可用，请刷新后重试。';
    }
    // Sampling continues during native DNS work. Publish only a completed, current pair.
    if (this.closing || this.received !== cmd.id) return;
    this.reply = reply;
    this.replyId = cmd.id;
  }

  private checkedSnapshot(): Snapshot {
    const result = JSON.parse(core.snapshot()) as Snapshot;
    if ((result.schema_version !== 2 && result.schema_version !== 3) || result.status !== 'ok' ||
      result.origin !== 'live_runtime' || result.takeover.tun_active !== true || result.takeover.dns_enabled !== true) {
      throw new Error('TUN snapshot unavailable');
    }
    checkedRouting(result.mode, this.expectedRouting);
    return result;
  }

  private sample(): void {
    if (this.postedRequests) this.clearRequestReply();
    this.consume();
    const result = this.checkedSnapshot();
    const view = project(result, this.session, this.replyId, this.reply);
    view.launchId = this.launchId;
    view.selectionScope = this.selectionScope;
    view.sourceRevision = this.sourceRevision;
    view.runtimeRevision = this.runtimeRevision;
    view.mtu = this.mtu;
    view.startedAt = this.startedAt;
    view.historyNote = historyNotice(this.historyBound, view.daily);
    replaceFile(this.context.cacheDir + LIVE, JSON.stringify(view));
    if (this.requestRead) {
      const reply = requestReply(result, this.session, this.requestRead, view.sampled);
      this.requestRead = '';
      if (reply) {
        try {
          replaceFile(this.context.cacheDir + REQUEST_REPLY, JSON.stringify(reply));
          this.postedRequests = true;
        } catch (_) {
          this.clearRequestReply();
        }
      }
    }
    try {
      this.cards.sample(this.context.filesDir, this.context.cacheDir, view);
    } catch (_) {
      // Card display errors must not trigger the VPN failure path.
    }
    this.record(`TUN sampled | ${result.rule_count} rules | ${result.traffic.bytes_uploaded} B up | ${result.traffic.bytes_downloaded} B down`);
  }

  private fail(block: string = ''): void {
    this.closing = true;
    this.release(true, block).finally(() => {
      vpnExtension.stopVpnExtensionAbility(VPN_WANT).catch(() => {});
    });
  }

  private async release(failed: boolean, block: string = ''): Promise<void> {
    clearInterval(this.timer);
    this.clearMailbox();
    this.publishPhase('正在断开');
    let message = failed ? 'Setup or packet processing failed.' : 'VPN extension stopped.';
    let released = true;
    if (this.prepared) {
      core.stop();
      this.prepared = false;
    }
    try {
      if (this.connection) {
        await this.connection.destroy();
      }
    } catch (_) {
      released = false;
      message += ' System teardown failed.';
    }
    this.connection = undefined;
    this.publishPhase(releasePhase(failed, released), block);
    try {
      this.record(message);
    } catch (_) {
      // The sandbox cache can disappear during shutdown.
    }
  }

  onDestroy(): void {
    if (this.closing) {
      return;
    }
    this.closing = true;
    clearInterval(this.timer);
    this.setup?.finally(() => this.release(false));
  }
}
