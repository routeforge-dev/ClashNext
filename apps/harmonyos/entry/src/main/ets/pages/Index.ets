import common from '@ohos.app.ability.common';
import ConfigurationConstant from '@ohos.app.ability.ConfigurationConstant';
import picker from '@ohos.file.picker';
import util from '@ohos.util';
import { classifiedTotal, COMMAND, Command, ConnectionRow, Group, LIVE, Member, Snapshot, View } from '../Live';
import { fresh, MAX_AGE, publicationPhase, VpnPublication, vpnReply } from '../ConnectionState';
import { CardPublisher } from '../form/CardPublisher';
import fs from '@ohos.file.fs';
import vpnExtension from '@ohos.net.vpnExtension';
import core from 'libclashnext.so';
import { DraftUndo, editFailure, EDIT_LIMIT, EditField, PAGE_SIZE, ProfileSession, sameBytes, selectionScope, Selections,
  checkedScope, importModule, ModuleAction, ModuleList, ModuleReview, ModuleRow, readModules, RemoteModuleReview, RewriteReview,
  SourceEdit } from '../SourceEdit';
import { decodeText, DNS_SETTINGS, encodeText, hashText, OBSERVATION, PROFILE, readImport,
  readProfile, readSelections, replaceFile, reviewedWant, revisionOf, RUNTIME, saveSelections, VPN_WANT } from '../Profile';
import { applyStatus, DNS_LIMIT, DnsSettings, RuntimeConfig, SAVED_PENDING, SETTINGS_CONFLICT, settingsFailure,
  launchFailure, LOG_LEVELS, OVERRIDES, OverrideField, SettingsPreview, vpnBlockMessage, vpnObservation } from '../DnsSettings';
import { DnsRequest } from '../DnsQuery';
import { READ_CAPTURE, REQUEST_REPLY, RequestInspector, RequestReply, RequestSample, START_CAPTURE, STOP_CAPTURE,
  requestDetail, requestStatus } from '../RequestCapture';
import taskpool from '@ohos.taskpool';
import { certificateWorker, PrivateSyncFiles, remoteModuleWorker, rewriteWorker, SyncRequest, syncWorker } from '../ProfileSync';
import { SyncOutcome, SyncSlot } from '../SyncSlot';
import { CertificateView, LocalCertificate } from '../LocalCertificate';
import { PROBE_NOTICE, ProbeConsent, START_PROBES, STOP_PROBES } from '../HealthProbes';
import { SubscriptionRow, Subscriptions } from '../Subscriptions';
import { PrivateSubscriptions, SubscriptionDownload } from '../SubscriptionIO';

interface Counts {
  rules: number;
  groups: number;
  nodes: number;
}
interface Inspection {
  origin: string;
  status: string;
  counts: Counts;
}

const PLAINTEXT = '完整配置（可能包含密码和密钥）将以明文保存在应用私有目录，不会自动连接。';

PersistentStorage.persistProp('appearance', 'system');

@Extend(TextInput) function fieldStyle() {
  .width('100%').constraintSize({ minHeight: 48 }).borderRadius(0)
  .backgroundColor($r('app.color.surface')).fontColor($r('app.color.ink'))
  .placeholderColor($r('app.color.secondary')).caretColor($r('app.color.ink'))
  .border({ width: 1, color: $r('app.color.outline') })
}

@Builder function eyebrow(label: string) {
  Text(`// ${label}`).fontFamily('Saira').fontWeight(FontWeight.Bold).fontSize(11)
    .letterSpacing(0).fontColor($r('app.color.secondary')).accessibilityLevel('no')
}

@Builder function cutCorner() {
  Path({ width: 6, height: 6, commands: 'M6 0 L6 6 L0 6 Z' }).fill($r('app.color.surface'))
    .hitTestBehavior(HitTestMode.None).accessibilityLevel('no')
}

@Component
struct SectionTitle {
  @Prop title: string = '';
  @Prop label: string = '';
  @Prop large: boolean = false;

  build() {
    Column({ space: 2 }) {
      if (this.label) {
        Text(`// ${this.label}`).fontFamily('Saira').fontWeight(FontWeight.Bold).fontSize(11)
          .letterSpacing(0).fontColor($r('app.color.secondary')).accessibilityLevel('no')
      }
      Text(this.title).fontSize(this.large ? 30 : 19).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
    }.alignItems(HorizontalAlign.Start).width('100%')
  }
}

@Component
struct Detail {
  @Prop value: string = '';

  build() {
    Text(this.value).fontSize(14).fontColor($r('app.color.secondary'))
  }
}

@Component
struct EfCounter {
  @Prop label: string = '';
  @Prop value: string = '';

  build() {
    Column({ space: 2 }) {
      Detail({ value: this.label })
      Text(this.value).fontFamily('Saira').fontSize(28).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
    }.alignItems(HorizontalAlign.Start)
  }
}

@Component
struct EfAction {
  @Prop label: string = '';
  @Prop actionEnabled: boolean = true;
  @Prop primary: boolean = false;
  @Prop selected: boolean = false;
  onPress: () => void = () => {};

  build() {
    Stack({ alignContent: Alignment.BottomEnd }) {
      Button({ type: ButtonType.Normal }) {
        Text(this.label).fontSize(14).textAlign(TextAlign.Center).width('100%')
          .fontWeight(this.primary || this.selected ? FontWeight.Bold : FontWeight.Medium)
          .fontColor(this.actionEnabled && (this.primary || this.selected) ? $r('app.color.command') : $r('app.color.ink'))
      }.width('100%').constraintSize({ minHeight: 48 }).padding({ left: 12, right: 12, top: 8, bottom: 8 })
        .borderRadius(0)
        .backgroundColor(this.actionEnabled && (this.primary || this.selected) ? $r('app.color.accent') : $r('app.color.tint'))
        .border({ width: this.actionEnabled && (this.primary || this.selected) ? 1.5 : 1,
          color: this.actionEnabled && (this.primary || this.selected) ? $r('app.color.command') : $r('app.color.outline') })
        .accessibilityText(this.label + (this.selected ? '，已选中' : ''))
        .enabled(this.actionEnabled).onClick(() => this.onPress())
      if (this.actionEnabled && (this.primary || this.selected)) {
        Row({ space: 3 }) {
          ForEach([0, 1, 2], (index: number) => {
            Column().width(1).height(6).backgroundColor($r('app.color.command')).rotate({ angle: 38 })
          })
        }.margin({ right: 10, bottom: 5 }).opacity(0.35).hitTestBehavior(HitTestMode.None).accessibilityLevel('no')
      }
      cutCorner()
    }
  }
}

interface DnsField extends SelectOption {
  value: string;
  key: string;
  hint: string;
}

const OVERRIDE_OPTIONS = OVERRIDES.map((field: OverrideField): SelectOption => { return { value: field.value }; });
const LEVEL_OPTIONS = LOG_LEVELS.map((level: string): SelectOption => { return { value: level }; });

const DNS_FIELDS: DnsField[] = [
  { value: '主机映射', key: 'hosts', hint: '每行一组：example.org = 127.0.0.1' },
  { value: '直连上游', key: 'dns.direct-nameserver', hint: '每行一个上游地址' },
  { value: '引导上游', key: 'dns.default-nameserver', hint: '每行一个 IP 地址' },
  { value: '域名解析策略', key: 'dns.nameserver-policy', hint: '每行一组：+.example.org = 1.1.1.1' },
  { value: 'IPv4 地址池', key: 'dns.fake-ip-range', hint: '198.18.0.1/16' },
  { value: 'IPv6 地址池', key: 'dns.fake-ip-range6', hint: 'fd00::/64' },
  { value: 'Fake IP 排除域名', key: 'dns.fake-ip-filter', hint: '每行一个域名或匹配规则' },
  { value: '本机监听', key: 'dns.listen', hint: '仅限回环，例如 127.0.0.1:1053' },
  { value: '排除单段主机名', key: 'dns.x-clashnext-exclude-simple-hostnames', hint: '' },
  { value: '启用 DNS', key: 'dns.enable', hint: '' },
  { value: '增强模式', key: 'dns.enhanced-mode', hint: '' }
];

@Entry
@Component
struct Index {
  @StorageLink('appearance') appearance: string = 'system';
  @StorageLink('openRouting') @Watch('openCard') openRouting: boolean = false;
  @State active: number = 0;
  @State wideHome: boolean = false;
  @State summary: string = '';
  @State profileCounts: Counts | null = null;
  @State feedback: string = '';
  @State showTools: boolean = false;
  @State certificate: CertificateView = new CertificateView();
  private certificates: LocalCertificate = new LocalCertificate();
  @State dns: DnsSettings = new DnsSettings();
  @State dnsReady: boolean = false;
  @State dnsLocked: boolean = true;
  @State dnsDraft: string = '';
  @State dnsIndex: number = 0;
  @State advancedText: string = '';
  @State advancedSaved: string | undefined = undefined;
  @State overrideIndex: number = 0;
  @State overrideSaved: string | undefined = undefined;
  @State overrideText: string = '';
  @State overrideMessage: string = '';
  @State dnsMessage: string = '';
  @State savedPreview: SettingsPreview | null = null;
  @State dnsName: string = '';
  @State dnsType: string = 'A';
  @State dnsPending: boolean = false;
  @State dnsReply: string = '';
  @State nextRouting: string = '';
  @State routingMessage: string = '';
  @State routingSaved: boolean = false;
  private titles: string[] = ['运行总览', '路由策略', '请求与实时连接', '配置管理'];
  private sections: string[] = ['OVERVIEW', 'ROUTING POLICY', 'REQUESTS', 'PROFILE MANAGEMENT'];
  @State imported: boolean = false;
  @State sampleOnly: boolean = false;
  @State managed: boolean = false;
  @State openedSlot: string = '';
  @State showSync: boolean = false;
  @State slot: string = '';
  @State syncMessage: string = '';
  @State syncRetry: string = '';
  @State syncConflict: boolean = false;
  private syncOperation?: SyncSlot;
  @State s3: boolean = false;
  @State endpoint: string = '';
  @State region: string = '';
  @State bucket: string = '';
  @State objectKey: string = '';
  @State pathStyle: boolean = false;
  @State syncUser: string = '';
  @State syncSecret: string = '';
  @State vaultPassword: string = '';
  private session?: ProfileSession;
  @State sourceScope: string = '';
  @State showModules: boolean = false;
  @State moduleList: ModuleList | null = null;
  @State modulePreview: ModuleList | null = null;
  @State moduleTitle: string = '';
  @State moduleMessage: string = '';
  @State moduleSource: string = '';
  @State moduleArgs: string = '';
  @State moduleTarget: number = -1;
  @State moduleForm: boolean = false;
  @State moduleRemote: boolean = false;
  private remoteReview: RemoteModuleReview | null = null;
  @State rewriteUrl: string = '';
  @State rewrite: RewriteReview = new RewriteReview();
  @State hasCandidate: boolean = false;
  private moduleReview: ModuleReview | null = null;
  @State sourceRevision: string = '';
  private launchId: string = '';
  @State selections: Selections | null = null;
  @State selectionMessage: string = '';
  @State editing: boolean = false;
  @State draft: string = '';
  @State fieldView: boolean = false;
  @State ruleView: boolean = false;
  @State destination: string = '';
  @State fields: EditField[] = [];
  @State fieldOffset: number = 0;
  @State fieldTotal: number = 0;
  @State fieldInput: string = '';
  @State selectedPath: string = '';
  @State pageVersion: number = 0;
  @State undo: DraftUndo | null = null;
  @State comparison: string = '';
  private edit: SourceEdit | null = null;
  @State busy: boolean = false;
  @State host: string = '';
  @State decision: string = '';
  @State observation: string = '';
  @State vpnAction: string = '';
  @State vpnError: string = '';
  @State observedPhase: string = '未连接';
  private observedSession: string = '';
  private stopSession: string = '';
  private policyScroller: Scroller = new Scroller();
  private scrollToRouting: boolean = false;
  private vpnDeadline: number = 0;
  @State view: View | null = null;
  @State requests: RequestInspector = new RequestInspector();
  @State probes: ProbeConsent = new ProbeConsent();
  @State query: string = '';
  @State sortRtt: boolean = false;
  @State pending: string = '';
  @State reply: string = '';
  @State inspecting: number = 0;
  private issued: number = 0;
  private timer: number = -1;
  private profile?: ArrayBuffer;
  private context: common.UIAbilityContext = getContext(this) as common.UIAbilityContext;
  private subscriptions?: Subscriptions;
  private download: SubscriptionDownload = new SubscriptionDownload();
  private subscriptionEpoch: number = 0;
  @State feeds: SubscriptionRow[] = [];
  @State refreshingFeed: boolean = false;
  @State subscriptionInput: string = '';
  @State subscriptionMessage: string = '';

  aboutToAppear(): void {
    this.discardRequestReply();
    this.applyTheme(this.appearance);
    this.getUIContext().getFont().registerFont({ familyName: 'Saira', familySrc: $rawfile('Saira.ttf') });
    const path = this.context.cacheDir + PROFILE;
    try {
      if (fs.accessSync(path)) {
        const imported = readImport(path);
        this.accept(imported.data, false, false, imported.scope);
      }
    } catch (_) {
      this.feedback = '无法读取上次保存的配置，请重新导入。';
    }
    try {
      this.subscriptions = new Subscriptions(new PrivateSubscriptions(this.context.filesDir, this.context.cacheDir));
      this.syncFeeds();
    } catch {
      this.subscriptionMessage = '订阅索引不可读，已停止更新，未覆盖本地数据。';
    }
    this.openCard();
    this.refresh();
  }

  private openCard(): void {
    if (!this.openRouting) return;
    this.openRouting = false;
    if (this.active === 1) {
      this.refresh();
      this.loadPreferences();
      this.policyScroller.scrollEdge(Edge.Top);
    } else {
      this.scrollToRouting = true;
      this.active = 1;
    }
  }

  onPageShow(): void {
    this.refresh();
    if (!this.showTools) this.loadPreferences();
    clearInterval(this.timer);
    this.subscriptions?.foreground(true);
    this.timer = setInterval(() => {
      this.refresh();
      const book = this.subscriptions;
      if (!book) return;
      if (this.view && this.boundToLive() && book.observed(this.sourceScope, this.sourceRevision)) this.syncFeeds();
      const due = book.due(Date.now());
      if (due && !this.busy) this.refreshFeed(due, true);
    }, 1500);
  }

  onPageHide(): void {
    this.hideSubscriptions();
    this.clearRequests();
    this.resetCertificate();
    this.clearCredentials();
    this.clearModuleInput();
    clearInterval(this.timer);
  }

  aboutToDisappear(): void {
    this.hideSubscriptions();
    this.clearRequests();
    this.resetCertificate();
    this.clearCredentials();
    this.clearModuleInput();
    clearInterval(this.timer);
  }

  private hideSubscriptions(): void {
    this.probes.cancel();
    this.subscriptionEpoch++;
    this.subscriptionInput = '';
    this.subscriptionMessage = '';
    this.subscriptions?.foreground(false);
    this.download.cancel();
    this.syncFeeds();
  }

  private syncFeeds(): void {
    this.feeds = this.subscriptions?.rows() ?? [];
    this.refreshingFeed = this.subscriptions?.busy() ?? false;
  }

  private addFeed(): void {
    const book = this.subscriptions;
    if (!book) return;
    try {
      book.add(hashText('subscription:' + util.generateRandomUUID()), this.subscriptionInput);
      this.subscriptionEpoch++;
      this.subscriptionMessage = '已添加。请刷新并审阅下载内容。';
      this.syncFeeds();
    } catch {
      this.subscriptionMessage = '未添加。请检查 HTTPS 地址、订阅数量和本机存储。';
    } finally {
      this.subscriptionInput = '';
    }
  }

  private async refreshFeed(scope: string, automatic: boolean): Promise<void> {
    const book = this.subscriptions;
    if (!book) return;
    if (!automatic) this.subscriptionMessage = '';
    const result = book.refresh(scope, Date.now(), automatic,
      (address: string): Promise<ArrayBuffer> => this.download.fetch(address),
      (data: ArrayBuffer): void => { this.inspect(data); });
    this.syncFeeds();
    await result;
    this.syncFeeds();
  }

  private removeFeed(scope: string): void {
    const book = this.subscriptions;
    if (!book) return;
    const epoch = this.subscriptionEpoch;
    AlertDialog.show({
      title: `移除订阅 ${scope.slice(0, 8)}？`,
      message: '删除地址、待审阅内容和订阅历史。已导入的配置、手选策略和当前连接保持不变。',
      primaryButton: { value: '取消', action: () => {} },
      secondaryButton: { value: '确认移除', action: () => {
        if (epoch !== this.subscriptionEpoch) return;
        try {
          if (book.busy(scope)) this.download.cancel();
          book.remove(scope);
          this.subscriptionEpoch++;
          this.subscriptionMessage = '已移除订阅。';
        } catch {
          this.subscriptionMessage = '移除未确认，请检查安全存储后重试。';
        }
        this.syncFeeds();
      } }
    });
  }

  private reviewFeed(scope: string, revision: string, candidate: boolean): void {
    const book = this.subscriptions;
    const current = this.session;
    if (!book || this.editing || !this.offline()) {
      this.subscriptionMessage = '请先断开 VPN，再审阅和导入。';
      return;
    }
    try {
      const review = book.begin(scope, revision, candidate);
      try {
        const data = review.data;
        const counts = this.inspect(data);
        const runtime = this.runtime(data, this.readDns());
        const saved = readSelections(this.context.filesDir, scope);
        const snapshot = JSON.parse(core.selectionPreview(runtime.bytes, saved.launch())) as Snapshot;
        if (snapshot.origin !== 'live_runtime' || snapshot.status !== 'ok' || !snapshot.groups ||
            snapshot.takeover.tun_active !== false || snapshot.mode !== runtime.routing) throw new Error('invalid');
        saved.verify(snapshot.groups);
        const summary = current ? SourceEdit.describe(core.diff(current.data, data)) + '\n' : '';
        const runtimeRevision = revisionOf(runtime.bytes);
        AlertDialog.show({
          title: `导入订阅 ${scope.slice(0, 8)}？`,
          message: summary + `${counts.rules} 条规则 / ${counts.groups} 个策略组 / ${counts.nodes} 个节点\n` +
            `下次连接模式：${this.routingLabel(runtime.routing)}，恢复 ${saved.names.length} 个手选策略。` +
            (saved.names.length ? '' : '默认成员可能直连。') + '\n' +
            (runtime.vpnBlock ? vpnBlockMessage(runtime.vpnBlock) + '\n' : '') + `SHA-256：${revision}\n` + PLAINTEXT,
          cancel: () => book.cancel(review),
          primaryButton: { value: '取消', action: () => book.cancel(review) },
          secondaryButton: { value: '确认导入', action: () => {
            try {
              book.confirm(review, (): void => {
                if (this.editing || current !== this.session || !this.offline() ||
                    !saved.matches(readSelections(this.context.filesDir, scope))) throw new Error('changed');
                if (current && !current.sample && !sameBytes(current.data, this.currentSource())) throw new Error('changed');
                const next = this.runtime(data, this.readDns());
                if (revisionOf(next.bytes) !== runtimeRevision || next.mtu !== runtime.mtu || next.routing !== runtime.routing ||
                    next.vpnBlock !== runtime.vpnBlock || !this.offline()) throw new Error('changed');
              });
              this.publish(new ProfileSession(data, false), counts, scope);
              this.subscriptionMessage = '已导入。请在首页手动连接，仍需系统授权。';
            } catch {
              this.subscriptionMessage = '未确认导入，请检查版本、策略和 VPN 状态后重新审阅。';
            }
            this.syncFeeds();
          } }
        });
      } catch {
        book.cancel(review, true);
        this.syncFeeds();
        this.subscriptionMessage = '配置或手选策略无法恢复。可打开旧版，或确认清除该来源的策略后重新审阅。';
      }
    } catch {
      this.subscriptionMessage = '版本已变化或副本不可读，请刷新后重新审阅。';
    }
  }

  private resetFeedSelections(scope: string): void {
    const epoch = this.subscriptionEpoch;
    const current = (): boolean => epoch === this.subscriptionEpoch && !this.editing && this.offline();
    try {
      if (!current()) throw new Error('online');
      const original = readSelections(this.context.filesDir, scope);
      if (original.valid && !original.names.length) {
        this.subscriptionMessage = '该来源没有已保存的手选策略。';
        return;
      }
      const next = new Selections(scope, encodeText('{}'), decodeText);
      AlertDialog.show({
        title: `清除订阅 ${scope.slice(0, 8)} 的手选策略？`,
        message: '仅清除此来源的选择。重新审阅或下次连接将使用配置默认成员，可能直连。不会自动导入或连接。',
        primaryButton: { value: '取消', action: () => {} },
        secondaryButton: { value: '确认清除', action: () => {
          try {
            saveSelections(this.context.filesDir, original, next, current, (): void => {
              if (scope === this.sourceScope) this.selections = null;
            });
            if (scope === this.sourceScope) this.loadSelections();
            this.subscriptionMessage = '已清除，请重新审阅。连接后可在策略页重新选择。';
          } catch {
            this.subscriptionMessage = '清除未确认，请重新读取策略。';
          }
        } }
      });
    } catch {
      this.subscriptionMessage = '请先断开 VPN，并检查策略存储。';
    }
  }

  private inspect(data: ArrayBuffer): Counts {
    const result = JSON.parse(core.inspect(data)) as Inspection;
    if (result.origin !== 'offline_profile' || result.status !== 'ok' || !result.counts ||
        !Number.isSafeInteger(result.counts.rules) || !Number.isSafeInteger(result.counts.groups) ||
        !Number.isSafeInteger(result.counts.nodes)) {
      throw new Error('Profile rejected');
    }
    return result.counts;
  }

  private accept(data: ArrayBuffer, save: boolean, sample: boolean = false, scope: string = this.sourceScope): void {
    const counts = this.inspect(data);
    if (save) replaceFile(this.context.cacheDir + PROFILE, data, scope);
    this.publish(new ProfileSession(data, sample), counts, scope);
  }

  private publish(session: ProfileSession, counts: Counts, scope: string = this.sourceScope): void {
    this.clearRewrite();
    this.sourceScope = session.sample ? '' : scope;
    this.sourceRevision = session.sample ? '' : revisionOf(session.data);
    this.session = session;
    this.profile = session.data;
    this.sampleOnly = session.sample;
    this.managed = session.managed();
    if (!this.managed) this.openedSlot = '';
    this.profileCounts = counts;
    this.imported = true;
    this.decision = '';
    this.feedback = '';
    this.summary = `${counts.rules} 条规则 / ${counts.groups} 个策略组 / ${counts.nodes} 个节点`;
    this.loadPreferences();
  }

  private managedDir(): string {
    return this.context.filesDir + '/managed-profile';
  }

  private copyDir(slot: string): string {
    if (!slot) return this.managedDir();
    if (slot.startsWith('@')) return this.context.filesDir + '/modules-' + checkedScope(slot.slice(1)) + '/candidate';
    return this.syncSlot(slot).directory();
  }

  private syncSlot(slot: string): SyncSlot {
    return new SyncSlot(new PrivateSyncFiles(), this.context.filesDir, this.context.cacheDir, slot);
  }

  private readCopy(slot: string = this.openedSlot): ArrayBuffer {
    const dir = this.copyDir(slot);
    if (!fs.lstatSync(dir).isDirectory() || !fs.lstatSync(dir + PROFILE).isFile()) throw new Error('invalid copy');
    return readProfile(dir + PROFILE);
  }

  private saveCopy(session: ProfileSession, data: ArrayBuffer, slot: string = this.openedSlot): ProfileSession {
    return session.save(data, true, (): boolean => this.session === session && this.offline(),
      (bytes: ArrayBuffer, expected: string): string => {
        if (slot && !slot.startsWith('@')) {
          return this.syncSlot(slot).edit((dir: string): string => core.saveProfile(dir, bytes, expected));
        }
        const dir = this.copyDir(slot);
        if (!expected && !fs.accessSync(dir)) fs.mkdirSync(dir);
        return core.saveProfile(dir, bytes, expected);
      });
  }

  private reviewCopy(open: boolean, slot: string = '', candidate: boolean = false): void {
    if (slot.startsWith('@') && (!candidate || !open || slot !== '@' + this.sourceScope)) return;
    const current = this.session;
    if (this.editing || !this.offline() || (!open && (!current || current.sample || current.managed()))) return;
    try {
      const data = open ? this.readCopy(slot) : current?.data;
      if (!data) return;
      const counts = this.inspect(data);
      const review = current && open ? SourceEdit.describe(core.diff(current.data, data)) :
        `${counts.rules} 条规则 / ${counts.groups} 个策略组 / ${counts.nodes} 个节点`;
      if (!this.offline()) throw new Error('online');
      AlertDialog.show({
        title: open ? '打开托管副本？' : '新建托管副本？',
        message: (candidate ? '本地模块候选副本\n' : slot ? `同步副本 / ${slot}\n` : '') + review + '\n' +
          (open ? '仅替换当前会话，不会自动连接。' : PLAINTEXT + '已有副本不会被覆盖。'),
        primaryButton: { value: '取消', action: () => {} },
        secondaryButton: { value: open ? '确认打开' : '确认保存', action: () => {
          try {
            if (this.editing || current !== this.session || !this.offline()) throw new Error('stale');
            if (open) {
              const session = ProfileSession.reopen(data, revisionOf, (): ArrayBuffer => this.readCopy(slot),
                (): boolean => this.offline());
              this.openedSlot = slot;
              this.publish(session, counts, candidate ? hashText('module:' + slot) : selectionScope('copy', slot, hashText));
              this.showModules = false;
              this.clearModuleInput();
              this.feedback = '已离线打开托管副本。';
              this.showSync = false;
              this.clearCredentials();
            } else if (current && sameBytes(data, this.currentSource())) {
              this.saveCopy(current, data, slot);
              this.feedback = '已新建副本。重新打开后可编辑托管版本。';
            } else throw new Error('stale');
          } catch (_) {
            this.feedback = '副本已存在、版本变化或操作失败，已保留当前会话。';
          }
        } }
      });
    } catch (_) {
      this.feedback = '无法读取或校验配置，已保留当前会话。';
    }
  }

  private invalidateSync(): void {
    this.syncOperation?.cancel();
    this.syncOperation = undefined;
    this.syncRetry = '';
    this.syncConflict = false;
    this.syncMessage = '';
  }

  private clearCredentials(): void {
    this.invalidateSync();
    this.syncUser = '';
    this.syncSecret = '';
    this.vaultPassword = '';
  }

  private selectProvider(s3: boolean): void {
    this.clearCredentials();
    this.s3 = s3;
    this.endpoint = '';
  }

  private async transferSync(dir: string, action: string): Promise<string> {
    const req: SyncRequest = {
      action: action, provider: this.s3 ? 's3' : 'webdav', endpoint: this.endpoint.trim(),
      username: this.syncUser, secret: this.syncSecret, password: this.vaultPassword,
      region: this.s3 ? this.region.trim() : '', bucket: this.s3 ? this.bucket.trim() : '',
      key: this.s3 ? this.objectKey.trim() : '', path_style: this.s3 && this.pathStyle
    };
    const bytes = encodeText(JSON.stringify(req));
    try {
      const task = new taskpool.Task(syncWorker, dir, bytes);
      return await taskpool.execute(task) as string;
    } finally {
      // Taskpool normally transfers ownership to the worker.
      if (bytes.byteLength) new Uint8Array(bytes).fill(0);
    }
  }

  private syncFailure(action: string): void {
    this.syncRetry = action;
    this.syncMessage = action === 'push' ? '推送未确认。请先检查状态，确认远端版本后再重试。' :
      '未写入副本。请检查网络、凭据、版本及 YAML 中的敏感字段后重试。';
  }

  private async synchronize(action: string): Promise<void> {
    if (!this.showSync || this.busy) return;
    this.invalidateSync();
    if (this.editing || !this.offline()) {
      this.syncMessage = '请先断开 VPN 并结束编辑。';
      return;
    }
    const slot = this.slot;
    if (!/^[a-z0-9_-]{1,48}$/.test(slot)) {
      this.syncMessage = '请填写有效的副本标识。';
      return;
    }
    const endpoint = this.endpoint.trim();
    if (action !== 'undo' && (!endpoint.startsWith('https://') || /[@?#\\\s]/.test(endpoint) ||
        !this.syncUser || !this.syncSecret || !this.vaultPassword ||
        (this.s3 && (!this.region.trim() || !this.bucket.trim() || !this.objectKey.trim())))) {
      this.syncMessage = '请填写无凭据的 HTTPS 地址、完整参数和口令。';
      return;
    }
    const op = this.syncSlot(slot);
    const session = this.session;
    const current = (): boolean => this.syncOperation === op && this.showSync && slot === this.slot &&
      session === this.session && !this.editing && this.vpnIdle() && (!session || session.sample ||
      this.openedSlot === slot || sameBytes(session.data, this.currentSource()));
    this.syncOperation = op;
    this.busy = true;
    this.feedback = '';
    this.syncMessage = action === 'undo' ? '正在读取本机上一版…' : '正在核对版本…';
    try {
      const outcome = await op.begin(action, (dir: string, request: string): Promise<string> =>
        this.transferSync(dir, request), current);
      if (!current()) throw new Error('stale');
      if (outcome.candidate) {
        this.reviewSync(op, outcome, current);
        return;
      }
      this.syncOperation = undefined;
      switch (outcome.status) {
        case 'unchanged': this.syncMessage = '未检测到变化。'; break;
        case 'remote_changed': this.syncMessage = '远端有变化，可拉取预览。'; break;
        case 'local_changed': this.syncMessage = '本地有变化，未覆盖。可推送副本或只读对照远端。';
          this.syncConflict = true; break;
        case 'conflict': this.syncMessage = '版本冲突，双方均未覆盖。可只读对照，或用新的空标识单独拉取。';
          this.syncConflict = true; break;
        case 'pushed': this.syncMessage = '已推送加密副本。'; break;
        case 'busy': this.syncMessage = '另一项同步正在进行。'; this.syncRetry = action; break;
        default: this.syncFailure(action);
      }
    } catch {
      if (this.syncOperation !== op) return;
      this.invalidateSync();
      if (action === 'undo') this.feedback = '没有可撤销的上一版，或副本、策略已变化。';
      else this.syncFailure(action);
    } finally {
      this.busy = false;
    }
  }

  private reviewSync(op: SyncSlot, review: SyncOutcome, current: () => boolean): void {
    const data = review.candidate;
    if (!data) throw new Error('missing candidate');
    const counts = this.inspect(data);
    const old = review.local;
    const undo = review.status === 'undo';
    const target = this.s3 ? this.endpoint.trim().replace(/\/+$/, '') + '/' + this.bucket.trim() + '/' + this.objectKey.trim() :
      this.endpoint.trim();
    const from = undo ? '本机上一版' : (this.s3 ? 'S3' : 'WebDAV') + ' / ' + target.split('/')[2] +
      ' / 对象 ' + hashText(target).slice(0, 12);
    const comparison = old ? SourceEdit.describe(core.diff(old, data)) + `\n本地 SHA-256：${revisionOf(old)}` : '此标识没有本地副本。';
    const summary = `${from} → 副本 ${this.slot}\n${comparison}\n候选：${counts.rules} 条规则 / ${counts.groups} 个策略组 / ` +
      `${counts.nodes} 个节点\n候选 SHA-256：${revisionOf(data)}`;
    const cancel = (): void => {
      if (this.syncOperation !== op) return;
      this.invalidateSync();
      this.syncMessage = '已保留本地副本与原同步记录。';
    };
    this.syncMessage = '';
    if (review.status === 'compare') {
      AlertDialog.show({ title: '只读对照远端版本', message: summary + '\n如需单独保存，请使用新的空标识拉取。',
        cancel: cancel, confirm: { value: '保留本地', action: cancel } });
      return;
    }
    const scope = selectionScope('copy', this.slot, hashText);
    const saved = readSelections(this.context.filesDir, scope);
    const settings = this.readDns();
    const runtime = this.runtime(data, settings);
    const preview = JSON.parse(core.selectionPreview(runtime.bytes, saved.launch())) as Snapshot;
    if (preview.origin !== 'live_runtime' || preview.status !== 'ok' || !preview.groups ||
        preview.takeover.tun_active !== false || preview.mode !== runtime.routing) throw new Error('invalid preview');
    saved.verify(preview.groups);
    const valid = (): boolean => current() && saved.matches(readSelections(this.context.filesDir, scope)) &&
      this.readDns().json() === settings.json();
    AlertDialog.show({
      title: undo ? '离线撤销上次采用？' : '采用远端版本？',
      message: summary + `\n下次连接模式：${this.routingLabel(runtime.routing)}，保留 ${saved.names.length} 个手选策略。` +
        '默认成员可能直连。\n' + (runtime.vpnBlock ? vpnBlockMessage(runtime.vpnBlock) + '\n' : '') +
        (undo ? '只恢复本地文件，下一次同步视为本地修改，不回退远端。' : '以明文保存到私有副本。') +
        '不会切换当前会话或连接 VPN。',
      cancel: cancel,
      primaryButton: { value: '取消', action: cancel },
      secondaryButton: { value: undo ? '确认撤销' : '确认采用', action: () => { this.confirmSync(op, review, valid); } }
    });
  }

  private async confirmSync(op: SyncSlot, review: SyncOutcome, current: () => boolean): Promise<void> {
    if (this.busy || this.syncOperation !== op) return;
    this.busy = true;
    this.syncMessage = review.status === 'undo' ? '正在恢复本机副本…' : '正在复核远端版本…';
    try {
      await op.confirm(review, (dir: string, action: string): Promise<string> => this.transferSync(dir, action), current);
      if (this.syncOperation !== op) return;
      this.invalidateSync();
      this.syncMessage = (review.status === 'undo' ? '已离线恢复上一版，远端未改动。' : '已采用远端版本。') +
        '当前会话未切换，请审阅并打开副本。';
    } catch {
      if (this.syncOperation !== op) return;
      this.invalidateSync();
      this.syncMessage = '未采用。版本、策略或连接状态有变化，或复核失败，请重新审阅。';
      this.syncRetry = review.status;
    } finally {
      this.busy = false;
    }
  }

  private offline(): boolean {
    return !this.busy && this.vpnIdle();
  }

  private vpnIdle(): boolean {
    this.refresh();
    return !this.view && !this.vpnAction && !this.dnsLocked;
  }

  private currentSource(): ArrayBuffer {
    if (this.managed) return this.readCopy();
    const imported = readImport(this.context.cacheDir + PROFILE);
    if (imported.scope !== this.sourceScope) throw new Error('stale source');
    return imported.data;
  }

  private loadSelections(): void {
    this.selections = null;
    this.selectionMessage = '';
    if (!this.sourceScope) return;
    try {
      const saved = readSelections(this.context.filesDir, this.sourceScope);
      this.selections = saved;
      if (!saved.valid) this.selectionMessage = '已保存的选择损坏，无法连接。请断开后清除此配置的选择。';
    } catch {
      this.selectionMessage = '无法读取已保存的选择。请重新读取后再连接。';
    }
  }

  private boundToLive(): boolean {
    return !!this.view && this.view.selectionScope === this.sourceScope && this.view.sourceRevision === this.sourceRevision;
  }

  private reviewSelection(group?: Group): void {
    const original = this.selections;
    const session = this.session;
    const live = this.view?.session;
    if (!original || !session || session.sample) return;
    const current = (): boolean => {
      this.refresh();
      if (this.busy || this.editing || this.vpnAction || this.pending || this.session !== session ||
          this.sourceScope !== original.scope || !sameBytes(session.data, this.currentSource())) return false;
      if (!group) return !this.view && !this.dnsLocked;
      return this.boundToLive() && this.view?.session === live && !!this.view?.groups.some((g: Group): boolean =>
        g.kind === 'select' && g.name === group.name && g.now === group.now &&
        g.members.some((m: Member): boolean => m.name === group.now));
    };
    try {
      if (!current()) throw new Error('stale source');
      const bytes = group ? original.pin(group.name, group.now, encodeText) : encodeText('{}');
      const next = new Selections(original.scope, bytes, decodeText);
      const summary = group ? group.name + '：' + (original.member(group.name) || '跟随配置') + ' → ' + group.now :
        '只清除此配置的全部手选记录。下次连接使用配置默认成员，可能直连。';
      AlertDialog.show({
        title: group ? '保存当前成员？' : '恢复配置默认选择？',
        message: summary + '\n不修改订阅原文，也不会自动连接。',
        primaryButton: { value: '取消', action: () => {} },
        secondaryButton: { value: group ? '确认保存' : '确认清除', action: () => {
          let written = false;
          try {
            this.selections = saveSelections(this.context.filesDir, original, next, current, (): void => { written = true; });
            this.selectionMessage = group ? '当前成员已保存，下次连接仍使用此成员。' : '已清除此配置的选择，下次连接跟随配置。';
            if (!group) this.vpnError = '';
          } catch {
            if (written) this.selections = null;
            this.selectionMessage = written ? '已写入，回读未确认。请重新读取。' : '未保存。配置、选择或连接状态已变化，或写入失败。请重新读取。';
          }
        } }
      });
    } catch {
      this.selectionMessage = '无法预览。请检查配置版本、连接状态和成员名称。';
    }
  }

  private preferenceSource(verify: boolean): ArrayBuffer {
    const source = this.profile;
    if (!source) return new util.TextEncoder().encodeInto(core.sample()).buffer;
    if (verify && !this.sampleOnly) {
      const current = this.currentSource();
      if (!sameBytes(source, current)) throw new Error('stale source');
    }
    return source;
  }

  private readDns(): DnsSettings {
    const path = this.context.filesDir + DNS_SETTINGS;
    if (!fs.accessSync(path)) return new DnsSettings();
    return DnsSettings.parse(decodeText(readProfile(path, DNS_LIMIT)));
  }

  private runtime(source: ArrayBuffer, settings: DnsSettings): RuntimeConfig {
    const runtime = settings.compose(source,
      (text: string): ArrayBuffer => new util.TextEncoder().encodeInto(text).buffer,
      (data: ArrayBuffer, options: ArrayBuffer): string => core.runtimeProfile(data, options));
    this.inspect(runtime.bytes);
    return runtime;
  }

  private previewDns(settings: DnsSettings, verify: boolean = false): SettingsPreview {
    return settings.preview(this.preferenceSource(verify),
      (text: string): ArrayBuffer => new util.TextEncoder().encodeInto(text).buffer,
      (data: ArrayBuffer, options: ArrayBuffer): string => core.settingsProfile(data, options));
  }

  private showPreview(preview: SettingsPreview): void {
    const usable = this.imported && !this.sampleOnly;
    this.savedPreview = usable ? preview : null;
    if (usable && this.vpnError && OVERRIDES.some((field: OverrideField) => vpnBlockMessage(field.key) === this.vpnError)) {
      this.vpnError = vpnBlockMessage(preview.vpnBlock);
    }
    this.nextRouting = usable ? preview.routing : '';
    this.dnsMessage = usable ? `下次连接 / IPv6 解析：${preview.ipv6 ? '开' : '关'}` : '导入配置后可查看实际解析设置。';
  }

  // Saved bytes compared with what the running extension reports about itself.
  private applyState(): string {
    return applyStatus(this.savedPreview, this.view, !!this.vpnError);
  }

  private openTools(): void {
    this.refresh();
    this.showTools = true;
    this.loadPreferences();
  }

  private loadPreferences(preserveDraft: boolean = false): void {
    this.loadSelections();
    const draft = preserveDraft && this.dnsDraft !== this.dns.upstreamDraft() ? this.dnsDraft : undefined;
    this.advancedText = '';
    this.advancedSaved = undefined;
    this.overrideSaved = undefined;
    this.overrideText = '';
    this.overrideMessage = '';
    this.dnsReady = false;
    this.savedPreview = null;
    this.nextRouting = '';
    this.routingMessage = '';
    this.routingSaved = false;
    this.dnsDraft = draft ?? '';
    try {
      this.dns = this.readDns();
      this.dnsDraft = draft ?? this.dns.upstreamDraft();
      this.readAdvanced(this.dnsIndex);
      this.readOverride(this.overrideIndex);
      this.dnsReady = true;
      this.showPreview(this.previewDns(this.dns));
    } catch (_) {
      this.dnsMessage = this.dnsReady ? '无法与当前配置合成，请检查本机设置。' : '无法读取本机设置，原文件已保留。';
      this.routingMessage = this.dnsMessage;
      this.overrideMessage = this.dnsMessage;
    }
  }

  private dnsEditable(): boolean {
    return this.dnsReady && !this.dnsLocked && !this.busy && !this.vpnAction && !this.view && !this.editing;
  }

  private savePreferences(original: DnsSettings, candidate: DnsSettings, reviewed?: SettingsPreview): boolean {
    let replaced = false;
    try {
      // Serialize the entire comparison and readback on a stable inode, not the replaced JSON file.
      const lock = fs.openSync(this.context.filesDir + DNS_SETTINGS + '.lock', fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE);
      let next: SettingsPreview;
      try {
        lock.tryLock(true);
        next = original.save(candidate, (value: DnsSettings): SettingsPreview => this.previewDns(value, true),
          (): boolean => !this.editing && this.offline(), (): DnsSettings => this.readDns(),
          (text: string): void => {
            replaceFile(this.context.filesDir + DNS_SETTINGS, text);
            replaced = true;
          }, reviewed);
      } finally {
        fs.closeSync(lock);
      }
      this.dns = candidate;
      this.showPreview(next);
      this.routingMessage = '';
      this.routingSaved = original.routing !== candidate.routing;
      if (!reviewed) this.dnsMessage = vpnBlockMessage(next.vpnBlock) || SAVED_PENDING + this.dnsMessage;
      this.decision = '';
      return true;
    } catch (error) {
      if (replaced) {
        this.routingSaved = false;
        this.dnsReady = false;
        this.savedPreview = null;
        this.nextRouting = '';
        this.decision = '';
        this.routingMessage = '已写入，但回读失败。请重新读取本机设置。';
        this.dnsMessage = this.routingMessage;
        this.overrideMessage = this.routingMessage;
      } else if (reviewed) {
        this.routingMessage = settingsFailure(error as Error, true);
      } else {
        this.dnsMessage = settingsFailure(error as Error, false);
      }
      return false;
    }
  }

  private saveDns(mode: string, servers: string, updateDraft: boolean, outbound: string = this.dns.outbound): void {
    if (!this.dnsEditable()) return;
    const candidate = this.dns.edit(mode, servers, outbound);
    if (this.savePreferences(this.dns, candidate) && updateDraft) this.dnsDraft = candidate.upstreamDraft();
  }

  private readAdvanced(index: number): void {
    this.dnsIndex = index;
    this.advancedSaved = this.dns.advancedDraft(DNS_FIELDS[index].key);
    this.advancedText = this.advancedSaved ?? '';
  }

  private saveAdvanced(value?: string): void {
    if (!this.dnsEditable()) return;
    try {
      const candidate = this.dns.withAdvanced(DNS_FIELDS[this.dnsIndex].key, value);
      if (this.savePreferences(this.dns, candidate)) this.readAdvanced(this.dnsIndex);
    } catch (_) {
      this.dnsMessage = '未保存。请检查格式、空行及重复域名。';
    }
  }

  private readOverride(index: number): void {
    this.overrideIndex = index;
    this.overrideSaved = this.dns.overrideDraft(OVERRIDES[index].key);
    this.overrideText = this.overrideSaved ?? '';
    this.overrideMessage = '';
  }

  private reviewOverride(draft?: string): void {
    if (!this.dnsEditable() || !this.offline()) return;
    const session = this.session;
    const original = this.dns;
    const field = OVERRIDES[this.overrideIndex];
    try {
      const candidate = original.withOverride(field.key, draft);
      const preview = this.previewDns(candidate, true);
      const inherited = draft === undefined;
      const origin = inherited ? (field.key === 'allow-lan' ? '跟随订阅' : '跟随配置') : '本机覆写';
      const value = inherited && (!this.imported || this.sampleOnly) ? '导入后确定' : preview.candidates[field.key];
      const plan = field.key === 'tun.mtu' ? `\n下次连接提交 MTU：${preview.mtu}` : '';
      AlertDialog.show({
        title: `保存${field.value}？`,
        message: `${origin} / 合成值：${value}${plan}\n${field.scope}\n适用于所有配置，不会自动连接或授权。`,
        primaryButton: { value: '取消', action: () => {} },
        secondaryButton: { value: '确认保存', action: () => {
          if (session !== this.session || !this.dnsEditable()) {
            this.overrideMessage = '当前配置或 VPN 状态已变化，未保存。';
            return;
          }
          if (this.savePreferences(original, candidate, preview)) {
            this.readOverride(this.overrideIndex);
            this.overrideMessage = '本机设置已保存并回读，未更改当前连接。';
          } else {
            this.overrideMessage = this.routingMessage;
          }
        } }
      });
    } catch (error) {
      this.overrideMessage = (error as Error).message === 'stale source' ? settingsFailure(error as Error, true) :
        '未保存。请检查输入和当前配置。' + field.hint;
    }
  }

  private routingLabel(mode: string): string {
    switch (mode) {
      case 'rule': return '规则';
      case 'global': return '全局';
      case 'direct': return '直连';
      case 'follow': return '跟随配置';
      default: return '未确认';
    }
  }

  private routingSummary(): string {
    if (!this.dnsReady) return '本机偏好 / 未确认';
    const saved = `本机偏好 / ${this.routingLabel(this.dns.routing)}`;
    return this.nextRouting ? `${saved}　下次连接 / ${this.routingLabel(this.nextRouting)}` : saved;
  }

  private reviewRouting(mode: string): void {
    const original = this.dns;
    const session = this.session;
    if (!this.dnsEditable() || original.routing === mode || !this.offline()) return;
    this.routingSaved = false;
    this.routingMessage = '';
    try {
      const candidate = original.withRouting(mode);
      const preview = this.previewDns(candidate, true);
      const next = this.imported && !this.sampleOnly ? `下次连接：${this.routingLabel(preview.routing)}。` : '';
      AlertDialog.show({
        title: '保存本机路由模式？',
        message: `${this.routingLabel(original.routing)} → ${this.routingLabel(mode)}\n${next}适用于所有配置，不修改订阅，也不会自动连接。`,
        primaryButton: { value: '取消', action: () => {} },
        secondaryButton: { value: '确认保存', action: () => {
          if (session !== this.session || !this.dnsEditable()) {
            this.routingMessage = '当前配置或 VPN 状态已变化，未保存。';
            return;
          }
          this.savePreferences(original, candidate, preview);
        } }
      });
    } catch (error) {
      this.routingMessage = settingsFailure(error as Error, true);
    }
  }

  private beginEdit(): void {
    const session = this.session;
    if (!session || this.editing || !this.offline()) {
      this.feedback = '请先确认 VPN 已断开。';
      return;
    }
    let source = session.data;
    let reread = '';
    try {
      const saved = session.refreshed((): ArrayBuffer => this.currentSource(), revisionOf,
        (): boolean => this.offline());
      if (saved !== session) {
        this.publish(saved, this.inspect(saved.data));
        source = saved.data;
        reread = '已保存的配置在别处更新，已读取最新内容。';
      }
    } catch (_) {
      this.feedback = '已保存的配置无法读取或未通过检查，未开始编辑。请重新打开托管副本或重新导入。';
      return;
    }
    try {
      const edit = new SourceEdit(source, this.sampleOnly);
      const text = decodeText(source);
      this.edit = edit;
      this.draft = text;
      this.editing = true;
      this.feedback = reread + (this.sampleOnly ? '示例仅在内存中修改。' : this.managed ? PLAINTEXT : '确认后更新应用缓存，不修改原文件。');
    } catch (_) {
      this.feedback = '仅支持 256 KiB 以内的 UTF-8 配置。';
    }
  }

  private resetFields(): void {
    this.pageVersion++;
    this.edit?.clearPage();
    this.fields = [];
    this.fieldOffset = 0;
    this.fieldTotal = 0;
    this.fieldInput = '';
    this.destination = '';
    this.selectedPath = '';
  }

  private showPage(offset: number, rules: boolean = this.ruleView): void {
    const edit = this.edit;
    if (!edit || this.comparison) return;
    const snapshot = this.draft;
    this.resetFields();
    const version = this.pageVersion;
    this.fieldView = true;
    this.ruleView = rules;
    try {
      if (!this.offline()) throw new Error('online');
      const page = rules ? edit.rulePage(snapshot, offset, encodeText, decodeText,
        (data: ArrayBuffer, path: ArrayBuffer, value: ArrayBuffer): string => core.patch(data, path, value)) :
        edit.page(snapshot, offset, encodeText, decodeText,
          (data: ArrayBuffer, start: number): string => core.fields(data, start));
      if (version !== this.pageVersion || this.edit !== edit || snapshot !== this.draft) return;
      if (!this.offline()) throw new Error('online');
      this.fields = page.fields;
      this.fieldOffset = offset;
      this.fieldTotal = page.total;
      this.feedback = rules ? `规则 / ${page.total} 条，按源文件顺序匹配。` :
        (page.total ? '按源文件顺序编号。' : '草稿中没有可编辑字段。');
    } catch (_) {
      if (version !== this.pageVersion || this.edit !== edit) return;
      this.resetFields();
      this.fieldView = false;
      this.feedback = rules ? '无法读取规则。请确认 VPN 已断开。仅支持单行块列表或 rules: []，复杂写法请编辑源文本。' :
        '无法读取字段，请检查源文本并确认 VPN 已断开。';
    }
  }

  private changeDraft(text: string): void {
    if (!this.edit || text === this.draft) return;
    this.edit.invalidate();
    if (this.fieldView) this.resetFields();
    this.undo = null;
    this.comparison = '';
    this.draft = text;
    this.feedback = this.sampleOnly ? '示例草稿已修改，仅在内存中生效。' : '草稿已修改，尚未应用。';
  }

  private undoField(): void {
    if (!this.edit || !this.undo || this.comparison || !this.offline()) return;
    const offset = this.fieldOffset;
    try {
      this.changeDraft(this.undo.restore(this.draft));
    } catch (_) {
      this.undo = null;
      this.feedback = '草稿已变化，无法撤销。';
      return;
    }
    if (this.fieldView) this.showPage(this.ruleView ? 0 : offset);
    else this.pageVersion++;
    this.feedback = '已撤销上一次草稿修改。';
  }

  private patchField(field: EditField, value: string, version: number, action: string = 'replace'): void {
    const edit = this.edit;
    const snapshot = this.draft;
    if (!edit || !this.fieldView || this.comparison || version !== this.pageVersion ||
        field.path !== this.selectedPath) return;
    const offset = this.fieldOffset;
    const total = this.fieldTotal;
    if (!this.offline()) {
      this.feedback = '请先确认 VPN 已断开。';
      return;
    }
    try {
      const request = (data: ArrayBuffer, path: ArrayBuffer, scalar: ArrayBuffer): string => core.patch(data, path, scalar);
      const index = Number(field.path.slice(5));
      const updated = action === 'replace' ? edit.patch(snapshot, field.path, value, encodeText, decodeText, request) :
        edit.changeRule(snapshot, index, action, value, encodeText, decodeText, request);
      if (this.edit !== edit || this.draft !== snapshot || version !== this.pageVersion || !this.offline()) {
        throw new Error('stale');
      }
      this.changeDraft(updated);
      this.undo = new DraftUndo(snapshot, updated);
      const destination = action === 'move' ? Number(value) : action === 'delete' ? Math.max(0, Math.min(index, total - 2)) : index;
      this.showPage(this.ruleView ? Math.floor(destination / PAGE_SIZE) * PAGE_SIZE : offset);
      if (this.fieldView) this.feedback = this.ruleView ? '已更新规则草稿，尚未应用。' :
        `${field.label} 已写入${this.sampleOnly ? '示例' : ''}草稿，尚未应用。`;
    } catch (_) {
      if (version === this.pageVersion) this.feedback = '草稿未改动。请检查新值是否有效且与原值不同，复杂写法请编辑源文本。';
    }
  }

  private previewEdit(): void {
    if (!this.edit || !this.profile || this.comparison) return;
    if (this.fieldInput || this.destination) {
      this.feedback = '新值尚未写入，请先写入草稿或返回列表。';
      return;
    }
    if (!this.offline()) {
      this.feedback = '请先确认 VPN 已断开。';
      return;
    }
    try {
      const data = encodeText(this.draft);
      if (!this.draft.trim() || data.byteLength > EDIT_LIMIT) {
        this.feedback = '配置不能为空或超过 256 KiB。';
        return;
      }
      if (decodeText(data) !== this.draft) throw new Error('encoding');
      if (sameBytes(this.profile, data)) {
        this.feedback = '配置未修改。';
        return;
      }
      this.resetFields();
      this.fieldView = false;
      const edit = this.edit;
      const version = this.pageVersion;
      const summary = edit.preview(data, (a: ArrayBuffer, b: ArrayBuffer): string => {
        const result = JSON.parse(core.inspect(b)) as Inspection;
        if (result.origin !== 'offline_profile' || result.status !== 'ok') throw new Error('invalid');
        return core.diff(a, b);
      });
      if (version !== this.pageVersion || edit !== this.edit || !this.offline()) {
        edit.invalidate();
        throw new Error('stale');
      }
      this.comparison = summary + '\n摘要不含 DNS、节点、策略组成员和规则正文。';
      this.feedback = this.sampleOnly ? '仅替换内存中的示例。' : this.managed ? PLAINTEXT : '仅替换应用内的 VPN 配置。';
    } catch (_) {
      this.feedback = '校验失败，已保留草稿和原配置。';
    }
  }

  private resolveEdit(apply: boolean): void {
    if (!this.edit) return;
    try {
      this.edit.resolve(apply, apply && this.offline(), this.profile,
        (): ArrayBuffer => this.currentSource(),
        (data: ArrayBuffer, save: boolean): void => {
          const session = this.session;
          if (!session || session.data !== this.profile || !this.offline()) throw new Error('stale');
          if (session.managed()) {
            const counts = this.inspect(data);
            this.publish(this.saveCopy(session, data), counts);
          } else this.accept(data, save, !save);
        });
      this.edit = null;
      this.editing = false;
      this.fieldView = false;
      this.resetFields();
      this.undo = null;
      this.comparison = '';
      this.draft = '';
      this.feedback = apply ? (this.sampleOnly ? '已更新内存示例。' : '已更新应用内配置。') : '已保留原配置。';
    } catch (error) {
      this.feedback = editFailure(error as Error, this.managed);
    }
  }

  // The teaching sample is held in memory only: it is never written over the saved profile
  // and never starts the VPN.
  private openSample(): void {
    if (this.editing || this.busy || this.imported) return;
    try {
      const bytes: Uint8Array = new util.TextEncoder().encodeInto(core.sample());
      const data: ArrayBuffer = new ArrayBuffer(bytes.length);
      new Uint8Array(data).set(bytes);
      this.accept(data, false, true);
      this.feedback = '已打开示例配置：节点是虚构的，不会连接，也不会保存为当前配置。';
    } catch (_) {
      this.feedback = '示例配置不可用。';
    }
  }

  private clearRewrite(): void {
    this.rewrite.clear();
    this.rewriteUrl = '';
  }

  private checkRewrite(test: boolean): void {
    const session = this.session;
    const list = this.moduleList;
    if (!session || session.sample || !list || this.moduleForm || this.modulePreview || !this.showModules) return;
    this.rewrite.run(async (): Promise<string> => {
      if (!this.offline()) throw new Error('offline');
      const scope = checkedScope(this.sourceScope);
      const dir = this.context.filesDir + '/modules-' + scope;
      const path = (this.managed ? this.copyDir(this.openedSlot) : this.context.cacheDir) + PROFILE;
      const task = new taskpool.Task(rewriteWorker, dir, path, this.managed ? '' : scope, this.sourceRevision,
        list.revision, test, test ? this.rewriteUrl : '');
      const result = await taskpool.execute(task) as string;
      if (session !== this.session || scope !== this.sourceScope || list.revision !== this.moduleList?.revision ||
          !this.showModules || !this.offline()) throw new Error('conflict');
      return result;
    });
  }

  private cancelModulePreview(): void {
    this.moduleReview?.cancel();
    this.moduleReview = null;
    this.remoteReview?.cancel();
    this.remoteReview = null;
    this.modulePreview = null;
  }

  private clearModuleInput(): void {
    this.clearRewrite();
    if (this.remoteReview && this.busy && this.modulePreview) {
      this.moduleList = null;
      this.moduleMessage = '已提交远程确认，请稍后重新读取模块库。';
    }
    this.cancelModulePreview();
    this.moduleRemote = false;
    this.moduleSource = '';
    this.moduleArgs = '';
    this.moduleTarget = -1;
    this.moduleForm = false;
  }

  private beginModuleInput(remote: boolean, index: number): void {
    if (this.busy || !this.moduleList || this.moduleForm || this.modulePreview) return;
    this.clearModuleInput();
    this.moduleRemote = remote;
    this.moduleTarget = index;
    this.moduleMessage = '';
    this.moduleForm = true;
  }

  private moduleCall(): (request: ArrayBuffer, expected: string) => string {
    const session = this.session;
    const scope = checkedScope(this.sourceScope);
    if (!session || session.sample || !this.offline()) throw new Error('offline');
    const dir = this.context.filesDir + '/modules-' + scope;
    if (!fs.accessSync(dir)) fs.mkdirSync(dir);
    if (!fs.lstatSync(dir).isDirectory()) throw new Error('directory');
    return (request: ArrayBuffer, expected: string): string => {
      if (!this.showModules || this.editing || session !== this.session || scope !== this.sourceScope ||
          !this.offline() || !sameBytes(session.data, this.currentSource())) throw new Error('conflict');
      return core.moduleLibrary(dir, session.data, request, expected);
    };
  }

  private loadModules(): void {
    this.clearModuleInput();
    this.showModules = true;
    this.moduleList = null;
    this.moduleMessage = '';
    this.hasCandidate = false;
    this.feedback = '';
    try {
      this.moduleList = readModules(this.moduleCall(), encodeText);
      this.hasCandidate = fs.accessSync(this.copyDir('@' + this.sourceScope) + PROFILE);
    } catch (_) {
      this.moduleMessage = '无法读取模块库。请先断开 VPN 并重新打开最新配置。';
    }
  }

  private reviewModule(action: ModuleAction, title: string): void {
    if (!this.moduleList || this.moduleReview) return;
    this.clearRewrite();
    try {
      const review = new ModuleReview(action, this.moduleList, this.moduleCall(), encodeText);
      this.moduleReview = review;
      this.modulePreview = review.preview;
      this.moduleTitle = title;
      this.moduleMessage = '';
    } catch (error) {
      this.moduleMessage = (error as Error).message === 'conflict' ? '模块库或配置已变化，请重新读取。' :
        '无法预览。请检查模块内容、声明的参数、策略名称和 VPN 状态。';
    }
  }

  private async downloadModule(request: string, expected: string): Promise<string> {
    if (!this.moduleRemote || !this.showModules || this.editing || !this.offline()) throw new Error('offline');
    const scope = checkedScope(this.sourceScope);
    const dir = this.context.filesDir + '/modules-' + scope;
    const path = (this.managed ? this.copyDir(this.openedSlot) : this.context.cacheDir) + PROFILE;
    this.busy = true;
    try {
      const task = new taskpool.Task(remoteModuleWorker, dir, path, this.managed ? '' : scope,
        this.sourceRevision, request, expected);
      return await taskpool.execute(task) as string;
    } finally {
      this.busy = false;
    }
  }

  private async reviewRemote(): Promise<void> {
    if (!this.moduleList || this.remoteReview || this.busy) return;
    let review: RemoteModuleReview;
    try {
      const call = this.moduleCall();
      review = new RemoteModuleReview(this.moduleSource, this.moduleArgs, this.moduleTarget, this.moduleList, encodeText,
        (): ModuleList => readModules(call, encodeText),
        (request: string, expected: string): Promise<string> => this.downloadModule(request, expected));
    } catch (_) {
      this.moduleMessage = '请检查 HTTPS 地址和参数格式，并先断开 VPN。';
      return;
    }
    this.remoteReview = review;
    this.moduleMessage = '';
    try {
      const preview = await review.preview();
      if (review !== this.remoteReview) return;
      this.moduleTitle = this.moduleTarget < 0 ? '远程添加并保持停用' : `远程更新模块 ${this.moduleTarget + 1}，保留启用状态`;
      this.modulePreview = preview;
    } catch (_) {
      if (review !== this.remoteReview) return;
      this.cancelModulePreview();
      this.moduleMessage = '无法预览。请检查地址、网络、模块和参数。配置或模块库有变化时请重新读取。';
    }
  }

  private async confirmRemote(review: RemoteModuleReview): Promise<void> {
    if (this.busy || !this.modulePreview || review !== this.remoteReview) return;
    try {
      const saved = await review.save();
      if (review !== this.remoteReview) return;
      this.moduleList = saved;
      this.clearModuleInput();
      this.moduleMessage = '已保存并回读本机模块库。当前配置未改变。';
    } catch (_) {
      if (review !== this.remoteReview) return;
      this.clearModuleInput();
      this.moduleList = null;
      this.moduleMessage = '未能确认保存结果。来源、内容、参数、模块库或配置有变化时，请重新读取并预览。';
    }
  }

  private reviewImport(): void {
    if (!this.moduleForm || this.modulePreview || this.busy) return;
    if (this.moduleRemote) {
      this.reviewRemote();
      return;
    }
    try {
      this.reviewModule(importModule(this.moduleSource, this.moduleArgs, this.moduleTarget, encodeText),
        this.moduleTarget < 0 ? '导入并保持停用' : `替换模块 ${this.moduleTarget + 1} 的原文和参数`);
    } catch (_) {
      this.moduleMessage = '请检查原文大小、参数格式及重复参数名。';
    }
  }

  private confirmModule(): void {
    if (this.remoteReview) {
      this.confirmRemote(this.remoteReview);
      return;
    }
    const review = this.moduleReview;
    const session = this.session;
    if (!review || !session) return;
    try {
      if (!review.render) {
        this.moduleList = review.save();
        this.clearModuleInput();
        this.moduleMessage = '已保存并回读本机模块库。当前配置未改变。';
        return;
      }
      const data = review.candidate();
      this.inspect(data);
      const slot = '@' + this.sourceScope;
      const exists = fs.accessSync(this.copyDir(slot) + PROFILE);
      const previous = exists ? ProfileSession.reopen(this.readCopy(slot), revisionOf,
        (): ArrayBuffer => this.readCopy(slot), (): boolean => this.offline()) : null;
      const comparison = SourceEdit.describe(core.diff(session.data, data));
      const overwrite = previous ? '\n替换上次候选副本：' + SourceEdit.describe(core.diff(previous.data, data)) : '';
      AlertDialog.show({
        title: '保存离线候选副本？',
        message: `与基础配置比较：${comparison}${overwrite}\n${PLAINTEXT}不会切换当前配置。`,
        primaryButton: { value: '取消', action: () => this.clearModuleInput() },
        secondaryButton: { value: '确认保存', action: () => {
          if (review !== this.moduleReview) return;
          try {
            review.saveCandidate(data, (actual: ArrayBuffer): void => {
              const copy = previous ?? new ProfileSession(actual, false);
              this.saveCopy(copy, actual, slot);
              if (!sameBytes(actual, this.readCopy(slot))) throw new Error('readback');
            });
            this.hasCandidate = true;
            this.moduleMessage = '已保存并回读离线候选副本。当前配置未改变。';
          } catch (_) {
            this.moduleMessage = '候选未确认。配置、模块库或旧副本可能已变化，请重新读取后再试。';
          } finally {
            this.clearModuleInput();
          }
        } }
      });
    } catch (_) {
      this.clearModuleInput();
      this.moduleMessage = '操作未确认。请重新读取模块库，检查配置版本及 VPN 状态。';
    }
  }

  private async choose(): Promise<void> {
    if (this.editing || !this.offline()) return;
    const current = this.session;
    this.busy = true;
    try {
      const selected = await new picker.DocumentViewPicker(this.context).select({ maxSelectNumber: 1 });
      if (!selected.length) return;
      const data = readProfile(selected[0]);
      const scope = selectionScope('document', selected[0], hashText);
      this.busy = false;
      if (this.editing || current !== this.session || !this.offline()) throw new Error('stale');
      if (!current) {
        this.accept(data, true, false, scope);
        return;
      }
      const counts = this.inspect(data);
      const review = SourceEdit.describe(core.diff(current.data, data));
      AlertDialog.show({
        title: '替换当前配置？',
        message: review + '\n仅更新应用缓存，不会自动连接。',
        primaryButton: { value: '取消', action: () => {} },
        secondaryButton: { value: '确认替换', action: () => {
          try {
            if (this.editing || current !== this.session || !this.offline()) throw new Error('stale');
            replaceFile(this.context.cacheDir + PROFILE, data, scope);
            this.publish(new ProfileSession(data, false), counts, scope);
          } catch (_) {
            this.feedback = '无法导入，已保留当前配置。';
          }
        } }
      });
    } catch (_) {
      this.feedback = this.imported ? '导入失败，已保留原配置。' : '导入失败，请选择可读取的 Clash YAML 文件。';
    } finally {
      this.busy = false;
    }
  }

  private resetCommands(): void {
    this.probes.completed(false);
    this.pending = '';
    this.reply = '';
    this.inspecting = 0;
    this.dnsPending = false;
    this.dnsReply = '';
  }

  private clearRequests(): void {
    this.requests.clear();
    this.discardRequestReply();
  }

  private discardRequestReply(): void {
    try {
      const path = this.context.cacheDir + REQUEST_REPLY;
      if (fs.accessSync(path)) fs.unlinkSync(path);
    } catch (_) { /* The VPN extension also expires unread replies. */ }
  }

  private pollRequests(session: string): void {
    const path = this.context.cacheDir + REQUEST_REPLY;
    try {
      if (fs.accessSync(path)) {
        const text = fs.readTextSync(path);
        fs.unlinkSync(path);
        const reply = JSON.parse(text) as RequestReply;
        if (fresh(reply.sampled, Date.now())) this.requests.receive(reply);
      }
      const now = Date.now();
      if (!this.requests.needsRead(now, MAX_AGE)) return;
      const cmd: Command = { session: session, id: util.generateRandomUUID(), issued: now,
        op: READ_CAPTURE, group: '', member: '', connection: 0 };
      replaceFile(this.context.cacheDir + COMMAND, JSON.stringify(cmd));
      this.requests.reading(cmd.id, now);
    } catch (_) {
      this.requests.clear();
      this.requests.message = '暂时无法读取请求摘要。';
    }
  }

  private changeProbes(): void {
    const shown = this.view;
    this.refresh();
    if (!shown || this.view?.session !== shown.session || this.pending || this.vpnAction) return;
    if (shown.healthProbes === true && this.probes.enabled === true) {
      this.submit(shown.session, STOP_PROBES);
      return;
    }
    if (shown.healthProbes !== false) return;
    const review = this.probes.begin();
    if (!review) return;
    AlertDialog.show({
      title: '仅本次 VPN 连接开启定期测速？', message: PROBE_NOTICE,
      cancel: () => this.probes.cancel(),
      primaryButton: { value: '取消', action: () => this.probes.cancel() },
      secondaryButton: { value: '信任并仅本次开启', action: () => {
        this.refresh();
        if (this.probes.confirm(review) && !this.pending && !this.vpnAction) this.submit(review.session, START_PROBES);
      } }
    });
  }

  private reviewCapture(): void {
    this.refresh();
    if (this.pending || this.vpnAction) return;
    const review = this.requests.beginReview();
    if (!review) return;
    AlertDialog.show({
      title: '仅本次 VPN 连接观测请求？',
      message: '仅在本机查看最近 64 条匿名请求摘要，包含时间、协议、方法、状态、连接流量、规则与匿名策略链。' +
        '不记录网址、域名、请求头或正文。停止观测或断开 VPN 后清空，重连需重新确认。',
      cancel: () => this.requests.cancel(review),
      primaryButton: { value: '取消', action: () => this.requests.cancel(review) },
      secondaryButton: { value: '仅本次开启', action: () => {
        this.refresh();
        if (this.requests.confirm(review) && !this.pending && !this.vpnAction) this.submit(review.session, START_CAPTURE);
      } }
    });
  }

  private refresh(): void {
    const path = this.context.cacheDir + LIVE;
    let record: VpnPublication | null = null;
    let phase = '未连接';
    try {
      if (fs.accessSync(path)) {
        record = JSON.parse(fs.readTextSync(path)) as VpnPublication;
        phase = publicationPhase(record, Date.now());
        if (phase === '已连接') {
          const sample = record as View;
          if (typeof sample.mode !== 'string' || !Array.isArray(sample.groups) || !Array.isArray(sample.connections)) {
            phase = '状态未确认';
          }
        }
      } else if (this.dnsLocked && this.observedSession) {
        phase = '状态未确认';
      }
    } catch (_) {
      phase = '状态未确认';
    }
    if (record && phase === '已连接') {
      const view = record as View;
      if (this.view?.session !== view.session) this.resetCommands();
      const revoke = this.requests.observe(view.session, view.requestCapture);
      this.probes.observe(view.session, view.healthProbes, view.groups.some((g: Group): boolean =>
        g.kind === 'url-test' || g.kind === 'fallback' || g.kind === 'load-balance' || g.kind === 'smart-ewma'));
      // DNS may span two 3 s heartbeats plus the resolver's 5 s timeout.
      const expired = Date.now() - this.issued > (this.dnsPending ? 2 * MAX_AGE : MAX_AGE);
      if (this.pending && (view.replyId === this.pending || expired)) {
        const message = view.replyId === this.pending ? view.reply : '请求超时，请重试。';
        if (this.requests.pending) this.requests.completed(view.replyId === this.pending && view.reply === '');
        else if (this.probes.pending) this.probes.completed(view.replyId === this.pending && view.reply === '');
        else if (this.dnsPending) this.dnsReply = message;
        else this.reply = message;
        this.dnsPending = false;
        this.pending = '';
      }
      this.view = view;
      if (revoke) this.submit(view.session, STOP_CAPTURE);
      else if (this.active === 2 && !this.pending && !this.vpnAction && this.requests.authorized) {
        this.pollRequests(view.session);
      }
    } else if (this.view) {
      this.clearRequests();
      this.requests.observe('');
      this.probes.observe('');
      this.view = null;
      this.resetCommands();
    }
    this.dnsLocked = phase !== '未连接' && phase !== '连接失败';
    const changed = phase !== this.observedPhase || record?.session !== this.observedSession;
    if (record?.session) this.observedSession = record.session;
    this.observedPhase = phase;
    const starting = this.vpnAction === '正在连接';
    const reply = vpnReply(this.vpnAction, starting ? this.launchId : this.stopSession, record, phase);
    if (this.vpnAction && this.vpnDeadline > 0 && !reply && !this.vpnError && Date.now() > this.vpnDeadline) {
      this.vpnError = starting ? '未收到本次系统 VPN 的实时采样。' : '系统 VPN 断开超时，未确认已停止。';
    }
    if (reply || (!this.vpnAction && changed && record)) {
      this.vpnAction = '';
      if (reply === '连接失败' || phase === '连接失败') {
        this.vpnError = (starting ? launchFailure(this.launchId, record?.launchId ?? '', record?.block) : '') ||
          'VPN 连接失败，扩展已停止。请检查配置后重试。';
      } else if (phase === '断开失败') {
        this.vpnError = '未能确认 VPN 已断开。请检查系统 VPN 状态。';
      } else if (phase === '已连接' || phase === '未连接') {
        this.vpnError = '';
      }
    }
    try {
      this.observation = fs.readTextSync(this.context.cacheDir + OBSERVATION);
    } catch (_) {
      this.observation = '尚无可读取的扩展观测记录。';
    }
  }

  private send(op: string, group: string, member: string, connection: number, dns?: DnsRequest): void {
    const session = this.view?.session;
    this.refresh();
    if (!session || this.view?.session !== session || (this.pending && op !== STOP_CAPTURE)) return;
    this.submit(session, op, group, member, connection, dns);
  }

  private submit(session: string, op: string, group: string = '', member: string = '', connection: number = 0,
    dns?: DnsRequest): void {
    const capture = op === START_CAPTURE || op === STOP_CAPTURE;
    const probes = op === START_PROBES || op === STOP_PROBES;
    if (probes) this.probes.submitted(op);
    if (capture) {
      if (this.pending) this.resetCommands();
      this.requests.submitted(op);
      this.discardRequestReply();
    }
    const cmd: Command = { session: session, id: util.generateRandomUUID(), issued: Date.now(),
      op: op, group: group, member: member, connection: connection, dns: dns };
    if (!dns) this.inspecting = connection;
    try {
      replaceFile(this.context.cacheDir + COMMAND, JSON.stringify(cmd));
      this.pending = cmd.id;
      this.issued = cmd.issued;
      this.dnsPending = !!dns;
      if (dns) this.dnsReply = '';
      else if (!capture && !probes) this.reply = '等待扩展响应…';
    } catch (_) {
      if (capture) this.requests.completed(false);
      else if (probes) this.probes.completed(false);
      else if (dns) this.dnsReply = '无法提交 DNS 查询。';
      else this.reply = '无法提交请求。';
    }
  }

  private lookupDns(): void {
    const name = this.dnsName.trim();
    if (!name || /[\s\x00-\x1f\x7f]/.test(name) || new util.TextEncoder().encodeInto(name).byteLength > 255) {
      this.dnsReply = '请填写 1–255 个 UTF-8 字节的域名或 IP 地址，不含空格。';
      return;
    }
    this.send('dns', '', '', 0, { name: name, type: this.dnsType });
  }

  private members(group: Group): Member[] {
    const q = this.query.trim().toLowerCase();
    const rows = group.members.filter((m: Member) => m.name.toLowerCase().includes(q) || group.name.toLowerCase().includes(q));
    if (this.sortRtt) rows.sort((a: Member, b: Member) => (a.probe ?? Number.MAX_VALUE) - (b.probe ?? Number.MAX_VALUE));
    return rows;
  }

  private latency(value: number | null): string {
    return value === null ? '—' : `${value} ms`;
  }

  private disconnecting(): boolean {
    return !!this.view || this.observedPhase === '断开失败' || this.vpnAction === '正在断开';
  }

  private vpnStatus(): string {
    if (this.vpnError) return this.disconnecting() ? '断开失败' : '连接失败';
    return this.vpnAction || (this.observedPhase === '连接失败' ? '未连接' : this.observedPhase);
  }

  private async changeVpn(start: boolean): Promise<void> {
    if (this.busy) return;
    this.refresh();
    if ((this.vpnAction && !this.vpnError) || start === this.disconnecting()) return;
    if (start && (this.editing || this.sampleOnly || !this.imported)) return;
    this.clearRequests();
    if (start) this.launchId = util.generateRandomUUID();
    else this.stopSession = this.observedSession;
    this.vpnAction = start ? '正在连接' : '正在断开';
    this.vpnDeadline = 0;
    this.vpnError = '';
    this.busy = true;
    let staged = false;
    let checkingSelections = false;
    try {
      if (start) {
        const source = this.profile;
        const current = this.currentSource();
        if (!source || !sameBytes(source, current)) throw new Error('stale source');
        const runtime = this.runtime(source, this.readDns());
        if (runtime.vpnBlock) {
          this.vpnAction = '';
          this.vpnError = vpnBlockMessage(runtime.vpnBlock);
          return;
        }
        checkingSelections = true;
        const saved = readSelections(this.context.filesDir, this.sourceScope);
        if (!this.selections?.matches(saved)) throw new Error('stale selections');
        const want = reviewedWant(runtime.bytes, runtime.routing, runtime.mtu, saved, this.sourceRevision, this.launchId);
        checkingSelections = false;
        replaceFile(this.context.cacheDir + RUNTIME, runtime.bytes);
        staged = true;
        await vpnExtension.startVpnExtensionAbility(want);
      } else {
        await vpnExtension.stopVpnExtensionAbility(VPN_WANT);
      }
    } catch (_) {
      this.vpnAction = '';
      if (staged) {
        try { fs.unlinkSync(this.context.cacheDir + RUNTIME); } catch (_) { /* Already consumed. */ }
      }
      this.vpnError = checkingSelections ? '已保存的选择有变化或已损坏，请在「策略」重新读取或清除。' :
        !start ? '系统 VPN 断开请求失败，请检查系统 VPN 状态。' :
        !staged ? '运行配置生成失败，请检查配置原文和本机设置。' : '系统 VPN 请求失败或授权被拒绝。';
    } finally {
      this.vpnDeadline = Date.now() + 2 * MAX_AGE;
      this.busy = false;
      this.refresh();
      // A denied system prompt never starts the extension, so it cannot publish this failure itself.
      if (start && this.vpnError && !this.dnsLocked && !this.view) {
        new CardPublisher().state(this.context.filesDir, this.context.cacheDir, '连接失败');
      }
    }
  }

  private trace(): void {
    if (!this.profile) {
      return;
    }
    try {
      const runtime = this.runtime(this.profile, this.readDns());
      this.decision = JSON.stringify(JSON.parse(core.trace(runtime.bytes, this.host.trim())), null, 2);
    } catch (_) {
      this.decision = '无法模拟路由，请检查配置、本机 DNS 和目标地址（1–255 个 UTF-8 字节）。';
    }
  }

  private applyTheme(mode: string): void {
    let colorMode = ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET;
    if (mode === 'light') {
      colorMode = ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT;
    } else if (mode === 'dark') {
      colorMode = ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    }
    this.context.getApplicationContext().setColorMode(colorMode);
    this.appearance = mode;
  }

  @Styles
  panel() {
    .width('100%').padding({ left: 14, right: 14, top: 12, bottom: 12 })
    .backgroundColor($r('app.color.surface'))
    .border({ width: { top: 1 }, color: $r('app.color.edge') })
  }

  @Styles
  record() {
    .width('100%').padding({ top: 12, bottom: 12 })
    .border({ width: { top: 1 }, color: $r('app.color.edge') })
  }
  @Builder
  emptyState(value: string) {
    Row({ space: 10 }) {
      Path({ width: 16, height: 32, commands: 'M0 8 L8 0 M0 16 L16 0 M0 24 L16 8 M0 32 L16 16 M8 32 L16 24' })
        .fill(Color.Transparent).stroke($r('app.color.secondary')).strokeWidth(1).opacity(0.42)
        .accessibilityLevel('no')
      Text(value).fontSize(14).fontColor($r('app.color.ink')).layoutWeight(1)
    }.width('100%').constraintSize({ minHeight: 48 }).padding({ left: 6, right: 10, top: 8, bottom: 8 })
      .backgroundColor($r('app.color.tint'))
  }

  @Builder
  tab(index: number, title: string, label: string) {
    Stack({ alignContent: Alignment.BottomEnd }) {
      Column({ space: 2 }) {
        Text(label).minFontSize('8vp').maxFontSize(9).maxLines(1).height(16).width('100%')
          .fontFamily('Saira').letterSpacing(0).fontWeight(FontWeight.Bold)
          .fontColor(this.active === index ? $r('app.color.command') : $r('app.color.secondary'))
          .accessibilityLevel('no').textAlign(TextAlign.Center)
        Text(title).minFontSize('12vp').maxFontSize(14).maxLines(1).layoutWeight(1).width('100%')
          .fontWeight(this.active === index ? FontWeight.Bold : FontWeight.Regular)
          .fontColor(this.active === index ? $r('app.color.command') : $r('app.color.ink')).textAlign(TextAlign.Center)
      }.justifyContent(FlexAlign.Center).width('100%').height('100%').padding({ left: 2, right: 2 })
        .border({ width: this.active === index ? 1.5 : 0, color: $r('app.color.command') })
        .backgroundColor(this.active === index ? $r('app.color.accent') : $r('app.color.surface'))
      cutCorner()
    }.width('100%').height('100%').padding(3)
      .accessibilityText(title + (this.active === index ? '，当前标签' : ''))
  }

  @Builder
  commandBar() {
    Row({ space: 12 }) {
      Text('ClashNext').layoutWeight(1).fontSize(18).fontWeight(FontWeight.Bold).fontFamily('Saira')
        .letterSpacing(0).fontColor($r('app.color.command_text'))
      Text(this.vpnStatus()).fontSize(12).fontColor($r('app.color.command_text'))
        .padding({ left: 8, right: 8, top: 4, bottom: 4 })
        .border({ width: 1, color: $r('app.color.command_muted') })
    }.width('100%').padding({ left: 16, right: 16, top: 10, bottom: 10 })
      .backgroundColor($r('app.color.graphite'))
  }

  private count(value: number | undefined, unit: string = ''): string {
    return value === undefined ? '—' : `${value}${unit}`;
  }

  @Builder
  seriesRow(label: string, value: number, total: number, color: Resource) {
    Row({ space: 8 }) {
      Blank().width(9).height(9).backgroundColor(color)
      Text(`${label} / ${value} 次 / ${(100 * value / total).toFixed(1)}%`)
        .fontSize(14).fontColor($r('app.color.ink')).layoutWeight(1)
    }.width('100%')
  }

  @Builder
  distribution(values: number[], total: number) {
    Row() {
      Text('便携\n终端').maxFontSize(38).minFontSize('22vp').maxLines(2).fontWeight(FontWeight.Bolder)
        .fontColor($r('app.color.ink')).layoutWeight(1)
      if (total > 0) {
        DataPanel({ values: values, max: total, type: DataPanelType.Circle })
          .width(88).height(88).strokeWidth(5).closeEffect(true)
          .valueColors([$r('app.color.direct_series'), $r('app.color.proxy_series'), $r('app.color.reject_series')])
      }
    }.width('100%')
    if (total > 0) {
      Detail({ value: `本次连接分布 / 已分类 ${total} 次` })
      this.seriesRow('直连', values[0], total, $r('app.color.direct_series'))
      this.seriesRow('代理', values[1], total, $r('app.color.proxy_series'))
      this.seriesRow('拒绝', values[2], total, $r('app.color.reject_series'))
    } else {
      Detail({ value: '本次连接分布 / 未采样' })
    }
  }

  @Builder
  shortcuts() {
    Row({ space: 8 }) {
      EfAction({ label: `策略组 / ${this.view?.groups.length ?? this.profileCounts?.groups ?? '未采样'}`,
        onPress: () => { this.active = 1; } }).layoutWeight(1)
      EfAction({ label: `活跃连接 / ${this.view?.active ?? '未采样'}`,
        onPress: () => { this.active = 2; } }).layoutWeight(1)
    }.width('100%')
    Row({ space: 8 }) {
      EfAction({ label: `规则 / ${this.view?.rules ?? this.profileCounts?.rules ?? '未采样'}`,
        onPress: () => { this.active = 3; } }).layoutWeight(1)
      EfAction({ label: '今日 DNS / 未采样', actionEnabled: false }).layoutWeight(1)
    }.width('100%')
    Row({ space: 8 }) {
      EfAction({ label: this.profileCounts ? `节点 / ${this.profileCounts.nodes}` : '导入配置',
        onPress: () => { this.active = 3; } }).layoutWeight(1)
      EfAction({ label: `订阅 / ${this.feeds.length}`, onPress: () => { this.active = 3; } }).layoutWeight(1)
    }.width('100%')
  }

  @Builder
  console() {
    if (this.wideHome) {
      Row({ space: 16 }) {
        Column({ space: 12 }) {
          SectionTitle({ title: '隧道控制', label: 'TUNNEL' })
          Scroll() { this.homeControls() }.align(Alignment.Top).layoutWeight(1).width('100%')
        }.alignItems(HorizontalAlign.Start).height('100%').layoutWeight(1)
        Column({ space: 12 }) {
          SectionTitle({ title: '实时流量', label: 'LIVE TRAFFIC' })
          Scroll() { this.homeReadings() }.align(Alignment.Top).layoutWeight(1).width('100%')
        }.alignItems(HorizontalAlign.Start).height('100%').layoutWeight(1)
      }.width('100%').constraintSize({ maxWidth: 1440 }).height('100%').padding(16)
    } else {
      Scroll() {
        Column({ space: 16 }) {
          this.homeControls()
          this.homeReadings()
        }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
      }.align(Alignment.Top)
    }
  }

  @Builder
  homeControls() {
      Column({ space: 12 }) {
        this.distribution(this.view?.classified ?? [], classifiedTotal(this.view?.classified ?? []))
        Text(this.vpnStatus()).fontSize(28).fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.ink'))
        EfAction({ label: this.vpnError ? '重试' : this.vpnAction || (this.disconnecting() ? '断开' : '连接'),
          actionEnabled: !this.busy && (!this.vpnAction || !!this.vpnError) &&
            this.observedPhase !== '正在连接' && this.observedPhase !== '正在断开' &&
            (this.disconnecting() || (this.imported && !this.sampleOnly && !this.editing)),
          primary: !this.disconnecting(), onPress: () => { this.changeVpn(!this.disconnecting()); } }).id('connection-switch')
        Detail({ value: vpnObservation(this.vpnAction, !!this.vpnError, this.view, this.dnsLocked) })
        Detail({ value: this.editing ? '配置编辑中。' : this.imported && !this.sampleOnly ? '本地配置已就绪。' : '请先在「配置」导入 Clash YAML。' })
        if (this.vpnError) { Detail({ value: this.vpnError }) }
        this.shortcuts()
        Divider().strokeWidth(1).color($r('app.color.edge'))
        EfAction({ label: `路由模式 / ${this.view ? this.routingLabel(this.view.mode) : '未采样'}`,
          onPress: () => { this.active = 1; } })
        Detail({ value: this.routingSummary() })
        if (this.view && this.view.groups.length > 0) {
          Detail({ value: `策略组 ${this.view.groups[0].name} / 当前成员 ${this.view.groups[0].now || '未采样'}` })
        }
      }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  homeReadings() {
    Column({ space: 16 }) {
      Column({ space: 10 }) {
        if (!this.wideHome) {
          SectionTitle({ title: '实时流量', label: 'LIVE TRAFFIC' })
        }
        if (this.view) {
          Row({ space: 14 }) {
            EfCounter({ label: '累计上传', value: this.count(this.view.uploaded, ' B') }).layoutWeight(1)
            EfCounter({ label: '累计下载', value: this.count(this.view.downloaded, ' B') }).layoutWeight(1)
          }.width('100%').alignItems(VerticalAlign.Top)
        } else {
          this.emptyState('连接 VPN 后，这里会显示隧道流量。')
        }
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 10 }) {
        SectionTitle({ title: '最近一次扩展观测', label: 'LATEST EXTENSION SAMPLE' })
        Text(this.observation).fontSize(14).fontFamily('monospace').fontColor($r('app.color.ink'))
        Detail({ value: '记录可能早于本次启动。流量为采样时的累计字节数。' })
        EfAction({ label: '刷新记录', onPress: () => this.refresh() })
      }.alignItems(HorizontalAlign.Start).panel()
    }.width('100%')
  }

  @Builder
  routingOption(label: string, mode: string) {
    EfAction({ label: label, selected: this.dnsReady && this.dns.routing === mode,
      actionEnabled: this.dnsEditable(), onPress: () => this.reviewRouting(mode) }).layoutWeight(1)
  }

  @Builder
  routingPanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: '路由模式', label: 'ROUTING MODE' })
      Detail({ value: `运行模式 / ${this.view ? this.routingLabel(this.view.mode) : '未采样'}` })
      Detail({ value: this.routingSummary() })
      Row({ space: 6 }) {
        this.routingOption('继承', 'follow')
        this.routingOption('规则', 'rule')
        this.routingOption('全局', 'global')
        this.routingOption('直连', 'direct')
      }.width('100%')
      if (this.view || this.dnsLocked || this.vpnAction) {
        Detail({ value: '请先断开 VPN，确认停止后才能保存。' })
      } else if (this.editing) {
        Detail({ value: '请先结束配置编辑。' })
      }
      if (this.routingMessage) {
        Detail({ value: this.routingMessage })
        EfAction({ label: '重新读取本机设置', actionEnabled: !this.busy, onPress: () => this.loadPreferences(true) })
      } else if (this.applyState()) {
        Detail({ value: this.applyState() })
      } else if (this.routingSaved && !this.view) {
        Detail({ value: '已保存到本机，导入配置后连接时使用。' })
      }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  selectionPanel() {
    Column({ space: 10 }) {
      SectionTitle({ title: '下次连接', label: 'SAVED SELECTIONS' })
      if (this.view && !this.boundToLive()) {
        Detail({ value: '当前配置与 VPN 使用的版本不同，不能保存本次选择。' })
      } else if (this.selections?.valid) {
        Detail({ value: (this.openedSlot.startsWith('@') ? '模块候选副本' : this.managed ? this.openedSlot || '托管副本' : '导入文件') + ' / ' +
          (this.selections.names.length ? '已保存 ' + this.selections.names.length + ' 个策略组' : '跟随配置') })
        if (!this.view) {
          ForEach(this.selections.names, (name: string) => {
            Detail({ value: name + ' → ' + this.selections?.member(name) })
          })
        }
      }
      if (this.vpnError && !this.view) { Detail({ value: this.vpnError }) }
      if (this.selectionMessage) { Detail({ value: this.selectionMessage }) }
      if (!this.view && this.selections && (!this.selections.valid || this.selections.names.length > 0)) {
        EfAction({ label: '清除此配置的选择', actionEnabled: !this.dnsLocked && !this.editing && !this.busy && !this.vpnAction,
          onPress: () => this.reviewSelection() })
      }
      if (this.selectionMessage || this.vpnError) {
        EfAction({ label: '重新读取选择', actionEnabled: !this.busy, onPress: () => this.loadSelections() })
      }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  strategy() {
    Column({ space: 16 }) {
      this.routingPanel()
      if (this.imported && !this.sampleOnly) { this.selectionPanel() }
      if (this.view) {
        Column({ space: 10 }) {
          SectionTitle({ title: '策略组', label: 'POLICY GROUPS' })
          TextInput({ placeholder: '搜索策略组或节点', text: this.query }).fieldStyle()
            .accessibilityText('搜索策略组或节点').onChange((value: string) => { this.query = value; })
          EfAction({ label: this.sortRtt ? '延迟顺序' : '配置顺序', selected: this.sortRtt,
            onPress: () => { this.sortRtt = !this.sortRtt; } })
          if (!this.inspecting && this.reply) { Detail({ value: this.reply }) }
          if (this.view.groups.length === 0) {
            this.emptyState('当前运行配置没有策略组。')
          } else if (!this.view.groups.some((g: Group) => this.members(g).length > 0)) {
            this.emptyState('没有匹配的策略组成员，请换一个搜索词。')
          }
        }.alignItems(HorizontalAlign.Start).panel()
        ForEach(this.view.groups, (g: Group) => {
          if (this.members(g).length > 0) {
            Column({ space: 8 }) {
              SectionTitle({ title: g.name })
              Detail({ value: `${g.kind} / 当前 ${g.now}` })
              if (g.kind === 'select' && this.boundToLive() && this.selections?.valid) {
                Detail({ value: '下次连接 / ' + (this.selections.member(g.name) || '跟随配置') })
                if (this.selections.member(g.name) !== g.now) {
                  EfAction({ label: '保存当前成员', actionEnabled: !this.pending && !this.busy && !this.vpnAction,
                    onPress: () => this.reviewSelection(g) })
                }
              }
              ForEach(this.members(g), (m: Member) => {
                Column({ space: 6 }) {
                  Row({ space: 8 }) {
                    Text(m.name).layoutWeight(1).fontWeight(m.name === g.now ? FontWeight.Bold : FontWeight.Medium)
                      .fontColor($r('app.color.ink'))
                    if (m.name === g.now) {
                      Text('已选').fontSize(12).fontWeight(FontWeight.Bold).padding({ left: 8, right: 8, top: 4, bottom: 4 })
                        .fontColor($r('app.color.command')).backgroundColor($r('app.color.accent'))
                    }
                  }.width('100%')
                  Detail({ value: `${m.protocol || '策略成员'} / RTT ${this.latency(m.probe)}` })
                  Detail({ value: `握手 ${this.latency(m.handshake)} / EWMA ${this.latency(m.ewma)}` })
                  if (m.name !== g.now && g.kind === 'select') {
                    EfAction({ label: '临时切换', actionEnabled: !this.pending, onPress: () => this.send('select', g.name, m.name, 0) })
                  }
                }.alignItems(HorizontalAlign.Start).record()
              })
            }.alignItems(HorizontalAlign.Start).panel()
          }
        })
      } else {
        Column({ space: 8 }) {
          SectionTitle({ title: '暂无实时策略', label: 'LIVE POLICY' })
          Detail({ value: this.imported ? this.summary : '请先导入本地配置。' })
          this.emptyState('连接 VPN 后可查看并切换运行时策略。')
        }.alignItems(HorizontalAlign.Start).panel()
      }
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  requestFilter(label: string, value: string, protocol: boolean) {
    EfAction({ label: label, selected: (protocol ? this.requests.protocol : this.requests.outcome) === value,
      onPress: () => {
        this.requests.selected = -1;
        if (protocol) this.requests.protocol = value;
        else this.requests.outcome = value;
      } }).layoutWeight(1)
  }

  @Builder
  requestRows(rows: RequestSample[]) {
    if (!rows.length) {
      this.emptyState(this.requests.rows.length ? '没有符合筛选条件的请求。' : '等待本次连接的新请求。')
    } else {
      ForEach(rows, (row: RequestSample) => {
        Column({ space: 6 }) {
          EfAction({ label: `${new Date(row.unix_ms).toTimeString().slice(0, 8)}  ${row.protocol.toUpperCase()} ` +
            `${row.method ?? ''} / ${requestStatus(row)}`, selected: this.requests.selected === row.seq,
            onPress: () => { this.requests.selected = this.requests.selected === row.seq ? -1 : row.seq; } })
          if (this.requests.selected === row.seq) {
            Detail({ value: requestDetail(row) })
          }
        }.alignItems(HorizontalAlign.Start).width('100%')
      }, (row: RequestSample) => `${row.seq}:${row.status}:${row.upload}:${row.download}`)
    }
  }

  @Builder
  requestPanel() {
    Column({ space: 8 }) {
      SectionTitle({ title: '最近请求', label: 'RECENT REQUESTS' })
      if (this.requests.pending) {
        Detail({ value: this.requests.pending === START_CAPTURE ? '正在确认开启状态…' : '已清除页面记录，正在确认停止状态…' })
      } else if (this.requests.enabled === true) {
        Detail({ value: '本次 VPN 连接已开启观测。停止后清空，重连需重新确认。' })
        EfAction({ label: '停止并清空', onPress: () => this.send(STOP_CAPTURE, '', '', 0) })
        if (this.requests.authorized) {
          Row({ space: 6 }) {
            this.requestFilter('全部协议', '', true)
            this.requestFilter('HTTP', 'http', true)
            this.requestFilter('HTTPS', 'https', true)
          }.width('100%')
          Row({ space: 6 }) {
            this.requestFilter('全部状态', '', false)
            this.requestFilter('HTTP 错误', 'error', false)
            this.requestFilter('未观测', 'unknown', false)
          }.width('100%')
          Detail({ value: 'HTTP 状态码 ≥ 400 为错误。未观测表示仍在等待或无法读取状态码，不代表失败。' })
          Detail({ value: '最近 64 条，点按查看连接和策略详情。' })
          this.requestRows(this.requests.visible())
        }
      } else if (this.requests.enabled === false) {
        Detail({ value: '请求观测已关闭。仅在确认后为本次 VPN 连接记录匿名摘要。' })
        EfAction({ label: '开启请求观测…', actionEnabled: !this.pending && !this.vpnAction,
          onPress: () => this.reviewCapture() })
      } else {
        Detail({ value: '当前 VPN 未提供请求观测状态。' })
      }
      if (this.requests.message) { Detail({ value: this.requests.message }) }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  connections() {
    Column({ space: 16 }) {
      if (this.view) {
        this.requestPanel()
        if (this.inspecting && this.reply) {
          Column({ space: 8 }) {
            SectionTitle({ title: `路由详情 / #${this.inspecting}`, label: 'ROUTE DETAILS' })
            Detail({ value: this.reply })
          }.alignItems(HorizontalAlign.Start).panel()
        }
        Column({ space: 8 }) {
          SectionTitle({ title: `活跃连接 / ${this.view.active ?? this.view.connections.length}`, label: 'ACTIVE CONNECTIONS' })
          Detail({ value: '已有连接沿用建立时出口。' })
          if (this.view.connections.length === 0) {
            this.emptyState('观测到的连接将显示在这里。')
          }
          ForEach(this.view.connections, (c: ConnectionRow) => {
            Column({ space: 6 }) {
              SectionTitle({ title: `${c.host || c.destination_ip || '未知目标'}:${c.destination_port}` })
              Detail({ value: `#${c.id} / ${c.network} / ${c.rule || '规则未知'}` })
              Detail({ value: `连接链 / ${c.chains.join(' ← ') || '—'}` })
              Detail({ value: `节点出口观测 / ${c.exit}` })
              Detail({ value: `↑ ${c.upload} B / ↓ ${c.download} B` })
              EfAction({ label: '查看建立时路由', actionEnabled: !this.pending, onPress: () => this.send('trace', '', '', c.id) })
            }.alignItems(HorizontalAlign.Start).record()
          })
        }.alignItems(HorizontalAlign.Start).panel()
      } else {
        Column({ space: 8 }) {
          SectionTitle({ title: '暂无实时连接数据', label: 'LIVE CONNECTIONS' })
          this.emptyState('收到 VPN 扩展采样后，这里会显示活跃连接。')
        }.alignItems(HorizontalAlign.Start).panel()
      }
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  syncInput(label: string, value: string, masked: boolean, update: (text: string) => void) {
    TextInput({ placeholder: label, text: value }).fieldStyle().accessibilityText(label)
      .type(masked ? InputType.Password : InputType.Normal).showPasswordIcon(false).enableAutoFill(false)
      .copyOption(masked ? CopyOptions.None : CopyOptions.InApp)
      .enabled(!this.busy).onChange((text: string) => {
        if (masked) this.invalidateSync();
        else this.clearCredentials();
        update(text);
      })
  }

  @Builder
  syncPage() {
    Column({ space: 12 }) {
      EfAction({ label: '返回配置', onPress: () => { this.clearCredentials(); this.showSync = false; } })
      Column({ space: 12 }) {
        SectionTitle({ title: '手动同步', label: 'PROFILE SYNC' })
        Detail({ value: '只同步所选副本的 Clash YAML，含注释。请勿写入密钥。拉取先预览，不会切换会话或连接 VPN。' })
        this.syncInput('副本标识 / 1–48 位小写字母、数字、_ 或 -', this.slot, false, (v: string) => {
          this.slot = v;
          this.feedback = '';
        })
        if (this.imported && !this.sampleOnly && !this.managed) {
          EfAction({ label: '从当前配置新建副本', actionEnabled: !!this.slot && !this.busy && !this.view && !this.vpnAction,
            onPress: () => { this.reviewCopy(false, this.slot); } })
        }
        EfAction({ label: '审阅并打开副本', actionEnabled: !!this.slot && !this.busy && !this.view && !this.vpnAction,
          onPress: () => { this.reviewCopy(true, this.slot); } })
        EfAction({ label: '离线撤销上次采用', actionEnabled: !!this.slot && !this.busy && !this.view && !this.vpnAction,
          onPress: () => { this.synchronize('undo'); } })
        if (this.feedback) { Detail({ value: this.feedback }) }
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 12 }) {
        SectionTitle({ title: '远端设置', label: 'REMOTE VAULT' })
        Row({ space: 4 }) {
          EfAction({ label: 'WebDAV', selected: !this.s3, actionEnabled: !this.busy,
            onPress: () => { this.selectProvider(false); } }).layoutWeight(1)
          EfAction({ label: 'S3', selected: this.s3, actionEnabled: !this.busy,
            onPress: () => { this.selectProvider(true); } }).layoutWeight(1)
        }.width('100%')
        this.syncInput(this.s3 ? 'HTTPS 服务端点' : 'HTTPS 文件地址', this.endpoint, false, (v: string) => {
          this.endpoint = v;
        })
        if (this.s3) {
          this.syncInput('区域 / Region', this.region, false, (v: string) => { this.region = v; })
          this.syncInput('存储桶 / Bucket', this.bucket, false, (v: string) => { this.bucket = v; })
          this.syncInput('对象键 / Key', this.objectKey, false, (v: string) => { this.objectKey = v; })
          Row() {
            Detail({ value: '路径式寻址 / Path style' }).layoutWeight(1)
            Toggle({ type: ToggleType.Switch, isOn: this.pathStyle }).enabled(!this.busy)
              .selectedColor($r('app.color.accent')).accessibilityText('路径式寻址')
              .onChange((on: boolean) => { this.pathStyle = on; this.clearCredentials(); })
          }.width('100%')
        }
        Detail({ value: '凭据仅限本次会话。远端路径会保存在本地，请勿包含密钥。' })
        this.syncInput(this.s3 ? 'Access Key ID' : '用户名', this.syncUser, true, (v: string) => { this.syncUser = v; })
        this.syncInput(this.s3 ? 'Secret Access Key' : '服务密码', this.syncSecret, true, (v: string) => { this.syncSecret = v; })
        this.syncInput('独立加密口令', this.vaultPassword, true, (v: string) => { this.vaultPassword = v; })
        if (this.slot) { Detail({ value: `同步副本 / ${this.slot}` }) }
        EfAction({ label: '检查状态', primary: true, actionEnabled: !this.busy,
          onPress: () => { this.synchronize('status'); } })
        Row({ space: 8 }) {
          EfAction({ label: '推送副本', actionEnabled: !this.busy,
            onPress: () => { this.synchronize('push'); } }).layoutWeight(1)
          EfAction({ label: '拉取预览', actionEnabled: !this.busy,
            onPress: () => { this.synchronize('pull'); } }).layoutWeight(1)
        }.width('100%')
        if (this.syncMessage) { Detail({ value: this.syncMessage }) }
        if (this.syncConflict) {
          EfAction({ label: '只读对照远端版本', actionEnabled: !this.busy, onPress: () => { this.synchronize('compare'); } })
        }
        if (this.syncRetry) {
          EfAction({ label: this.syncRetry === 'push' ? '复查远端状态' : '重试', actionEnabled: !this.busy,
            onPress: () => { this.synchronize(this.syncRetry === 'push' ? 'status' : this.syncRetry); } })
        }
      }.alignItems(HorizontalAlign.Start).panel()
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  moduleActions(row: ModuleRow, count: number) {
    Row({ space: 6 }) {
      EfAction({ label: row.enabled ? '停用' : '启用', onPress: () => this.reviewModule(
        { op: 'enable', index: row.index, enabled: !row.enabled }, `${row.enabled ? '停用' : '启用'}模块 ${row.index + 1}`)
      }).layoutWeight(1)
      EfAction({ label: '替换', onPress: () => this.beginModuleInput(false, row.index) }).layoutWeight(1)
      EfAction({ label: '移除', onPress: () => this.reviewModule({ op: 'remove', index: row.index },
        `移除模块 ${row.index + 1} / ${row.digest.slice(0, 12)}`) }).layoutWeight(1)
    }.width('100%')
    EfAction({ label: `远程更新模块 ${row.index + 1}`, onPress: () => this.beginModuleInput(true, row.index) })
    if (count > 1) {
      Row({ space: 6 }) {
        EfAction({ label: '上移', actionEnabled: row.index > 0, onPress: () => this.reviewModule(
          { op: 'move', index: row.index, to: row.index - 1 }, `模块 ${row.index + 1} 移至第 ${row.index} 位`)
        }).layoutWeight(1)
        EfAction({ label: '下移', actionEnabled: row.index + 1 < count, onPress: () => this.reviewModule(
          { op: 'move', index: row.index, to: row.index + 1 }, `模块 ${row.index + 1} 移至第 ${row.index + 2} 位`)
        }).layoutWeight(1)
      }.width('100%')
    }
  }

  @Builder
  moduleRows(list: ModuleList, preview: boolean) {
    Detail({ value: `${list.rows.length} 个模块 / 越靠后优先级越高` })
    ForEach(list.rows, (row: ModuleRow) => {
      Divider().color($r('app.color.outline'))
      Detail({ value: row.summary })
      if (!preview) { this.moduleActions(row, list.rows.length) }
    }, (row: ModuleRow): string => `${list.revision}:${row.index}`)
  }

  @Builder
  moduleInput() {
    SectionTitle({ title: this.moduleRemote ? (this.moduleTarget < 0 ? '远程添加' : `远程更新模块 ${this.moduleTarget + 1}`) :
      (this.moduleTarget < 0 ? '导入模块' : `替换模块 ${this.moduleTarget + 1}`) })
    Detail({ value: '原文和参数以明文存放在应用私有目录。新增默认停用；更新保留启用状态，替换全部参数。' })
    if (this.moduleRemote) {
      Detail({ value: '仅限 HTTPS 公网域名，端口 443，最多 8192 字节。地址不能包含凭据、查询或片段。地址不会保存。' })
      TextInput({ text: this.moduleSource, placeholder: 'HTTPS 模块地址' })
        .fieldStyle().type(InputType.Password).enableAutoFill(false).copyOption(CopyOptions.InApp)
        .accessibilityText('远程模块 HTTPS 地址').enabled(!this.busy)
        .onChange((text: string) => {
          if (this.moduleRemote && !this.remoteReview && !this.busy) this.moduleSource = text;
        })
    } else {
      TextArea({ text: this.moduleSource, placeholder: 'Surge 或 Egern 模块原文，最多 1 MiB' })
        .width('100%').height(200).borderRadius(0).fontColor($r('app.color.ink')).backgroundColor($r('app.color.tint'))
        .accessibilityText('本地模块原文').enableAutoFill(false).copyOption(CopyOptions.InApp)
        .onChange((text: string) => {
          if (this.moduleForm && !this.moduleRemote && !this.modulePreview) this.moduleSource = text;
        })
    }
    TextArea({ text: this.moduleArgs, placeholder: '可选参数，每行一组：名称=值' })
      .width('100%').height(96).borderRadius(0).fontColor($r('app.color.ink')).backgroundColor($r('app.color.tint'))
      .accessibilityText('模块参数').enableAutoFill(false).copyOption(CopyOptions.InApp)
      .enabled(!this.busy).onChange((text: string) => {
        if (this.moduleForm && !this.modulePreview && !this.remoteReview && !this.busy) this.moduleArgs = text;
      })
    EfAction({ label: this.moduleRemote ? (this.busy ? '正在下载…' : '下载并预览') : '预览模块',
      primary: true, actionEnabled: !!this.moduleSource && !this.busy, onPress: () => this.reviewImport() })
    EfAction({ label: '放弃输入', actionEnabled: !this.busy, onPress: () => this.clearModuleInput() })
  }

  @Builder
  rewritePanel() {
    Divider().color($r('app.color.outline'))
    SectionTitle({ title: '离线重写', label: 'OFFLINE REWRITES' })
    Detail({ value: '仅检查本配置已保存并启用的模块。不发送请求、不读取映射文件、不解密 HTTPS。' })
    TextInput({ text: this.rewriteUrl, placeholder: '试匹配地址（HTTP 或 HTTPS）' })
      .fieldStyle().type(InputType.Password).enableAutoFill(false).copyOption(CopyOptions.InApp)
      .accessibilityText('试匹配地址，不含用户信息，最多 8192 字节')
      .onChange((text: string) => {
        if (this.showModules && !this.moduleForm && !this.modulePreview) {
          this.rewrite.clear();
          this.rewriteUrl = text;
        }
      })
    Row({ space: 6 }) {
      EfAction({ label: '重写检查', actionEnabled: !this.rewrite.pending,
        onPress: () => this.checkRewrite(false) }).layoutWeight(1)
      EfAction({ label: '试匹配', actionEnabled: !this.rewrite.pending && !!this.rewriteUrl,
        onPress: () => this.checkRewrite(true) }).layoutWeight(1)
    }.width('100%')
    if (this.rewrite.pending) {
      Detail({ value: '正在离线检查…' })
    } else if (this.rewrite.message) {
      Detail({ value: this.rewrite.message })
    }
    Divider().color($r('app.color.outline'))
  }

  @Builder
  modulePage() {
    Column({ space: 12 }) {
      SectionTitle({ title: '本地模块', label: 'LOCAL MODULES' })
      Detail({ value: '仅规则和主机映射参与离线合成。脚本、重写与 MITM 均不生效。' })
      if (this.moduleMessage) { Detail({ value: this.moduleMessage }) }
      if (this.feedback) { Detail({ value: this.feedback }) }
      if (this.modulePreview) {
        SectionTitle({ title: this.moduleTitle })
        Detail({ value: '以下为操作后的列表，尚未保存。' })
        this.moduleRows(this.modulePreview, true)
        if (this.moduleRemote) {
          Detail({ value: '确认时将再次下载。来源、内容、参数、模块库或配置改变后需重新预览。保存不会切换当前配置。' })
        }
        EfAction({ label: this.moduleRemote ? (this.busy ? '正在核对…' : '再次下载并确认保存') :
          (this.moduleReview?.render ? '确认生成候选' : '确认保存模块库'), primary: true,
          actionEnabled: !this.busy, onPress: () => this.confirmModule() })
        EfAction({ label: '取消预览', actionEnabled: !this.busy, onPress: () => this.cancelModulePreview() })
      } else if (this.moduleForm) {
        this.moduleInput()
      } else {
        EfAction({ label: '返回配置', onPress: () => { this.clearModuleInput(); this.showModules = false; } })
        EfAction({ label: '重新读取模块库', onPress: () => this.loadModules() })
        if (this.moduleList) {
          Row({ space: 6 }) {
            EfAction({ label: '导入本地模块', actionEnabled: this.moduleList.rows.length < 64,
              onPress: () => this.beginModuleInput(false, -1) }).layoutWeight(1)
            EfAction({ label: '远程添加', actionEnabled: this.moduleList.rows.length < 64,
              onPress: () => this.beginModuleInput(true, -1) }).layoutWeight(1)
          }.width('100%')
          Row({ space: 6 }) {
            EfAction({ label: '离线回滚模块库', actionEnabled: this.moduleList.rollback,
              onPress: () => this.reviewModule({ op: 'rollback' }, '回滚到上次模块库') }).layoutWeight(1)
            EfAction({ label: '预览离线候选', primary: true,
              onPress: () => this.reviewModule({ op: 'render' }, '生成离线候选') }).layoutWeight(1)
          }.width('100%')
          if (this.hasCandidate) {
            EfAction({ label: '审阅并打开已保存的候选副本', onPress: () => this.reviewCopy(true, '@' + this.sourceScope, true) })
          }
          this.rewritePanel()
          this.moduleRows(this.moduleList, false)
        }
      }
    }.alignItems(HorizontalAlign.Start).width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  feedControls(row: SubscriptionRow) {
    if (row.selected) {
      Row({ space: 8 }) {
        EfAction({ label: '刷新 / 重试', actionEnabled: !this.refreshingFeed,
          onPress: () => { this.refreshFeed(row.scope, false); } }).layoutWeight(1)
        EfAction({ label: row.automatic ? '停止自动更新' : '开启自动更新', selected: row.automatic,
          onPress: () => {
            try {
              this.subscriptions?.toggle(row.scope);
              this.syncFeeds();
              this.subscriptionMessage = '';
            } catch {
              this.subscriptionMessage = '自动更新设置未保存。';
            }
          } }).layoutWeight(1)
      }.width('100%')
      if (row.candidate) {
        EfAction({ label: `审阅候选 / ${row.candidate.slice(0, 10)}`, primary: true,
          actionEnabled: !this.busy && !this.view && !this.vpnAction && !this.refreshingFeed,
          onPress: () => this.reviewFeed(row.scope, row.candidate, true) })
      }
      if (row.confirmed) {
        EfAction({ label: `打开已确认版 / ${row.confirmed.slice(0, 10)}` + (row.confirmed === row.good ? ' · 已验证' : ''),
          actionEnabled: !this.busy && !this.view && !this.vpnAction && !this.refreshingFeed,
          onPress: () => this.reviewFeed(row.scope, row.confirmed, false) })
      }
      if (row.good && row.good !== row.confirmed) {
        EfAction({ label: `回退到上次连接版 / ${row.good.slice(0, 10)}`,
          actionEnabled: !this.busy && !this.view && !this.vpnAction && !this.refreshingFeed,
          onPress: () => this.reviewFeed(row.scope, row.good, false) })
      }
      if (row.previous && row.previous !== row.good) {
        EfAction({ label: `回退到上一版 / ${row.previous.slice(0, 10)}`,
          actionEnabled: !this.busy && !this.view && !this.vpnAction && !this.refreshingFeed,
          onPress: () => this.reviewFeed(row.scope, row.previous, false) })
      }
      Row({ space: 8 }) {
        EfAction({ label: '清除手选策略', actionEnabled: !this.busy && !this.view && !this.vpnAction,
          onPress: () => this.resetFeedSelections(row.scope) }).layoutWeight(1)
        EfAction({ label: '移除订阅', onPress: () => this.removeFeed(row.scope) }).layoutWeight(1)
      }.width('100%')
    }
  }

  @Builder
  probePanel() {
    Column({ space: 10 }) {
      SectionTitle({ title: '定期测速', label: 'VPN HEALTH' })
      if (this.probes.enabled === undefined) {
        Detail({ value: this.view ? '当前版本不支持定期测速。' : '默认关闭。连接 VPN 后可为本次连接授权。' })
      } else if (!this.probes.enabled && !this.probes.eligible) {
        Detail({ value: '未开启。当前连接没有可测自动组。' })
      } else {
        Detail({ value: PROBE_NOTICE })
        EfAction({ label: this.probes.enabled ? '停止本次测速' : '仅本次连接开启测速', selected: this.probes.enabled === true,
          actionEnabled: !this.pending && !this.vpnAction && !this.busy, onPress: () => this.changeProbes() })
      }
      if (this.probes.message) { Detail({ value: this.probes.message }) }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  subscriptionPanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: 'Clash 订阅', label: 'SUBSCRIPTIONS' })
      Detail({ value: '最多 8 个 HTTPS 域名地址，限 443 端口，最多 8192 个 ASCII 字符。可含查询参数，不支持用户信息、片段或跳转。' })
      TextInput({ text: this.subscriptionInput, placeholder: 'HTTPS 订阅地址' }).fieldStyle()
        .type(InputType.Password).showPasswordIcon(false).enableAutoFill(false).copyOption(CopyOptions.None)
        .accessibilityText('HTTPS 订阅地址')
        .onChange((text: string) => { this.subscriptionInput = text; })
      EfAction({ label: '添加订阅', actionEnabled: !!this.subscriptionInput && !!this.subscriptions,
        onPress: () => this.addFeed() })
      Detail({ value: '地址仅存本机安全存储，不可用时该订阅仅保留到转入后台。自动更新默认关闭，开启后仅在前台每小时检查一次，使用应用自身网络，不经过本应用 VPN。只下载校验，不自动导入。' })
      if (this.feeds.length) {
        Detail({ value: '切换来源不会切换连接。请断开 VPN 后审阅并确认导入。待审阅内容仅在内存中保留。' })
      }
      if (this.subscriptionMessage) { Detail({ value: this.subscriptionMessage }) }
      ForEach(this.feeds, (row: SubscriptionRow) => {
        EfAction({ label: `订阅 ${row.scope.slice(0, 8)} / ${row.automatic ? '自动' : '手动'}`, selected: row.selected,
          onPress: () => {
            this.subscriptions?.select(row.scope);
            this.subscriptionEpoch++;
            this.subscriptionMessage = '';
            this.syncFeeds();
          } })
        Detail({ value: (row.secure ? '本机安全存储' : '仅本次前台会话') + ' · ' + row.health })
        this.feedControls(row)
      }, (row: SubscriptionRow): string => JSON.stringify(row))
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  profilePage() {
    Column({ space: 12 }) {
      this.subscriptionPanel()
      this.probePanel()
      Column({ space: 12 }) {
        SectionTitle({ title: '本地 Clash YAML', label: 'LOCAL CLASH YAML' })
        EfAction({ label: '工具与设置', onPress: () => this.openTools() })
        if (this.imported) {
          Detail({ value: this.summary })
          if (this.feeds.some((row: SubscriptionRow): boolean => row.scope === this.sourceScope)) {
            Detail({ value: `当前导入来源 / 订阅 ${this.sourceScope.slice(0, 8)} · ${this.sourceRevision.slice(0, 10)}` })
          }
          if (this.applyState()) { Detail({ value: this.applyState() }) }
          if (this.managed) {
            Detail({ value: (this.openedSlot.startsWith('@') ? '模块候选副本' : this.openedSlot ?
              `同步副本 / ${this.openedSlot}` : '当前为托管副本') + '。连接时不替换导入文件。' })
          } else if (!this.sampleOnly) {
            EfAction({ label: '保存为托管副本', actionEnabled: !this.busy && !this.view && !this.vpnAction,
              onPress: () => { this.reviewCopy(false); } })
          }
          if (!this.sampleOnly && !this.openedSlot.startsWith('@')) {
            EfAction({ label: '本地模块', actionEnabled: !this.busy && !this.view && !this.vpnAction,
              onPress: () => this.loadModules() })
          }
          EfAction({ label: '编辑源文本', actionEnabled: !this.busy && !this.view && !this.vpnAction,
            onPress: () => { this.beginEdit(); } })
        } else {
          this.emptyState('通过检查的本地配置会显示在这里。')
        }
        EfAction({ label: '重新打开托管副本', actionEnabled: !this.busy && !this.view && !this.vpnAction,
          onPress: () => { this.reviewCopy(true); } })
        EfAction({ label: '手动同步 / WebDAV · S3', actionEnabled: !this.busy, onPress: () => {
          this.feedback = '';
          this.showSync = true;
        } })
        Detail({ value: '文件上限为 8 MiB。已有配置需确认差异后替换。' })
        EfAction({ label: '导入配置', actionEnabled: !this.busy && !this.view && !this.vpnAction,
          primary: true, onPress: () => { this.choose(); } })
        if (!this.imported) {
          EfAction({ label: '打开示例配置', actionEnabled: !this.busy, onPress: () => { this.openSample(); } })
        }
        if (this.feedback) { Detail({ value: this.feedback }) }
      }.alignItems(HorizontalAlign.Start).panel()
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  ruleControl(field: EditField, version: number) {
    if (field.rule) {
      Text(field.rule).width('100%').fontSize(14).fontColor($r('app.color.ink')).privacySensitive(true)
    }
    TextInput({ text: this.fieldInput, placeholder: '完整的单行规则' }).fieldStyle()
      .accessibilityText('新规则').enableAutoFill(false).copyOption(CopyOptions.InApp).enabled(!this.destination)
      .onChange((value: string) => {
        if (version === this.pageVersion && this.selectedPath === field.path) this.fieldInput = value;
      })
    Row({ space: 6 }) {
      if (field.kind !== 'append') {
        EfAction({ label: '替换此条', actionEnabled: !!this.fieldInput,
          onPress: () => this.patchField(field, this.fieldInput, version) }).layoutWeight(1)
      }
      EfAction({ label: field.kind === 'append' ? '添加到末尾' : '在此条前插入', actionEnabled: !!this.fieldInput,
        onPress: () => this.patchField(field, this.fieldInput, version, 'insert') }).layoutWeight(1)
    }.width('100%')
    if (field.kind !== 'append') {
      if (this.fieldTotal > 1) {
        Row({ space: 6 }) {
          TextInput({ text: this.destination, placeholder: `目标序号 1–${this.fieldTotal}` }).fieldStyle()
            .type(InputType.Number).accessibilityText('移动后的规则序号').enabled(!this.fieldInput).layoutWeight(1)
            .onChange((value: string) => {
              if (version === this.pageVersion && this.selectedPath === field.path) this.destination = value;
            })
          EfAction({ label: '移动到此序号', actionEnabled: /^[1-9]\d*$/.test(this.destination) &&
            Number(this.destination) <= this.fieldTotal && field.path !== `rule.${Number(this.destination) - 1}`,
            onPress: () => this.patchField(field, String(Number(this.destination) - 1), version, 'move') }).layoutWeight(1)
        }.width('100%')
      }
      EfAction({ label: '删除此条', actionEnabled: !this.destination && !this.fieldInput, onPress: () => {
        AlertDialog.show({
          title: `删除${field.label}？`, message: '仅修改当前草稿。',
          primaryButton: { value: '取消', action: () => {} },
          secondaryButton: { value: '确认删除', action: () => this.patchField(field, 'delete', version, 'delete') }
        });
      } })
    }
  }

  @Builder
  fieldControl(field: EditField, version: number) {
    Column({ space: 12 }) {
      SectionTitle({ title: field.label })
      if (this.ruleView) {
        this.ruleControl(field, version)
      } else if (field.kind === 'bool') {
        Row({ space: 4 }) {
          EfAction({ label: '开启', onPress: () => this.patchField(field, 'true', version) }).layoutWeight(1)
          EfAction({ label: '关闭', onPress: () => this.patchField(field, 'false', version) }).layoutWeight(1)
        }.width('100%')
      } else if (field.kind === 'mode') {
        Row({ space: 4 }) {
          EfAction({ label: '规则', onPress: () => this.patchField(field, 'rule', version) }).layoutWeight(1)
          EfAction({ label: '全局', onPress: () => this.patchField(field, 'global', version) }).layoutWeight(1)
          EfAction({ label: '直连', onPress: () => this.patchField(field, 'direct', version) }).layoutWeight(1)
        }.width('100%')
      } else if (field.kind === 'dns-mode') {
        EfAction({ label: '虚拟地址（fake-ip）', onPress: () => this.patchField(field, 'fake-ip', version) })
        EfAction({ label: '真实地址（redir-host）', onPress: () => this.patchField(field, 'redir-host', version) })
      } else if (field.kind === 'level') {
        Select([{ value: 'debug' }, { value: 'info' }, { value: 'warning' }, { value: 'error' }, { value: 'silent' }])
          .value('写入新级别').fontColor($r('app.color.ink')).backgroundColor($r('app.color.tint'))
          .onSelect((index: number, value?: string) => { if (value) this.patchField(field, value, version); })
      } else {
        TextInput({ text: this.fieldInput, placeholder: field.kind === 'port' ? '1–65535' :
          field.kind === 'server' ? '域名或 IP 地址' : field.kind === 'member' ? '节点或策略组名称' : '完整的单行规则' })
          .fieldStyle().type(field.kind === 'port' ? InputType.Number : InputType.Normal)
          .accessibilityText(field.label + '新值')
          .onChange((s: string) => {
            if (version === this.pageVersion && field.path === this.selectedPath) this.fieldInput = s;
          })
        EfAction({ label: '写入草稿', actionEnabled: this.fieldInput.length > 0,
          onPress: () => this.patchField(field, this.fieldInput, version) })
      }
      EfAction({ label: '返回列表', onPress: () => {
        if (version === this.pageVersion) this.showPage(this.fieldOffset);
      } })
    }.width('100%')
  }

  @Builder
  fieldEntry(field: EditField, version: number) {
    Column({ space: 4 }) {
      if (field.rule) {
        Text(field.rule).width('100%').fontSize(14).fontColor($r('app.color.ink')).maxLines(3)
          .textOverflow({ overflow: TextOverflow.Ellipsis }).privacySensitive(true)
      }
      EfAction({ label: field.label, onPress: () => {
        if (version !== this.pageVersion || this.selectedPath) return;
        this.selectedPath = field.path;
        this.feedback = '新值仅写入草稿。';
      } })
    }.width('100%')
  }

  @Builder
  pageNavigation(version: number) {
    Row({ space: 8 }) {
      EfAction({ label: '上一页', actionEnabled: this.fieldOffset > 0, onPress: () => {
        if (version === this.pageVersion && !this.selectedPath) this.showPage(this.fieldOffset - PAGE_SIZE);
      } }).layoutWeight(1)
      Detail({ value: `${this.fieldOffset / PAGE_SIZE + 1} / ${Math.ceil(this.fieldTotal / PAGE_SIZE)}` })
      EfAction({ label: '下一页', actionEnabled: this.fieldOffset + PAGE_SIZE < this.fieldTotal, onPress: () => {
        if (version === this.pageVersion && !this.selectedPath) this.showPage(this.fieldOffset + PAGE_SIZE);
      } }).layoutWeight(1)
    }.width('100%')
  }

  @Builder
  fieldEditor() {
    if (this.selectedPath) {
      Scroll() {
        Column() {
          ForEach(this.fields, (item: EditField) => {
            if (item.path === this.selectedPath) {
              this.fieldControl(item, this.pageVersion)
            }
          }, (item: EditField): string => `${this.pageVersion}:${item.path}`)
        }.width('100%')
      }.layoutWeight(1).width('100%')
    } else {
      if (this.fieldTotal > PAGE_SIZE) {
        ForEach([this.pageVersion], (version: number) => {
          this.pageNavigation(version)
        }, (version: number): string => String(version))
      }
      List({ space: 6 }) {
        ForEach(this.fields, (item: EditField) => {
          ListItem() {
            this.fieldEntry(item, this.pageVersion)
          }
        }, (item: EditField): string => `${this.pageVersion}:${item.path}`)
      }.width('100%').layoutWeight(1)
    }
  }

  @Builder
  sourceEditor() {
    Column({ space: 12 }) {
      SectionTitle({ title: this.comparison ? '替换预览' : '编辑草稿', label: 'CLASH YAML' })
      Detail({ value: this.feedback })
      if (this.comparison) {
        Scroll() {
          Detail({ value: this.comparison }).width('100%')
        }.layoutWeight(1).width('100%')
        EfAction({ label: '继续编辑', onPress: () => {
          this.edit?.invalidate();
          this.comparison = '';
          this.feedback = '草稿尚未应用。';
        } })
        if (this.managed) { Detail({ value: PLAINTEXT }) }
        EfAction({ label: this.managed ? '确认更新托管副本' : '确认应用', primary: true, onPress: () => { this.resolveEdit(true); } })
        EfAction({ label: '保留原配置', onPress: () => { this.resolveEdit(false); } })
      } else {
        Row({ space: 8 }) {
          EfAction({ label: '放弃编辑', onPress: () => { this.resolveEdit(false); } }).layoutWeight(1)
          EfAction({ label: '校验并比较', primary: true, onPress: () => { this.previewEdit(); } }).layoutWeight(1)
        }.width('100%')
        Row({ space: 4 }) {
          EfAction({ label: '源文本', selected: !this.fieldView,
            onPress: () => { if (this.fieldView) { this.fieldView = false; this.resetFields(); } } }).layoutWeight(1)
          EfAction({ label: '字段', selected: this.fieldView && !this.ruleView,
            onPress: () => { if (!this.fieldView || this.ruleView) this.showPage(0, false); } }).layoutWeight(1)
          EfAction({ label: '规则', selected: this.fieldView && this.ruleView,
            onPress: () => { if (!this.fieldView || !this.ruleView) this.showPage(0, true); } }).layoutWeight(1)
          if (this.undo) {
            EfAction({ label: '撤销', onPress: () => this.undoField() }).layoutWeight(1)
          }
        }.width('100%')
        if (this.fieldView) {
          this.fieldEditor()
        } else {
          ForEach([this.pageVersion], (version: number) => {
            TextArea({ text: this.draft }).layoutWeight(1).width('100%').fontFamily('monospace')
              .fontColor($r('app.color.ink')).backgroundColor($r('app.color.surface')).borderRadius(0)
              .accessibilityText('配置源文本')
              .onChange((text: string) => {
                if (version === this.pageVersion && !this.fieldView && !this.comparison) this.changeDraft(text);
              })
          }, (version: number): string => String(version))
        }
      }
    }.padding(16).width('100%').height('100%').constraintSize({ maxWidth: 720 })
  }

  @Builder
  themeOption(label: string, mode: string) {
    EfAction({ label: label, selected: this.appearance === mode, onPress: () => this.applyTheme(mode) }).layoutWeight(1)
  }

  @Builder
  nodeMode(label: string, mode: string) {
    EfAction({ label: label, selected: this.dnsReady && this.dns.outbound === mode, actionEnabled: this.dnsEditable(),
      onPress: () => this.saveDns(this.dns.mode, this.dns.upstreams, false, mode) }).layoutWeight(1)
  }

  @Builder
  dnsMode(label: string, mode: string) {
    EfAction({ label: label, selected: this.dnsReady && this.dns.mode === mode, actionEnabled: this.dnsEditable(),
      onPress: () => this.saveDns(mode, this.dns.upstreams, false) }).layoutWeight(1)
  }

  @Builder
  dnsChoice(label: string, type: string) {
    EfAction({ label: label, selected: this.dnsType === type, actionEnabled: !this.dnsPending,
      onPress: () => {
        this.dnsType = type;
        this.dnsReply = '';
      } }).layoutWeight(type === 'reverse' ? 2 : 1)
  }

  @Builder
  dnsLookup() {
    Column({ space: 12 }) {
      SectionTitle({ title: 'DNS 查询', label: 'DNS LOOKUP' })
      Row({ space: 6 }) {
        this.dnsChoice('A', 'A')
        this.dnsChoice('AAAA', 'AAAA')
        this.dnsChoice('Fake-IP 反查', 'reverse')
      }.width('100%')
      TextInput({ text: this.dnsName, placeholder: this.dnsType === 'reverse' ? 'Fake-IP 地址' : '域名' })
        .fieldStyle().enabled(!this.dnsPending)
        .accessibilityText(this.dnsType === 'reverse' ? '待反查的 Fake-IP 地址' : '待查询的域名')
        .onChange((value: string) => {
          this.dnsName = value;
          this.dnsReply = '';
        })
      EfAction({ label: this.dnsPending ? '查询中…' : (this.dnsType === 'reverse' ? '反查映射' : '查询地址'),
        primary: true, actionEnabled: !!this.view && !this.vpnAction && !this.pending && !!this.dnsName.trim(),
        onPress: () => this.lookupDns() })
      if (!this.view) {
        Detail({ value: '连接 VPN 后可查询当前运行配置的 DNS。' })
      } else if (this.dnsReply) {
        Text(this.dnsReply).fontSize(14).fontColor($r('app.color.ink')).width('100%').copyOption(CopyOptions.InApp)
      }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  advancedChoice(label: string, value: string) {
    EfAction({ label: label, selected: this.advancedSaved === value,
      actionEnabled: this.dnsEditable(), onPress: () => this.saveAdvanced(value) }).layoutWeight(1)
  }

  @Builder
  advancedDns() {
    Divider().color($r('app.color.outline'))
    Text('高级 DNS').fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
    Select(DNS_FIELDS).selected(this.dnsIndex).value(DNS_FIELDS[this.dnsIndex].value)
      .width('100%').height(48).borderRadius(0).backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
      .accessibilityText('高级 DNS 设置项，' + DNS_FIELDS[this.dnsIndex].value)
      .enabled(this.dnsReady && this.advancedText === (this.advancedSaved ?? ''))
      .onSelect((index: number) => this.readAdvanced(index))
    Detail({ value: DNS_FIELDS[this.dnsIndex].key + (this.advancedSaved === undefined ? ' / 跟随配置' :
      (this.advancedSaved === '' ? ' / 本机已设置，内容为空或已隐藏' : ' / 本机自定义')) })
    if (DNS_FIELDS[this.dnsIndex].hint) {
      TextArea({ text: this.advancedText, placeholder: DNS_FIELDS[this.dnsIndex].hint })
        .width('100%').height(100).borderRadius(0).backgroundColor($r('app.color.surface'))
        .fontColor($r('app.color.ink')).placeholderColor($r('app.color.secondary'))
        .border({ width: 1, color: $r('app.color.outline') })
        .accessibilityText(DNS_FIELDS[this.dnsIndex].value + '，' + DNS_FIELDS[this.dnsIndex].hint)
        .enabled(this.dnsEditable()).onChange((text: string) => {
          this.advancedText = text;
          this.dnsMessage = '';
        })
      if (this.advancedText !== (this.advancedSaved ?? '')) {
        Row({ space: 6 }) {
          EfAction({ label: '保存此项', primary: true, actionEnabled: this.dnsEditable() && !!this.advancedText.trim(),
            onPress: () => this.saveAdvanced(this.advancedText) }).layoutWeight(1)
          EfAction({ label: '放弃输入', onPress: () => this.readAdvanced(this.dnsIndex) }).layoutWeight(1)
        }.width('100%')
      }
    } else {
      Row({ space: 6 }) {
        if (DNS_FIELDS[this.dnsIndex].key === 'dns.enhanced-mode') {
          this.advancedChoice('fake-ip', 'fake-ip')
          this.advancedChoice('redir-host', 'redir-host')
        } else {
          this.advancedChoice('开', 'true')
          this.advancedChoice('关', 'false')
        }
      }.width('100%')
    }
    EfAction({ label: '此项跟随配置', selected: this.advancedSaved === undefined,
      actionEnabled: this.dnsEditable() && this.advancedSaved !== undefined, onPress: () => this.saveAdvanced() })
  }

  @Builder
  dnsPanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: '本机 DNS', label: 'LOCAL DNS' })
      Detail({ value: '适用于所有配置，仅保存在本机，不随订阅同步。' })
      if (this.dnsLocked || this.view || this.vpnAction) {
        Detail({ value: 'VPN 运行中或状态未确认，断开后才能修改 DNS。' })
      }
      Text('节点 IPv6').fontColor($r('app.color.ink'))
      Row({ space: 6 }) {
        this.nodeMode('跟随配置', 'follow')
        this.nodeMode('开', 'on')
        this.nodeMode('关', 'off')
      }.width('100%')
      Text('DNS AAAA 解析').fontColor($r('app.color.ink'))
      Row({ space: 6 }) {
        this.dnsMode('跟随配置', 'follow')
        this.dnsMode('开', 'on')
        this.dnsMode('关', 'off')
      }.width('100%')
      Text('自定义上游（每行一个）').fontColor($r('app.color.ink'))
      TextArea({ text: this.dnsDraft, placeholder: 'https://1.1.1.1/dns-query' })
        .width('100%').height(100).borderRadius(0).backgroundColor($r('app.color.surface'))
        .fontColor($r('app.color.ink')).placeholderColor($r('app.color.secondary'))
        .border({ width: 1, color: $r('app.color.outline') }).accessibilityText('自定义 DNS 上游，每行一个')
        .enabled(this.dnsEditable()).onChange((text: string) => {
          this.dnsDraft = text;
          this.dnsMessage = '';
        })
      Row({ space: 6 }) {
        EfAction({ label: '保存上游', primary: true, actionEnabled: this.dnsEditable() && this.dnsDraft.trim().length > 0,
          onPress: () => this.saveDns(this.dns.mode, this.dnsDraft.trim().replace(/\r\n/g, '\n'), true) }).layoutWeight(1)
        EfAction({ label: '清除上游', actionEnabled: this.dnsEditable() && (this.dns.upstreams.length > 0 || this.dnsDraft.length > 0),
          onPress: () => this.saveDns(this.dns.mode, '', true) }).layoutWeight(1)
      }.width('100%')
      if (this.dnsReady) {
        Detail({ value: (this.dns.upstreams ? '上游：本机自定义' : '上游：跟随配置') +
          (this.dns.upstreams && !this.dns.upstreamDraft() ? ' / 已隐藏地址，保存将替换所有上游' : '') +
          (this.dnsDraft !== this.dns.upstreamDraft() ? ' / 输入尚未保存' : '') })
        this.advancedDns()
      }
      if (this.dnsMessage) { Detail({ value: this.dnsMessage }) }
      if (this.dnsMessage === SETTINGS_CONFLICT) {
        EfAction({ label: '放弃输入并重新读取', actionEnabled: !this.busy, onPress: () => this.loadPreferences() })
      }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  overrideChoice(label: string, value: string) {
    EfAction({ label: label, selected: this.overrideSaved === value, actionEnabled: this.dnsEditable(),
      onPress: () => this.reviewOverride(value) }).layoutWeight(1)
  }

  @Builder
  overrideEditor(field: OverrideField) {
    if (field.key !== 'allow-lan') {
      Detail({ value: field.key + (this.overrideSaved === undefined ? ' / 跟随配置' : ' / 本机覆写') })
    }
    if (this.savedPreview) {
      Detail({ value: '合成值 / ' + this.savedPreview.candidates[field.key] })
    }
    Detail({ value: field.scope })
    if (field.hint) {
      if (field.key === 'sniffer.skip-domain') {
        if (this.overrideSaved === '') {
          Detail({ value: '本机列表为空或内容已隐藏。' })
        }
        TextArea({ text: this.overrideText, placeholder: field.hint })
          .width('100%').height(100).borderRadius(0).backgroundColor($r('app.color.surface'))
          .fontColor($r('app.color.ink')).placeholderColor($r('app.color.secondary'))
          .border({ width: 1, color: $r('app.color.outline') }).accessibilityText(field.value + '，' + field.hint)
          .enabled(this.dnsEditable()).onChange((text: string) => { this.overrideText = text; this.overrideMessage = ''; })
      } else {
        TextInput({ text: this.overrideText, placeholder: field.hint }).fieldStyle()
          .accessibilityText(field.value + '，' + field.hint).enabled(this.dnsEditable())
          .onChange((text: string) => { this.overrideText = text; this.overrideMessage = ''; })
      }
      Row({ space: 6 }) {
        EfAction({ label: field.key === 'sniffer.skip-domain' && !this.overrideText ? '预览空列表' : '预览此项',
          primary: true, actionEnabled: this.dnsEditable() && (!!this.overrideText || field.key === 'sniffer.skip-domain'),
          onPress: () => this.reviewOverride(this.overrideText) }).layoutWeight(1)
        EfAction({ label: '放弃输入', actionEnabled: this.overrideText !== (this.overrideSaved ?? ''),
          onPress: () => this.readOverride(this.overrideIndex) }).layoutWeight(1)
      }.width('100%')
    } else if (field.key === 'log-level') {
      Select(LEVEL_OPTIONS).value(this.overrideSaved ?? '选择日志级别')
        .width('100%').height(48).borderRadius(0).backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
        .accessibilityText('日志级别').enabled(this.dnsEditable())
        .onSelect((index: number) => this.reviewOverride(LOG_LEVELS[index]))
    } else {
      Row({ space: 6 }) {
        if (field.key === 'sniffer.protocols') {
          this.overrideChoice('TLS', 'tls')
          this.overrideChoice('HTTP', 'http')
          this.overrideChoice('两者', this.overrideSaved === 'http,tls' ? 'http,tls' : 'tls,http')
        } else if (field.key === 'allow-lan') {
          this.overrideChoice('仅本机', 'false')
          EfAction({ label: '跟随订阅', selected: this.overrideSaved === undefined,
            actionEnabled: this.dnsEditable() && this.overrideSaved !== undefined,
            onPress: () => this.reviewOverride() }).layoutWeight(1)
        } else {
          this.overrideChoice('开', 'true')
          this.overrideChoice('关', 'false')
        }
      }.width('100%')
    }
    if (field.key !== 'allow-lan') {
      EfAction({ label: '此项跟随配置', selected: this.overrideSaved === undefined,
        actionEnabled: this.dnsEditable() && this.overrideSaved !== undefined, onPress: () => this.reviewOverride() })
    }
  }

  @Builder
  overridePanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: '本机覆写', label: 'LOCAL OVERRIDES' })
      if (this.dnsReady) {
        Select(OVERRIDE_OPTIONS).selected(this.overrideIndex).value(OVERRIDES[this.overrideIndex].value)
          .width('100%').height(48).borderRadius(0).backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
          .accessibilityText('本机覆写设置项，' + OVERRIDES[this.overrideIndex].value)
          .enabled(this.overrideText === (this.overrideSaved ?? '')).onSelect((index: number) => this.readOverride(index))
        if (!this.dnsEditable()) { Detail({ value: '断开 VPN 并结束配置编辑后才能保存。' }) }
        this.overrideEditor(OVERRIDES[this.overrideIndex])
      }
      if (this.overrideMessage) { Detail({ value: this.overrideMessage }) }
      EfAction({ label: '放弃输入并重新读取本机设置', actionEnabled: !this.busy, onPress: () => this.loadPreferences() })
    }.alignItems(HorizontalAlign.Start).panel()
  }

  private resetCertificate(): void {
    this.certificates.reset((view: CertificateView) => { this.certificate = view; });
  }

  private async certificateRequest(request: string): Promise<string> {
    const task = new taskpool.Task(certificateWorker, this.context.filesDir, request);
    return await taskpool.execute(task) as string;
  }

  private reviewCertificate(): void {
    const review = this.certificates.review();
    if (!review) return;
    AlertDialog.show({
      title: review.title,
      message: review.message,
      cancel: () => this.certificates.cancel(review),
      primaryButton: { value: '取消', action: () => this.certificates.cancel(review) },
      secondaryButton: { value: '确认' + this.certificate.action, action: () => {
        this.certificates.confirm(review, (request: string) => this.certificateRequest(request),
          (view: CertificateView) => { this.certificate = view; });
      } }
    });
  }

  @Builder
  certificatePanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: '本机证书', label: 'LOCAL CERTIFICATE' })
      Detail({ value: '仅在本机管理，不安装、不启用。撤销不会移除系统信任。' })
      Text(this.certificate.message).fontSize(14).fontColor($r('app.color.ink'))
      if (this.certificate.fingerprint) {
        Detail({ value: 'SHA-256' })
        Text(this.certificate.fingerprint).fontFamily('monospace').fontSize(14).width('100%')
          .wordBreak(WordBreak.BREAK_ALL).fontColor($r('app.color.ink'))
      }
      EfAction({ label: '刷新证书状态', actionEnabled: !this.certificate.busy, onPress: () => {
        this.certificates.refresh((request: string) => this.certificateRequest(request),
          (view: CertificateView) => { this.certificate = view; });
      } })
      if (this.certificate.action) {
        EfAction({ label: this.certificate.action + '本机证书', onPress: () => this.reviewCertificate() })
      }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  tools() {
    Column({ space: 16 }) {
      EfAction({ label: '返回配置', onPress: () => { this.resetCertificate(); this.showTools = false; } })
      Column({ space: 12 }) {
        SectionTitle({ title: '接管方式', label: 'TAKEOVER' })
        Text('系统 VPN').fontColor($r('app.color.ink'))
        Detail({ value: '范围：整台设备（本应用除外）' })
        Detail({ value: vpnObservation(this.vpnAction, !!this.vpnError, this.view, this.dnsLocked) })
      }.alignItems(HorizontalAlign.Start).panel()
      this.overridePanel()
      this.certificatePanel()
      this.routingPanel()
      this.dnsLookup()
      this.dnsPanel()
      Column({ space: 12 }) {
        SectionTitle({ title: '外观主题', label: 'APPEARANCE' })
        Row({ space: 6 }) {
          this.themeOption('浅色', 'light')
          this.themeOption('深色', 'dark')
          this.themeOption('跟随系统', 'system')
        }.width('100%')
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 12 }) {
        SectionTitle({ title: '离线 TCP 路由模拟', label: 'OFFLINE TCP ROUTE SIMULATION' })
        Detail({ value: this.imported ? '使用配置默认成员模拟，不含临时和已保存的选择。' : '请先在「配置」导入文件。' })
        TextInput({ placeholder: '域名或 IP 地址', text: this.host }).fieldStyle()
          .accessibilityText('域名或 IP 地址').onChange((value: string) => {
            this.host = value;
            this.decision = '';
          })
        EfAction({ label: '模拟路由', actionEnabled: this.imported && this.host.trim().length > 0,
          primary: true, onPress: () => this.trace() })
        if (this.decision) {
          Text(this.decision).fontFamily('monospace').fontSize(14).fontColor($r('app.color.ink')).width('100%')
        }
      }.alignItems(HorizontalAlign.Start).panel()
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  build() {
    Column() {
      this.commandBar()
      if (this.active !== 0) {
        Column() {
          SectionTitle({ title: this.showTools ? '工具与设置' : this.titles[this.active],
            label: this.showTools ? 'TOOLS & SETTINGS' : this.sections[this.active], large: true })
        }.width('100%').constraintSize({ maxWidth: 720 }).padding({ left: 16, right: 16, top: 16, bottom: 2 })
      }
      Tabs({ barPosition: BarPosition.End, index: this.active }) {
        TabContent() {
          Stack({ alignContent: Alignment.Top }) { this.console() }
            .width('100%').height('100%')
            .onAreaChange((_old: Area, area: Area) => {
              this.wideHome = Number(area.width) >= 900;
            })
        }.tabBar(this.tab(0, '首页', 'HOME'))
        TabContent() {
          Scroll(this.policyScroller) { this.strategy() }.align(Alignment.Top)
        }.tabBar(this.tab(1, '策略', 'POLICY'))
        TabContent() {
          Scroll() { this.connections() }.align(Alignment.Top)
        }.tabBar(this.tab(2, '请求', 'REQUESTS'))
        TabContent() {
          if (this.editing) {
            this.sourceEditor()
          } else if (this.showModules) {
            Scroll() { this.modulePage() }.align(Alignment.Top)
          } else if (this.showSync) {
            Scroll() { this.syncPage() }.align(Alignment.Top)
          } else if (this.showTools) {
            Scroll() { this.tools() }.align(Alignment.Top)
          } else {
            Scroll() { this.profilePage() }.align(Alignment.Top)
          }
        }.tabBar(this.tab(3, '配置', 'PROFILE'))
      }.layoutWeight(1).barMode(BarMode.Fixed).barHeight(60).animationDuration(0)
        .barBackgroundColor($r('app.color.surface')).divider({ strokeWidth: 1, color: $r('app.color.edge') })
        .onChange((index: number) => {
          this.active = index;
          if (index !== 3) this.subscriptionInput = '';
          if (index !== 2) this.clearRequests();
          this.showTools = false;
          this.resetCertificate();
          this.showSync = false;
          this.showModules = false;
          this.clearModuleInput();
          this.clearCredentials();
          if (index <= 2) { this.refresh(); }
          if (index === 1) {
            this.loadPreferences();
            if (this.scrollToRouting) this.policyScroller.scrollEdge(Edge.Top);
          }
          this.scrollToRouting = false;
        })
    }.width('100%').height('100%').backgroundColor($r('app.color.launch_bg'))
  }
}
