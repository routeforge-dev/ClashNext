import common from '@ohos.app.ability.common';
import ConfigurationConstant from '@ohos.app.ability.ConfigurationConstant';
import { KeyCode } from '@kit.InputKit';
import bundleManager from '@ohos.bundle.bundleManager';
import picker from '@ohos.file.picker';
import pasteboard from '@ohos.pasteboard';
import util from '@ohos.util';
import { availability, classifiedTotal, COMMAND, Command, ConnectionRow, Group, homePolicyGroup, LIVE, matchingMembers,
  matchingNodes, Member, memberGrid, memberWidth, Snapshot, TUN_V4, TUN_V6, View } from '../Live';
import { EMPTY, fresh, GUARD_BLOCKED, GUARD_NOTICE, guardStatus, MAX_AGE, publicationPhase,
  VpnPublication, vpnReply } from '../ConnectionState';
import { CardPublisher } from '../form/CardPublisher';
import { Bar, DailyWindow, Day, DnsMatrix, PathHop, PathSpan, PathSummary, ResultRow, Ring, RuleHit, Slice, TrafficChart,
  byteSummary, byteTotal, bytesLabel, clock, hasEnhancements, hitRanking, localDate, matchesRule, pathLabel, regionColor,
  ruleNumber, rulePolicies, successRate, trafficRing, DNS_ROUTES, DnsRoute, SeriesCount, lineMix, mapColor,
  pathColor, policyColor, protocolColor, protocolLabel, region, routeSeries, ProductPalette, dataPaint, TerminalPalette,
  speed, terminalEnglish, terminalPaint } from '../DailyStats';
import fs from '@ohos.file.fs';
import vpnExtension from '@ohos.net.vpnExtension';
import core from 'libclashnext.so';
import { editFailure, EDIT_LIMIT, EditField, PAGE_SIZE, ProfileSession, sameBytes, selectionScope, Selections,
  checkedScope, importModule, ModuleAction, ModuleList, ModuleReview, ModuleRow, readModules, RemoteModuleReview, RewriteReview,
  routingLabel, SourceEdit } from '../SourceEdit';
import { decodeText, DNS_SETTINGS, encodeText, hashText, OBSERVATION, PROFILE, readImport,
  readProfile, readSelections, replaceFile, reviewedWant, revisionOf, RUNTIME, saveSelections, VPN_WANT } from '../Profile';
import { applyStatus, DNS_LIMIT, DnsSettings, RuntimeConfig, SAVED_PENDING, SETTINGS_CONFLICT, settingsFailure,
  PREFERENCE_FIELDS, PreferenceField, preferenceSelection, PreferenceState, dnsSummary, sniffSummary,
  launchFailure, LOG_LEVELS, logLevelLabel, OVERRIDES, OverrideField, SettingsPreview, vpnBlockMessage, vpnObservation } from '../DnsSettings';
import { DnsRequest } from '../DnsQuery';
import { DnsLab, DnsLabView } from '../DnsLab';
import { CaptureLease, TunCapture, TunCaptureView } from '../TunCapture';
import { READ_CAPTURE, REQUEST_REPLY, RequestInspector, RequestReply, RequestSample, START_CAPTURE, STOP_CAPTURE,
  requestDetail, requestStatus } from '../RequestCapture';
import taskpool from '@ohos.taskpool';
import systemDateTime from '@ohos.systemDateTime';
import { backupWorker, certificateWorker, PrivateSyncFiles, readBackupWorker, remoteModuleWorker, rewriteWorker,
  PreferenceFile, preferenceSyncWorker, readPreferenceWorker, syncWorker, writeBackupWorker,
  dnsLabWorker, measurementWorker, networkWorker, nodeListWorker, nodeRecipeWorker, readNodesWorker, tunCaptureWorker,
  reviewedDocumentWorker, writeNewFileWorker } from '../ProfileSync';
import { DocumentReply, DocumentView, ReviewedDocuments } from '../ReviewedDocuments';
import { MEASUREMENT_PAGE, measurementLabel, MeasurementRow, Measurements, MeasurementView } from '../Measurements';
import { CloudInput, CloudReview, PreferenceCloud, SyncTarget } from '../PreferenceCloud';
import { BackupDocuments, BackupReview, BackupSource, PreferenceDocuments, PreferenceReview } from '../BackupDocuments';
import { SyncCredentials, SyncOutcome, SyncSlot } from '../SyncSlot';
import { CertificateView, LocalCertificate } from '../LocalCertificate';
import { PROBE_NOTICE, ProbeConsent, START_PROBES, STOP_PROBES } from '../HealthProbes';
import { guardAction, guardOperation, NetworkReview } from '../NetworkControls';
import { SubscriptionRow, Subscriptions } from '../Subscriptions';
import { PrivateSubscriptions, SubscriptionDownload } from '../SubscriptionIO';
import { NodeFormat, NODE_SOURCES, NODE_TARGETS, NodeInput, NodeLists, NodeOptions, NodeReply,
  RecipeDraft, RECIPE_LABELS, RECIPE_OPS, RECIPE_REGIONS, recipeFilename } from '../NodeLists';

interface PreferenceContext {
  source: BackupSource | undefined;
  sourceRevision: string;
  vpn: string;
  state: PreferenceState;
}

interface PreferenceOption {
  key: string;
  label: string;
  enabled: boolean;
}

function preferenceLabel(value: string | boolean | undefined): string {
  if (value === undefined) return '跟随配置';
  if (typeof value === 'boolean') return value ? '开' : '关';
  if (value === 'fake-ip') return '虚拟地址';
  if (value === 'redir-host') return '真实地址';
  return routingLabel(value);
}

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
Environment.envProp('fontScale', 1);

// Names, controls and reading text use 55W for both Chinese and Latin.
const BODY = 'HYTangMeiRen,HarmonyOS Sans';
const DISPLAY = 'Saira,' + BODY;
const CODE = 'monospace,' + BODY;
const WORDMARK = 'ClashNext Display';
const LABEL_PALETTE: TerminalPalette<Resource> = {
  policies_text: $r('app.color.policies_text'), requests_text: $r('app.color.requests_text'),
  rules_text: $r('app.color.rules_text'), dns_text: $r('app.color.dns_text'),
  nodes_text: $r('app.color.nodes_text'), subscriptions_text: $r('app.color.subscriptions_text'),
  trace_text: $r('app.color.trace_text'), diagnostics_text: $r('app.color.diagnostics_text'), command: $r('app.color.command')
};

function labelInk(key: string, selected: boolean = false): Resource {
  return terminalPaint<Resource>(key, LABEL_PALETTE, selected);
}

// mobilePaths uses a 24-unit view box in a 20 vp icon. ArkUI Path takes px.
function iconPath(key: string): string {
  switch (key) {
    case 'HOME': return 'M3 10 L12 3 l9 7 v10 H3 z M9 20 v-7 h6 v7';
    case 'POLICY': return 'M3 4 h6 v6 H3 z M15 14 h6 v6 h-6 z M6 10 v7 h9 M13 7 h7 m-3 -3 l3 3 -3 3';
    case 'REQUESTS': return 'M3 7 h17 l-4 -4 M21 17 H4 l4 4 M3 12 h18';
    case 'ENHANCE': return 'M14 2 L4 14 h7 l-1 8 10-13 h-7 z';
    case 'PROFILE': return 'M5 2 h9 l5 5 v15 H5 z M13 2 v6 h6 M8 12 h8 M8 16 h6';
    case 'RULES': return 'M2 6 l2 2 4 -5 M11 6 h11 M2 16 l2 2 4 -5 M11 16 h11';
    // Each arc spans exactly 180°. Zero rotation and flags stay zero through pixelPath.
    case 'DNS': return 'M2 12 A10 10 0 0 0 22 12 A10 10 0 0 0 2 12 M2 12 h20 M12 2 Q3 12 12 22 Q21 12 12 2';
    case 'NODES': return 'M9 2 h6 v6 H9 z M2 16 h6 v6 H2 z M16 16 h6 v6 h-6 z M5 16 v-4 h14 v4 M12 8 v4';
    case 'SUBS': return 'M3 18 h4 v4 H3 z M3 11 q10 0 10 11 M3 4 q17 0 17 18';
    default: throw new Error('Unknown terminal icon');
  }
}
const CONTOURS = 'M16 -2 C33 8 48 6 61 14 S80 33 88 32 M25 -2 C40 5 53 4 65 12 S82 27 88 25 ' +
  'M7 -2 C26 10 42 10 57 18 S78 40 88 40 M0 1 C20 15 37 15 53 22 S73 46 83 47 M34 -2 C47 3 59 3 70 10 S84 22 88 20';

function pixelPath(path: string, ratio: number = 1): string {
  const scale = vp2px(ratio);
  return path.replace(/\d+(\.\d+)?/g, (value: string): string => (Number(value) * scale).toString());
}

// One object literal per dynamic builder keeps changes observable in ArkUI.
interface IconState { key: string; selected: boolean }
interface Heading { label: string; category: string }
interface Transfers { up: string; down: string }
interface Legend { ring: Ring }

@Builder function terminalIcon(icon: IconState) {
  Path({ width: 20, height: 20, commands: pixelPath(iconPath(icon.key), 20 / 24) })
    .fill(Color.Transparent).stroke(labelInk(icon.key, icon.selected)).strokeWidth(1.5)
    .strokeLineJoin(LineJoinStyle.Round).accessibilityLevel('no')
}

@Builder function contours() {
  Path({ width: 86, height: 44, commands: pixelPath(CONTOURS) }).fill(Color.Transparent)
    .stroke($r('app.color.command')).strokeWidth(0.6).opacity(0.16)
    .hitTestBehavior(HitTestMode.None).accessibilityLevel('no')
}

function quantity(value: number | undefined): string {
  if (value === undefined || !Number.isSafeInteger(value) || value < 0) return EMPTY;
  return value.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

const PRODUCT_PALETTE: ProductPalette<Resource> = {
  request_series: $r('app.color.request_series'), dns_series: $r('app.color.dns_series'),
  node_series: $r('app.color.node_series'), proxy_series: $r('app.color.proxy_series'),
  mint_series: $r('app.color.mint_series'), subscription_series: $r('app.color.subscription_series'),
  direct_series: $r('app.color.direct_series'), reject_series: $r('app.color.reject_series'), ink: $r('app.color.ink')
};

function series(color: string): Resource {
  return dataPaint<Resource>(color, PRODUCT_PALETTE);
}

@Builder function seriesTag(label: string, color: string) {
  Row({ space: 4 }) {
    Row().width(7).height(7).backgroundColor(series(color)).accessibilityLevel('no')
    Text(label).fontFamily(BODY).fontSize(11).fontWeight(FontWeight.Medium).fontColor($r('app.color.ink')).wordBreak(WordBreak.BREAK_ALL)
      .flexShrink(1)
  }.padding({ left: 5, right: 5, top: 2, bottom: 2 }).backgroundColor($r('app.color.tint'))
    .constraintSize({ maxWidth: '100%' }).margin({ top: 2, right: 4 }).accessibilityGroup(true)
}

class TerminalTraffic {
  up: string = EMPTY;
  down: string = EMPTY;
  window?: DailyWindow;
  scope: string = '';
  policy: Ring;
  matrix: DnsMatrix;
  summary: string = EMPTY;

  constructor(view?: View, previous?: View | null) {
    if (view && previous && previous.session === view.session && fresh(previous.sampled, view.sampled)) {
      const ms = view.sampled - previous.sampled;
      this.up = speed(previous.uploaded, view.uploaded, ms);
      this.down = speed(previous.downloaded, view.downloaded, ms);
    }
    if (view?.daily) {
      this.scope = `${view.session}:${view.daily.date}`;
      this.window = new DailyWindow(view.daily, view.sampled);
      if (this.window.total !== undefined) this.summary = byteSummary(view.daily);
    }
    this.policy = trafficRing('policy', this.window);
    this.matrix = new DnsMatrix(view?.dns_today, view?.sampled);
  }
}

// Only group node/exit routes and build bars while the sheet is visible.
class TrafficDetails {
  window: DailyWindow;
  node: Ring;
  exit: Ring;
  chart: TrafficChart;

  constructor(window: DailyWindow, week: boolean) {
    this.window = window;
    this.node = trafficRing('node', window);
    this.exit = trafficRing('exit', window);
    this.chart = new TrafficChart(window, week);
  }
}

@Extend(TextInput) function fieldStyle() {
  .fontFamily(BODY).placeholderFont({ family: BODY })
  .width('100%').constraintSize({ minHeight: 48 }).borderRadius(0)
  .backgroundColor($r('app.color.surface')).fontColor($r('app.color.ink'))
  .placeholderColor($r('app.color.secondary')).caretColor($r('app.color.ink'))
  .border({ width: 1, color: $r('app.color.outline') })
}

@Extend(Select) function menuStyle() {
  .font({ family: BODY }).optionFont({ family: BODY }).selectedOptionFont({ family: BODY, weight: FontWeight.Bold })
  .selectedOptionBgColor($r('app.color.accent')).selectedOptionFontColor($r('app.color.command'))
}

@Builder function eyebrow(heading: Heading) {
  Text(`// ${heading.label}`).fontFamily(DISPLAY).fontWeight(FontWeight.Bold).fontSize(11)
    .letterSpacing(1.5).fontColor(labelInk(heading.category)).accessibilityLevel('no')
}

@Builder function targetMark(diameter: number, ink: Resource) {
  Stack() {
    Circle().width(diameter).height(diameter).fill(Color.Transparent).stroke(ink).strokeWidth(1.7)
    Circle().width(diameter * 0.5).height(diameter * 0.5).fill(ink)
  }.accessibilityLevel('no-hide-descendants')
}

function dateLabel(now: Date): string {
  return `${now.getFullYear()}.${String(now.getMonth() + 1).padStart(2, '0')}.${String(now.getDate()).padStart(2, '0')}`;
}

function polar(center: number, radius: number, degrees: number): string {
  const radians = degrees * Math.PI / 180;
  return `${center + radius * Math.sin(radians)} ${center - radius * Math.cos(radians)}`;
}

function dialTicks(size: number, major: boolean): string {
  const scale = vp2px(size) / 200;
  let path = '';
  for (let i = 0; i < 40; i += major ? 10 : 4) {
    if (!major && i % 10 === 0) continue;
    path += `M${polar(100 * scale, 88 * scale, i * 9)} L${polar(100 * scale, (major ? 96 : 92) * scale, i * 9)} `;
  }
  return path;
}

function dialArc(size: number, start: number, end: number): string {
  const center = vp2px(size) / 2;
  const radius = center * 0.76;
  return `M${polar(center, radius, start)} A${radius} ${radius} 0 ${end - start > 180 ? 1 : 0} 1 ${polar(center, radius, end)}`;
}

@Component
struct TrafficDial {
  @Prop dialSize: number = 168;
  @Prop @Watch('readingChanged') reading: Ring = new Ring('流量');
  @Prop @Watch('resetPick') scope: string = '';
  @Prop center: string = '';
  @Prop note: string = '';
  @State picked: number = -1;
  private pickedKey: string = '';

  private resetPick(): void {
    this.picked = -1;
    this.pickedKey = '';
  }

  private readingChanged(): void {
    if (this.picked >= 0) this.picked = this.reading.segments.findIndex((s: Slice): boolean => s.key === this.pickedKey);
  }

  private pick(index: number): void {
    this.pickedKey = this.reading.segments[index]?.key ?? '';
    this.picked = index;
  }

  @Builder
  arc(slice: Slice, index: number) {
    if (slice.end - slice.start > 2.2) {
      Path({ width: this.dialSize, height: this.dialSize, commands: dialArc(this.dialSize, slice.start + 1.1, slice.end - 1.1) })
        .fill(Color.Transparent).stroke(series(slice.color)).strokeWidth(this.dialSize * 0.03)
        .strokeDashArray(!slice.key && this.reading.title === '实测出口' ? [3, 1] : [])
        .opacity(this.picked === -1 || this.picked === index ? 1 : 0.25)
        .focusable(true).onFocus(() => this.pick(index)).onBlur(() => this.pick(-1))
        .accessibilityText(`${slice.label}，${this.reading.amount(slice.value)}，占 ${slice.share}`)
    }
  }

  build() {
    Stack() {
      Circle().width('88%').height('88%').fill(Color.Transparent).stroke($r('app.color.outline')).strokeWidth(0.85)
      Circle().width('64%').height('64%').fill(Color.Transparent).stroke($r('app.color.outline')).strokeWidth(0.85)
      Path({ width: this.dialSize, height: this.dialSize, commands: dialTicks(this.dialSize, false) })
        .fill(Color.Transparent).stroke($r('app.color.outline')).strokeWidth(0.85)
      Path({ width: this.dialSize, height: this.dialSize, commands: dialTicks(this.dialSize, true) })
        .fill(Color.Transparent).stroke($r('app.color.ink')).strokeWidth(1.3)
      if (this.reading.total) {
        Circle().width('76%').height('76%').fill(Color.Transparent).stroke($r('app.color.tint')).strokeWidth(this.dialSize * 0.03)
        ForEach(this.reading.segments, (slice: Slice, index: number) => { this.arc(slice, index) })
      } else {
        Circle().width('76%').height('76%').fill(Color.Transparent)
          .stroke($r('app.color.outline')).strokeWidth(1).strokeDashArray([3, 5])
          .accessibilityLevel('no')
      }
      Column({ space: 1 }) {
        Text(this.reading.segments[this.picked]?.label ?? this.reading.title).fontFamily(BODY).fontSize(11).fontWeight(FontWeight.Bold)
          .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis }).fontColor($r('app.color.secondary'))
        if (this.reading.total) {
          Text(this.picked >= 0 ? this.reading.amount(this.reading.segments[this.picked]?.value) :
            this.center || this.reading.amount(this.reading.total)).fontFamily(DISPLAY).fontWeight(FontWeight.Bolder)
            .minFontSize('10vp').maxFontSize(25).maxLines(1).fontColor($r('app.color.ink'))
          Text(this.picked >= 0 ? `占 ${this.reading.segments[this.picked]?.share}` : this.note || '今日，按字节')
            .fontFamily(DISPLAY).minFontSize('8vp').maxFontSize(10).maxLines(1).fontColor($r('app.color.secondary'))
        } else {
          Text(this.reading.total === undefined ? EMPTY : this.reading.queries ? '暂无数据' : this.reading.amount(0))
            .fontFamily(this.reading.total === 0 && !this.reading.queries ? DISPLAY : BODY).fontWeight(FontWeight.Bold)
            .minFontSize('12vp').maxFontSize(17).maxLines(1).fontColor($r('app.color.ink'))
        }
      }.width('58%').accessibilityGroup(true)
    }.width(this.dialSize).height(this.dialSize).onClick((event: ClickEvent) => {
      if (!this.reading.total) return;
      const x = event.x - this.dialSize / 2;
      const y = event.y - this.dialSize / 2;
      const angle = (Math.atan2(x, -y) * 180 / Math.PI + 360) % 360;
      const segment = this.reading.segments.findIndex((s: Slice): boolean => angle >= s.start && angle < s.end);
      this.pick(Math.sqrt(x * x + y * y) < this.dialSize * 0.29 || segment === this.picked ? -1 : segment);
    })
  }
}

@Component
struct SectionTitle {
  @Prop title: string = '';
  @Prop label: string = '';
  @Prop category: string = '';

  build() {
    Column({ space: 2 }) {
      if (this.label) { eyebrow({ label: this.label, category: this.category }) }
      Text(this.title).fontFamily(BODY).fontSize(16).fontWeight(FontWeight.Bold)
        .fontColor(this.category ? labelInk(this.category) : $r('app.color.ink'))
    }.alignItems(HorizontalAlign.Start).width('100%')
  }
}

@Component
struct Detail {
  @Prop value: string = '';

  build() {
    Text(this.value).fontFamily(BODY).fontSize(14).fontColor($r('app.color.secondary'))
  }
}

@Component
struct EfCounter {
  @Prop label: string = '';
  @Prop value: string = '';
  @Prop upload: boolean = false;

  build() {
    Column({ space: 2 }) {
      Text(this.label).fontFamily(BODY).fontSize(14).fontWeight(FontWeight.Medium)
        .fontColor(this.upload ? $r('app.color.rules_text') : $r('app.color.requests_text'))
      Text(this.value).fontFamily(DISPLAY).minFontSize(12).maxFontSize(28).maxLines(1).fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.ink'))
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

  private ink(): Resource {
    return this.primary || this.selected ? $r('app.color.command') : $r('app.color.command_text');
  }

  build() {
    Button({ type: ButtonType.Capsule }) {
      Stack({ alignContent: Alignment.End }) {
        if (this.primary || this.selected) {
          contours()
        } else {
          Image($r('app.media.card_hatch')).width(80).height(44).objectFit(ImageFit.Fill).accessibilityLevel('no')
        }
        Row({ space: 6 }) {
          Row().layoutWeight(1).height(1).backgroundColor(this.ink()).opacity(0.32)
          Text(this.label).fontFamily(BODY).fontSize(14).textAlign(TextAlign.Center).constraintSize({ maxWidth: '76%' })
            .fontWeight(this.primary || this.selected ? FontWeight.Bold : FontWeight.Medium).fontColor(this.ink())
          targetMark(16, this.ink())
        }.width('100%').constraintSize({ minHeight: 44 }).padding({ top: 5, bottom: 5, left: 10, right: 9 })
      }.width('100%')
    }.width('100%').constraintSize({ minHeight: 48 }).padding(0)
      .backgroundColor(this.primary || this.selected ? $r('app.color.accent') : $r('app.color.command_button'))
      .border({ width: this.primary || this.selected ? 1.5 : 1,
        color: this.primary || this.selected ? $r('app.color.command') : '#C7FFFFFF' })
      .shadow({ radius: 0.1, color: this.primary && this.actionEnabled ? '#E6121212' : Color.Transparent,
        offsetX: 2, offsetY: 2 })
      .accessibilityText(this.label + (this.selected ? '，已选中' : ''))
      .enabled(this.actionEnabled).onClick(() => this.onPress())
  }
}

async function chooseCaptureFolder(context: common.UIAbilityContext): Promise<string> {
  const chooser = new picker.DocumentViewPicker(context);
  const selection = await chooser.select({ maxSelectNumber: 1, selectMode: picker.DocumentSelectMode.FOLDER });
  return selection.length === 1 ? selection[0] : '';
}

function uptime(): number {
  return systemDateTime.getUptime(systemDateTime.TimeType.STARTUP);
}

interface MeasurementTarget extends SelectOption { value: string; target: string }

@Component
struct MeasurementPanel {
  @Prop @Watch('sessionChanged') session: string = '';
  @Prop @Watch('inactive') hiddenEpoch: number = 0;
  @StorageLink('backupBlur') @Watch('inactive') blurEpoch: number = 0;
  @State result: MeasurementView = new MeasurementView();
  @State targets: MeasurementTarget[] = [];
  @State picked: number = 0;
  @State url: string = '';
  @State exitUrl: string = '';
  @State timeoutMs: string = '5000';
  @State checkExit: boolean = false;
  @State reveal: boolean = false;
  nodes: () => Member[] = (): Member[] => [];
  current: (refresh: boolean) => string = (): string => '';
  private closed: boolean = false;
  private cache: string = '';
  private timer: number = -1;
  private tests: Measurements = new Measurements(async (session: string, request: string, expires: number): Promise<string> => {
    const task = new taskpool.Task(measurementWorker, this.cache, session, request, uptime(), expires);
    return await taskpool.execute(task) as string;
  }, (view: MeasurementView) => {
    if (!this.closed) this.result = view;
  }, (refresh: boolean): string => this.closed ? '' : this.current(refresh), uptime);

  aboutToAppear(): void {
    this.cache = (getContext(this) as common.UIAbilityContext).cacheDir;
    this.sessionChanged();
    this.timer = setInterval(() => {
      if (this.result.phase === 'running' && !this.result.busy) this.tests.refresh();
      if (this.result.report) this.tests.expirePreview();
    }, 750);
  }

  aboutToDisappear(): void {
    this.closed = true;
    clearInterval(this.timer);
    this.tests.attach('');
  }

  private clearInput(): void {
    this.url = '';
    this.exitUrl = '';
    this.checkExit = false;
    this.reveal = false;
  }

  private inactive(): void {
    this.clearInput();
    this.targets = [];
    this.picked = 0;
    this.tests.attach('');
  }

  private sessionChanged(): void {
    this.clearInput();
    const choices: MeasurementTarget[] = [];
    if (this.session) {
      choices.push({ value: '直连 / DIRECT', target: 'DIRECT' });
      choices.push({ value: '全部代理节点', target: '' });
      // API 12 Select has no protected label. Keep the menu anonymous and
      // show the selected name only in a privacy-sensitive Text below.
      for (const node of this.nodes()) choices.push({ value: `节点 ${choices.length - 1}`, target: node.name });
    }
    this.targets = choices;
    this.picked = 0;
    this.tests.attach(this.session);
  }

  private review(): void {
    const all = this.picked === 1;
    const target = this.targets[this.picked].target;
    const token = this.tests.review(target, all, this.url, this.checkExit ? this.exitUrl : '', this.timeoutMs);
    if (!token) return;
    const scope = all ? '全部代理节点（不含直连）' : this.picked === 0 ? '直连' : '所选单个节点';
    const extra = this.checkExit ? '另授权访问填写的出口检查地址，对方将看到出口 IP。' : '不额外检查出口。';
    AlertDialog.show({
      title: this.checkExit ? '授权测试并检查出口？' : '授权本次连通性测试？',
      message: `仅本次 VPN，使用${scope}访问刚填写的地址。超时 ${this.timeoutMs} 毫秒。${extra}` +
        '地址可指向第三方或局域网，HTTP 为明文。仅测试有权访问的目标。会替换上次结果，30 秒内确认。',
      cancel: () => this.tests.dismiss(token),
      primaryButton: { value: '取消', action: () => this.tests.dismiss(token) },
      secondaryButton: { value: this.checkExit ? '授权两项并开始' : '确认并开始', action: () => {
        if (this.closed) return;
        this.tests.confirm(token);
        this.clearInput();
      } }
    });
  }

  private copyReport(): void {
    const token = this.tests.reviewCopy();
    if (!token) return;
    AlertDialog.show({
      title: '复制预览中的脱敏报告？',
      message: '复制到系统剪贴板，其他应用可能读取。仅含汇总和匿名测量值，不含节点名、地址或 IP。',
      cancel: () => this.tests.dismiss(token),
      primaryButton: { value: '取消', action: () => this.tests.dismiss(token) },
      secondaryButton: { value: '确认复制', action: () => {
        if (this.closed) return;
        this.tests.copy(token, async (safe: string): Promise<void> => {
          const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, safe);
          await pasteboard.getSystemPasteboard().setData(data);
        });
      } }
    });
  }

  @Builder
  inputs() {
    Select(this.targets).menuStyle().selected(this.picked).value(this.targets[this.picked].value)
      .width('100%').height(48).borderRadius(0).backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
      .accessibilityText('测试范围，' + this.targets[this.picked].value)
      .enabled(!this.result.busy).onSelect((index: number) => { this.picked = index; })
    if (this.picked > 1) {
      Text(this.targets[this.picked].target).fontFamily(BODY).fontSize(14).fontColor($r('app.color.ink'))
        .privacySensitive(true).wordBreak(WordBreak.BREAK_ALL)
    }
    Detail({ value: '输入可信 HTTP(S) 地址，无账号或片段。全部测试最多 256 个代理节点，不含直连。' })
    TextInput({ text: this.url, placeholder: '测试地址（必填）' }).fieldStyle().type(InputType.Password)
      .enableAutoFill(false).showPasswordIcon(false).copyOption(CopyOptions.None)
      .enabled(!this.result.busy).accessibilityText('HTTP 或 HTTPS 测试地址，输入已隐藏')
      .onChange((text: string) => { this.url = text; })
    Row({ space: 10 }) {
      Detail({ value: '超时 / 毫秒' }).layoutWeight(1)
      TextInput({ text: this.timeoutMs, placeholder: '50–30000' }).fieldStyle().type(InputType.Number)
        .enabled(!this.result.busy).accessibilityText('超时，50 到 30000 毫秒').layoutWeight(1)
        .onChange((text: string) => { this.timeoutMs = text; })
    }.width('100%')
    EfAction({ label: this.checkExit ? '取消附加出口检查' : '另行检查出口 IP', selected: this.checkExit,
      actionEnabled: !this.result.busy, onPress: () => { this.checkExit = !this.checkExit; this.exitUrl = ''; } })
    if (this.checkExit) {
      Detail({ value: '另发一次请求。请使用返回纯 IP 或含 ip 字段的 JSON 服务。' })
      TextInput({ text: this.exitUrl, placeholder: '出口检查地址（必填）' }).fieldStyle().type(InputType.Password)
        .enableAutoFill(false).showPasswordIcon(false).copyOption(CopyOptions.None)
        .enabled(!this.result.busy).accessibilityText('HTTP 或 HTTPS 出口检查地址，输入已隐藏')
        .onChange((text: string) => { this.exitUrl = text; })
    }
    EfAction({ label: '核对并开始测试…', primary: true, actionEnabled: !this.result.busy && !!this.url &&
      (!this.checkExit || !!this.exitUrl), onPress: () => this.review() })
  }

  @Builder
  sample(row: MeasurementRow) {
    Column({ space: 4 }) {
      Text(`#${row.index + 1} │ ${measurementLabel(row.result)}`).fontFamily(DISPLAY).fontSize(16)
        .fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
      if (this.reveal) {
        Text(row.name).fontFamily(BODY).fontColor($r('app.color.ink')).fontSize(14).privacySensitive(true)
          .wordBreak(WordBreak.BREAK_ALL)
      }
      Detail({ value: '握手 ' + (row.handshake_ms === null ? '无读数' : `${row.handshake_ms} ms`) +
        ' │ 端到端 ' + (row.delay_ms === null ? '无读数' : `${row.delay_ms} ms`) })
      if (this.result.exitRequested && row.exit_ip && this.reveal) {
        Text('出口 │ ' + row.exit_ip).fontFamily(CODE).fontSize(14).fontColor($r('app.color.ink'))
          .privacySensitive(true).wordBreak(WordBreak.BREAK_ALL)
      } else {
        Detail({ value: !this.result.exitRequested ? '出口未测' : row.exit_observed ? '出口已观测（已隐藏）' : '未观测到出口' })
      }
    }.width('100%').alignItems(HorizontalAlign.Start).padding({ top: 8 })
      .border({ width: { top: 1 }, color: $r('app.color.edge') }).accessibilityGroup(true)
  }

  @Builder
  readings() {
    Text((this.result.phase === 'running' ? '测试中' : this.result.phase === 'cancelled' ? '已取消' : '已完成') +
      ` │ ${this.result.completed} / ${this.result.total}`).fontFamily(DISPLAY).fontSize(22)
      .fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
    Row() {
      Row().height(5).width(`${this.result.completed * 100 / this.result.total}%`).backgroundColor($r('app.color.ink'))
    }.width('100%').backgroundColor($r('app.color.tint')).accessibilityLevel('no')
    if (this.result.phase === 'running') {
      Detail({ value: `尚无结果 ${this.result.total - this.result.completed} 项。离开测试页或转入后台会请求取消。` })
      EfAction({ label: '停止测试', primary: true, actionEnabled: !this.result.busy, onPress: () => { this.tests.stop(); } })
    } else if (this.result.phase === 'cancelled') {
      Detail({ value: `未测 ${this.result.total - this.result.completed} 项，不计为失败。` })
    }
    if (this.result.completed > 0) {
      EfAction({ label: this.reveal ? '隐藏名称与出口' : '显示私有名称与出口', selected: this.reveal,
        onPress: () => { this.reveal = !this.reveal; } })
      ForEach(this.result.rows, (row: MeasurementRow) => { this.sample(row) },
        (row: MeasurementRow): string => row.index.toString())
      if (this.result.completed > MEASUREMENT_PAGE) {
        Detail({ value: `第 ${this.result.offset + 1}–${this.result.offset + this.result.rows.length} 项 / ${this.result.completed}` })
        Row({ space: 6 }) {
          EfAction({ label: '上一页', actionEnabled: !this.result.busy && this.result.offset > 0,
            onPress: () => { this.tests.refresh(this.result.offset - MEASUREMENT_PAGE); } }).layoutWeight(1)
          EfAction({ label: '下一页', actionEnabled: !this.result.busy && this.result.offset + MEASUREMENT_PAGE < this.result.completed,
            onPress: () => { this.tests.refresh(this.result.offset + MEASUREMENT_PAGE); } }).layoutWeight(1)
        }.width('100%')
      }
      if (this.result.phase !== 'running') {
        EfAction({ label: '预览脱敏报告', actionEnabled: !this.result.busy, onPress: () => { this.tests.previewReport(); } })
        if (this.result.report) {
          EfAction({ label: '复制报告到剪贴板…', actionEnabled: !this.result.busy, onPress: () => this.copyReport() })
          Scroll() {
            Text(this.result.report).fontFamily(CODE).fontSize(13).fontColor($r('app.color.ink')).wordBreak(WordBreak.BREAK_ALL)
          }.width('100%').constraintSize({ maxHeight: 280 }).align(Alignment.TopStart)
        }
      }
    }
    EfAction({ label: this.result.phase === 'running' ? '停止并清空' : '清空结果', actionEnabled: !this.result.busy,
      onPress: () => { this.reveal = false; this.tests.clear(); } })
  }

  build() {
    Column({ space: 12 }) {
      SectionTitle({ title: '主动连通性测试', label: 'CONNECTIVITY', category: 'SPEED' })
      if (this.result.message) { Detail({ value: this.result.message }) }
      if (this.result.phase && this.result.phase !== 'idle') {
        this.readings()
      } else if (this.result.phase === 'idle') {
        Detail({ value: '尚未测试。仅在确认后访问填写的地址。' })
      }
      if (this.result.phase && this.result.phase !== 'running' && this.targets.length) {
        this.inputs()
      }
      if (this.session) {
        EfAction({ label: '刷新测试状态', actionEnabled: !this.result.busy, onPress: () => {
          if (this.result.phase) this.tests.refresh();
          else this.sessionChanged();
        } })
      }
    }.alignItems(HorizontalAlign.Start).width('100%').padding({ left: 14, right: 14, top: 12, bottom: 12 })
      .backgroundColor($r('app.color.surface')).border({ width: { top: 1 }, color: $r('app.color.edge') })
  }
}

@Component
struct TunCapturePanel {
  @Prop @Watch('sessionChanged') session: string = '';
  @Prop @Watch('inactive') hiddenEpoch: number = 0;
  @StorageLink('backupBlur') @Watch('inactive') blurEpoch: number = 0;
  @State result: TunCaptureView = new TunCaptureView();
  @State peer: string = '';
  @State port: string = '';
  @State protocol: string = 'tcp';
  @State flowDirection: string = 'both';
  current: () => string = (): string => '';
  private cache: string = '';
  private closed: boolean = false;
  private picking: boolean = false;
  private timer: number = -1;
  private publishing?: taskpool.Task;
  private capture: TunCapture = new TunCapture(async (session: string, request: string): Promise<string> => {
    const task = new taskpool.Task(tunCaptureWorker, this.cache, session, request, uptime());
    return await taskpool.execute(task) as string;
  }, (view: TunCaptureView) => { if (!this.closed) this.result = view; }, uptime);

  aboutToAppear(): void {
    this.cache = (getContext(this) as common.UIAbilityContext).cacheDir;
    this.sessionChanged();
    this.timer = setInterval(() => {
      if (this.result.phase === 'recording' && !this.result.busy) this.capture.refresh();
    }, 1500);
  }

  aboutToDisappear(): void {
    this.closed = true;
    clearInterval(this.timer);
    this.detach('');
  }

  private detach(session: string): void {
    if (!this.closed) {
      this.peer = '';
      this.port = '';
    }
    if (this.publishing) {
      try { taskpool.cancel(this.publishing); } catch { /* Already completed. */ }
      this.publishing = undefined;
    }
    this.capture.attach(session);
  }

  private sessionChanged(): void {
    this.detach(this.session);
  }

  private inactive(): void {
    // Only the folder chooser may hide the page without invalidating a stopped recording.
    if (!this.picking) this.detach('');
  }

  private cancelReview(token: number): void {
    if (this.closed) return;
    this.capture.cancel(token);
    this.peer = '';
    this.port = '';
  }

  private review(): void {
    const token = this.capture.begin(this.peer, this.port, this.protocol, this.flowDirection);
    if (!token) return;
    const flow = this.flowDirection === 'both' ? '双向' : this.flowDirection === 'out' ? '出站' : '入站';
    AlertDialog.show({
      title: '仅本次抓取 TUN 包头？',
      message: `仅限刚输入的单个对端与端口，${this.protocol.toUpperCase()} / ${flow}。` +
        '固定 IP 和传输层包头含双方 IP、端口，不含正文。请在 30 秒内确认。最多 60 秒或 256 包，先到即停。' +
        '只可录制你有权处理的流量。不会解密 TLS、安装证书或开启 VPN。',
      cancel: () => this.cancelReview(token),
      primaryButton: { value: '取消', action: () => this.cancelReview(token) },
      secondaryButton: { value: '授权并开始', action: () => {
        if (this.closed) return;
        const current = this.current();
        if (current !== this.session) {
          this.detach(current);
          return;
        }
        this.capture.confirm(token, current);
        this.peer = '';
        this.port = '';
      } }
    });
  }

  private save(): void {
    this.capture.save(async (): Promise<string> => {
      this.picking = true;
      try {
        return await chooseCaptureFolder(getContext(this) as common.UIAbilityContext);
      } finally {
        this.picking = false;
      }
    }, this.current, async (directory: string, name: string, file: ArrayBuffer, lease: CaptureLease): Promise<void> => {
      const task = new taskpool.Task(writeNewFileWorker, directory, name, file, file.byteLength, 0, this.cache, lease);
      this.publishing = task;
      try {
        await taskpool.execute(task);
      } finally {
        if (this.publishing === task) this.publishing = undefined;
      }
    });
  }

  @Builder
  flow(label: string, value: string) {
    EfAction({ label: label, selected: this.flowDirection === value, actionEnabled: !this.result.busy,
      onPress: () => { this.flowDirection = value; } }).layoutWeight(1)
  }

  build() {
    Column({ space: 12 }) {
      SectionTitle({ title: '当前 TUN 抓包', label: 'TUN HEADERS', category: 'REQUESTS' })
      Detail({ value: '仅限已授权的当前连接。最多 60 秒或 256 包。仅记录固定包头，含 IP、端口，不含正文。离开会请求清除。' })
      if (this.result.message) { Detail({ value: this.result.message }) }
      if (this.result.phase === 'idle') {
        Detail({ value: '当前未抓包。确认后才会开始。' })
        Detail({ value: '指定单个对端，输入将隐藏。出站指本机进入引擎，入站指返回本机。' })
        TextInput({ text: this.peer, placeholder: '对端 IP（IPv4 或 IPv6）' }).fieldStyle().type(InputType.Password)
          .enableAutoFill(false).showPasswordIcon(false).copyOption(CopyOptions.None)
          .enabled(!this.result.busy).accessibilityText('对端 IP 地址').onChange((value: string) => { this.peer = value; })
        TextInput({ text: this.port, placeholder: '对端端口（1–65535）' }).fieldStyle().type(InputType.Password)
          .enableAutoFill(false).showPasswordIcon(false).copyOption(CopyOptions.None)
          .enabled(!this.result.busy).accessibilityText('对端端口').onChange((value: string) => { this.port = value; })
        Row({ space: 6 }) {
          EfAction({ label: 'TCP', selected: this.protocol === 'tcp', actionEnabled: !this.result.busy,
            onPress: () => { this.protocol = 'tcp'; } }).layoutWeight(1)
          EfAction({ label: 'UDP', selected: this.protocol === 'udp', actionEnabled: !this.result.busy,
            onPress: () => { this.protocol = 'udp'; } }).layoutWeight(1)
        }.width('100%')
        Row({ space: 6 }) {
          this.flow('出站', 'out')
          this.flow('入站', 'in')
          this.flow('双向', 'both')
        }.width('100%')
        EfAction({ label: '核对并开始…', primary: true, actionEnabled: !this.result.busy, onPress: () => this.review() })
      } else if (this.result.phase) {
        Text(`${this.result.phase === 'recording' ? '抓取中' : '已停止'} │ ${this.result.packets} / 256 包`)
          .fontFamily(DISPLAY).fontWeight(FontWeight.Bold).fontSize(18).fontColor($r('app.color.ink'))
          .padding(12).width('100%').backgroundColor($r('app.color.tint'))
        if (this.result.reason) { Detail({ value: this.result.reason }) }
        if (this.result.phase === 'recording') {
          EfAction({ label: '停止抓包', primary: true, actionEnabled: !this.result.busy, onPress: () => { this.capture.stop(); } })
        } else if (this.result.packets > 0) {
          Detail({ value: '文件含实际 IP 和端口。请选择本机私有文件夹，不要分享。' })
          EfAction({ label: '另存 PCAP 到新文件…', actionEnabled: !this.result.busy, onPress: () => this.save() })
        } else {
          Detail({ value: '未录到匹配包头，不能导出。清除后可重新指定条件。' })
        }
        EfAction({ label: this.result.phase === 'recording' ? '停止并清除' : '清除包头', actionEnabled: !this.result.busy,
          onPress: () => { this.capture.clear(); } })
      }
      if (this.session) {
        EfAction({ label: '刷新抓包状态', actionEnabled: !this.result.busy, onPress: () => {
          if (this.result.phase) this.capture.refresh();
          else this.detach(this.current());
        } })
      }
    }.alignItems(HorizontalAlign.Start).width('100%').padding({ left: 14, right: 14, top: 12, bottom: 12 })
    .backgroundColor($r('app.color.surface'))
    .border({ width: { top: 1 }, color: $r('app.color.edge') })
  }
}

@Component
struct DnsLabPanel {
  @Prop sample: boolean = false;
  @Prop @Watch('inactive') hiddenEpoch: number = 0;
  @StorageLink('backupBlur') @Watch('inactive') blurEpoch: number = 0;
  @State result: DnsLabView = new DnsLabView();
  private closed: boolean = false;
  private lab: DnsLab = new DnsLab((view: DnsLabView) => { if (!this.closed) this.result = view; });
  private task?: taskpool.Task;
  private picking: boolean = false;

  private inactive(): void {
    // Presenting the system folder picker can itself hide the page.
    if (!this.picking) this.clear();
  }

  aboutToDisappear(): void {
    this.closed = true;
    this.clear();
  }

  private clear(): void {
    this.lab.clear();
    if (this.task) {
      // The epoch also rejects replies from a native call already in flight.
      try { taskpool.cancel(this.task); } catch { /* Already finished. */ }
      this.task = undefined;
    }
  }

  private async execute(task: taskpool.Task): Promise<Object> {
    this.task = task;
    try {
      return await taskpool.execute(task);
    } finally {
      if (this.task === task) this.task = undefined;
    }
  }

  private run(): void {
    this.lab.run(this.sample, async (fakeIp: boolean, record: boolean): Promise<string> => {
      return await this.execute(new taskpool.Task(dnsLabWorker, fakeIp, record)) as string;
    });
  }

  private save(): void {
    this.lab.save(async (): Promise<string> => {
      this.picking = true;
      try {
        return await chooseCaptureFolder(getContext(this) as common.UIAbilityContext);
      } finally {
        this.picking = false;
      }
    }, async (folder: string, name: string, bytes: ArrayBuffer): Promise<void> => {
      await this.execute(new taskpool.Task(writeNewFileWorker, folder, name, bytes, bytes.byteLength));
    });
  }

  @Builder
  mode(label: string, fakeIp: boolean) {
    EfAction({ label: label, selected: this.result.fakeIp === fakeIp,
      actionEnabled: !this.result.testing && !this.result.saving,
      onPress: () => { if (this.result.fakeIp !== fakeIp) this.lab.clear(fakeIp); } }).layoutWeight(1)
  }

  build() {
    Column({ space: 12 }) {
      SectionTitle({ title: this.sample ? '隔离样例抓取' : '本地 DNS 自测', label: this.sample ? 'SAMPLE CAPTURE' : 'DNS TEST',
        category: this.sample ? 'REQUESTS' : 'DNS' })
      Detail({ value: '仅在应用内的隔离 TUN 中自测 dns-lab.test。无需连接 VPN，不读取或更改当前配置，不测试实际出口。' })
      Row({ space: 6 }) {
        this.mode('Redir-Host', false)
        this.mode('Fake-IP', true)
      }.width('100%')
      Detail({ value: this.result.fakeIp ? 'Fake-IP 返回虚拟映射地址。' : 'Redir-Host 返回本地测试记录的地址。' })
      EfAction({ label: this.result.testing ? '处理中…' : this.sample ? '同意仅抓取样例问答' : '开始测试（不抓包）',
        primary: !this.sample, actionEnabled: !this.result.testing && !this.result.saving, onPress: () => this.run() })
      if (this.result.message) {
        Detail({ value: this.result.message })
      }
      if (this.result.summary) {
        Text(this.result.summary).fontFamily(DISPLAY).fontSize(16).fontColor($r('app.color.ink'))
          .width('100%').padding(12).backgroundColor($r('app.color.tint'))
      }
      if (this.sample && this.result.exportable) {
        EfAction({ label: '另存样例 PCAP 到新文件…', onPress: () => this.save() })
      }
      if (!this.result.saving && this.result.message) {
        EfAction({ label: this.result.testing ? '取消' : this.sample ? '清除样例与抓包' : '清除测试结果', onPress: () => this.clear() })
      }
    }.alignItems(HorizontalAlign.Start).width('100%').padding({ left: 14, right: 14, top: 12, bottom: 12 })
    .backgroundColor($r('app.color.surface'))
    .border({ width: { top: 1 }, color: $r('app.color.edge') })
  }
}

interface ListFormat extends SelectOption {
  value: string;
  code: string;
}

const PROFILE_TARGETS: ListFormat[] = [{ value: 'Clash', code: 'clash' }, { value: 'sing-box', code: 'singbox' }];
const PROFILE_SOURCES: ListFormat[] = [PROFILE_TARGETS[0], { value: 'Surge', code: 'surge' }, PROFILE_TARGETS[1]];
function listOption(item: NodeFormat): ListFormat {
  return { value: item.value, code: item.code };
}
const LIST_SOURCES = NODE_SOURCES.map(listOption);
const LIST_TARGETS = NODE_TARGETS.map(listOption);
const STEP_CHOICES = RECIPE_LABELS.map((label: string): SelectOption => { return { value: label }; });
const MATCH_CHOICES: SelectOption[] = [{ value: '不限' }, { value: '是' }, { value: '否' }];
const FLAG_CHOICES: SelectOption[] = [{ value: '添加前缀' }, { value: '移除前缀' }];
const DEDUP_CHOICES: SelectOption[] = [{ value: '保留首个' }, { value: '保留末个' }];
const SET_CHOICES: SelectOption[] = [{ value: '不修改' }, { value: '开启' }, { value: '关闭' }];
const SORT_CHOICES: SelectOption[] = [{ value: '名称' }, { value: '协议' }, { value: '端口' }, { value: '来源顺序' }];

@Component
struct NodeConverter {
  close: () => void = () => {};
  @Prop @Watch('inactive') hiddenEpoch: number = 0;
  @StorageLink('backupBlur') @Watch('inactive') blurEpoch: number = 0;
  @State @Watch('invalidate') options: NodeOptions = new NodeOptions();
  @State recipeOpen: boolean = false;
  @State recipeName: string = '';
  @State recipeNotice: string = '';
  @State revealFields: boolean = false;
  @State operation: number = 0;
  @State stepIndex: number = 0;
  @State priorityIndex: number = 0;
  @State stepChoices: SelectOption[] = [];
  @State priorityChoices: SelectOption[] = [];
  @State draft: RecipeDraft = new RecipeDraft('keep');
  @State sizes: number[] = [];
  @State summary: string = '';
  @State notice: string = '';
  @State busy: boolean = false;
  private lists: NodeLists = new NodeLists();
  private picking: boolean = false;
  private closed: boolean = false;
  private writing?: taskpool.Task;

  private inactive(): void {
    // The document picker itself can hide the page. No reusable preview
    // survives this handoff: add invalidates it and confirm consumes it.
    if (!this.picking) this.leave();
  }

  private leave(): void {
    this.discard();
    this.close();
  }

  aboutToDisappear(): void {
    this.discard();
  }

  private discard(): void {
    this.closed = true;
    this.lists.clear();
    if (this.writing) {
      try { taskpool.cancel(this.writing); } catch { /* Already finished. */ }
      this.writing = undefined;
    }
  }

  private invalidate(): void {
    this.lists.cancel();
    this.summary = '';
    this.notice = '';
  }

  private refreshSteps(index: number): void {
    this.editRecipe();
    this.stepChoices = this.options.steps.map((step: RecipeDraft, i: number): SelectOption => {
      return { value: `${i + 1} / ${RECIPE_LABELS[RECIPE_OPS.indexOf(step.op)]}` };
    });
    this.selectStep(index);
  }

  private selectStep(index: number): void {
    this.stepIndex = index;
    this.draft = this.options.steps[index] ?? new RecipeDraft('keep');
    this.selectPriority(0);
    this.revealFields = false;
    this.recipeNotice = '';
  }

  private selectPriority(index: number): void {
    this.priorityIndex = index;
    if (this.draft.op === 'priority' && this.priorityChoices.length !== this.draft.patterns.length) {
      this.priorityChoices = this.draft.patterns.map((pattern: string, i: number): SelectOption => {
        return { value: `第 ${i + 1} 条` };
      });
    }
  }

  private editRecipe(): void {
    // ArkUI's watch on options does not observe nested draft fields.
    this.invalidate();
    this.recipeNotice = '';
  }

  private async recipeFile(save: boolean): Promise<void> {
    if (this.busy || this.closed) return;
    this.editRecipe();
    try {
      recipeFilename(this.recipeName);
    } catch {
      this.recipeNotice = '名称限 1–40 个汉字、字母、数字、短横线或下划线。';
      return;
    }
    if (save) {
      this.recipeNotice = this.options.recipeIssue();
      if (this.recipeNotice) return;
    }
    this.busy = true;
    try {
      const context = getContext(this) as common.UIAbilityContext;
      const task = new taskpool.Task(nodeRecipeWorker, context.filesDir, this.recipeName,
        save ? this.options.recipeDocument() : '');
      this.writing = task;
      const text = await taskpool.execute(task) as string;
      if (this.closed) return;
      if (save) {
        this.recipeNotice = '已在本机新建处理链。请预览以核对正则和转换结果。';
      } else {
        const issue = this.options.loadRecipe(text);
        if (!issue) this.refreshSteps(0);
        this.recipeNotice = issue || '已载入并启用。请预览当前列表以回放。';
      }
    } catch {
      if (!this.closed) this.recipeNotice = save ? '未能新建，请检查名称是否已存在或空间是否足够。' : '未能载入，请检查本机名称和文件大小。';
    } finally {
      this.writing = undefined;
      if (!this.closed) this.busy = false;
    }
  }

  private async pick(folder: boolean): Promise<string> {
    this.revealFields = false;
    this.picking = true;
    try {
      const chooser = new picker.DocumentViewPicker(getContext(this) as common.UIAbilityContext);
      const selected = await chooser.select({ maxSelectNumber: 1,
        selectMode: folder ? picker.DocumentSelectMode.FOLDER : picker.DocumentSelectMode.FILE });
      if (this.closed || !selected.length) return '';
      if (selected.length !== 1 || !selected[0].startsWith('file://')) throw new Error('invalid selection');
      return selected[0];
    } finally {
      this.picking = false;
    }
  }

  private async add(): Promise<void> {
    if (this.busy || this.closed) return;
    this.invalidate();
    this.busy = true;
    try {
      const uri = await this.pick(false);
      if (!uri || this.closed) return;
      const task = new taskpool.Task(readNodesWorker, uri, this.lists.remaining());
      const source = await taskpool.execute(task) as NodeInput;
      if (this.closed) return;
      this.lists.add(source);
      this.sizes = this.lists.sizes();
    } catch {
      if (!this.closed) this.notice = '请选择可读取的本地 UTF-8 节点列表，合计不超过 8 MiB。';
    } finally {
      if (!this.closed) this.busy = false;
    }
  }

  private async run(confirm: boolean): Promise<void> {
    if (this.busy || this.closed) return;
    this.revealFields = false;
    this.busy = true;
    this.summary = '';
    this.notice = confirm ? '请选择本地文件夹。' : '正在本机预览…';
    const convert = async (request: string, revision: string): Promise<NodeReply> => {
      return await taskpool.execute(new taskpool.Task(nodeListWorker, request, revision)) as NodeReply;
    };
    try {
      const message = confirm ? await this.lists.confirm(this.options, (): Promise<string> => this.pick(true), convert,
        async (folder: string, name: string, document: string, bytes: number): Promise<void> => {
          this.notice = '正在写入新文件…';
          const task = new taskpool.Task(writeNewFileWorker, folder, name, document, bytes);
          this.writing = task;
          await taskpool.execute(task);
        }) : await this.lists.preview(this.options, convert);
      if (this.closed) return;
      this.summary = this.lists.summary();
      this.notice = message;
    } finally {
      this.writing = undefined;
      if (!this.closed) this.busy = false;
    }
  }

  @Builder
  recipeField(label: string, value: () => string, limit: number, update: (value: string) => void) {
    Column({ space: 4 }) {
      Detail({ value: label })
      TextInput({ text: value() }).fieldStyle().type(InputType.Password).showPasswordIcon(false)
        .maxLength(limit).enableAutoFill(false).copyOption(CopyOptions.None).accessibilityText(label)
        .enabled(!this.busy).onChange((next: string) => {
          this.editRecipe();
          update(next);
        })
      if (this.revealFields && value()) {
        Text(value()).fontFamily(CODE).fontSize(14).fontColor($r('app.color.ink')).width('100%')
          .wordBreak(WordBreak.BREAK_ALL).privacySensitive(true)
      }
    }.width('100%').alignItems(HorizontalAlign.Start)
  }

  @Builder
  recipeChoice(label: string, choices: () => SelectOption[], index: () => number, update: (next: number) => void) {
    Row({ space: 8 }) {
      Text(label).fontFamily(BODY).fontSize(14).fontColor($r('app.color.secondary')).layoutWeight(1)
      Select(choices()).menuStyle().selected(index()).value(choices()[index()].value)
        .optionBgColor($r('app.color.surface')).optionFontColor($r('app.color.ink'))
        .layoutWeight(2).height(48).borderRadius(0).backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
        .accessibilityText(label + '，' + choices()[index()].value).enabled(!this.busy).onSelect((next: number) => update(next))
    }.width('100%')
  }

  @Builder
  recipeConditions() {
    Detail({ value: '至少填写一项，所有条件须同时满足。协议可多选，端口含边界。' })
    this.recipeField('名称正则', () => this.draft.name, 1024, (v: string) => { this.draft.name = v; })
    this.recipeField('协议标记（如 SS, SOCKS5）', () => this.draft.protocols, 8256, (v: string) => { this.draft.protocols = v; })
    this.recipeField('地区代码（逗号分隔，不分大小写）', () => this.draft.regions, 128, (v: string) => { this.draft.regions = v; })
    Detail({ value: `可选：${RECIPE_REGIONS.join(' / ')}。只匹配名称中唯一的地区提示，不代表实际出口。` })
    this.recipeField('起始端口', () => this.draft.minPort, 5, (v: string) => { this.draft.minPort = v; })
    this.recipeField('结束端口', () => this.draft.maxPort, 5, (v: string) => { this.draft.maxPort = v; })
    this.recipeField('来源列表编号（从 1 开始）', () => this.draft.source, 16, (v: string) => { this.draft.source = v; })
    this.recipeChoice('端点格式有效', () => MATCH_CHOICES, () => this.draft.endpointValid, (v: number) => {
      this.editRecipe();
      this.draft.endpointValid = v;
    })
    Detail({ value: '只检查单播 IP 或 ASCII 主机名及非零端口，不联网测试可达性。' })
    this.recipeChoice('IPv6 地址', () => MATCH_CHOICES, () => this.draft.ipv6, (v: number) => { this.editRecipe(); this.draft.ipv6 = v; })
    this.recipeChoice('启用 TLS', () => MATCH_CHOICES, () => this.draft.tls, (v: number) => { this.editRecipe(); this.draft.tls = v; })
    this.recipeChoice('启用 UDP', () => MATCH_CHOICES, () => this.draft.udp, (v: number) => { this.editRecipe(); this.draft.udp = v; })
    if (this.draft.op === 'set') {
      Divider().color($r('app.color.edge'))
      Detail({ value: '匹配后的新状态' })
      this.recipeChoice('设置 UDP', () => SET_CHOICES, () => this.draft.setUdp, (v: number) => { this.editRecipe(); this.draft.setUdp = v; })
      this.recipeChoice('设置 TFO', () => SET_CHOICES, () => this.draft.setTfo, (v: number) => { this.editRecipe(); this.draft.setTfo = v; })
    }
  }

  @Builder
  recipePriority() {
    Detail({ value: '按第一条命中的正则排序，未命中的节点放在最后。' })
    this.recipeChoice('优先顺序', () => this.priorityChoices, () => this.priorityIndex, (i: number) => this.selectPriority(i))
    this.recipeField('名称正则', () => this.draft.patterns[this.priorityIndex], 1024, (v: string) => {
      const next = this.draft.patterns.slice();
      next[this.priorityIndex] = v;
      this.draft.patterns = next;
    })
    Row({ space: 8 }) {
      EfAction({ label: '追加正则', actionEnabled: !this.busy && this.draft.patterns.length < 16, onPress: () => {
        this.editRecipe();
        this.draft.patterns = this.draft.patterns.concat('');
        this.selectPriority(this.draft.patterns.length - 1);
      } }).layoutWeight(1)
      EfAction({ label: '移除正则', actionEnabled: !this.busy && this.draft.patterns.length > 1, onPress: () => {
        this.editRecipe();
        const next = this.draft.patterns.slice();
        next.splice(this.priorityIndex, 1);
        this.draft.patterns = next;
        this.selectPriority(Math.min(this.priorityIndex, next.length - 1));
      } }).layoutWeight(1)
    }.width('100%')
  }

  @Builder
  recipeStep() {
    this.recipeChoice('编辑步骤', () => this.stepChoices, () => this.stepIndex, (i: number) => this.selectStep(i))
    Row({ space: 6 }) {
      EfAction({ label: '上移', actionEnabled: !this.busy && this.stepIndex > 0, onPress: () => {
        this.options.moveStep(this.stepIndex, this.stepIndex - 1);
        this.refreshSteps(this.stepIndex - 1);
      } }).layoutWeight(1)
      EfAction({ label: '下移', actionEnabled: !this.busy && this.stepIndex + 1 < this.options.steps.length, onPress: () => {
        this.options.moveStep(this.stepIndex, this.stepIndex + 1);
        this.refreshSteps(this.stepIndex + 1);
      } }).layoutWeight(1)
      EfAction({ label: '移除', actionEnabled: !this.busy, onPress: () => {
        this.options.removeStep(this.stepIndex);
        this.refreshSteps(Math.max(0, Math.min(this.stepIndex, this.options.steps.length - 1)));
      } }).layoutWeight(1)
    }.width('100%')
    if (this.draft.op === 'keep' || this.draft.op === 'remove' || this.draft.op === 'set') {
      this.recipeConditions()
    } else if (this.draft.op === 'priority') {
      this.recipePriority()
    } else if (this.draft.op === 'sort') {
      this.recipeChoice('排序依据', () => SORT_CHOICES, () => this.draft.sortKey, (v: number) => { this.editRecipe(); this.draft.sortKey = v; })
      EfAction({ label: this.draft.descending ? '方向：降序' : '方向：升序', actionEnabled: !this.busy, onPress: () => {
        this.editRecipe();
        this.draft.descending = !this.draft.descending;
      } })
    } else if (this.draft.op === 'flag') {
      this.recipeChoice('地区旗帜', () => FLAG_CHOICES, () => this.draft.remove ? 1 : 0, (v: number) => {
        this.editRecipe();
        this.draft.remove = v === 1;
      })
      Detail({ value: '仅按名称中唯一的地区提示添加旗帜，不重复添加。移除时只去掉开头的旗帜。' })
    } else if (this.draft.op === 'deduplicate') {
      this.recipeChoice('按配置去重', () => DEDUP_CHOICES, () => this.draft.keepLast ? 1 : 0, (v: number) => {
        this.editRecipe();
        this.draft.keepLast = v === 1;
      })
      Detail({ value: '仅显示名不同、其余配置完全相同时才合并。凭据、TLS 或依赖不同的节点会保留。' })
    } else if (this.draft.op === 'rename') {
      this.recipeField('名称正则', () => this.draft.pattern, 1024, (v: string) => { this.draft.pattern = v; })
      this.recipeField('替换为（字面文字，可留空删除匹配）', () => this.draft.text, 256, (v: string) => { this.draft.text = v; })
    } else {
      this.recipeField('要添加的文字', () => this.draft.text, 256, (v: string) => { this.draft.text = v; })
    }
    if (this.draft.issue()) { Detail({ value: `第 ${this.stepIndex + 1} 步 / ${this.draft.issue()}` }) }
  }

  @Builder
  recipePanel() {
    EfAction({ label: `处理链 / ${this.options.useRecipe ? '启用' : '停用'} / ${this.options.steps.length} 步`,
      selected: this.recipeOpen, actionEnabled: !this.busy, onPress: () => {
        this.recipeOpen = !this.recipeOpen;
        this.revealFields = false;
      } }).id('node-recipe')
    if (this.recipeOpen) {
      SectionTitle({ title: `本机处理链　${this.options.steps.length} / 32`, label: 'PROCESSING STEPS', category: 'NODES' })
      Detail({ value: '合并、筛选后按步骤执行。添加或载入即启用，只按链内指定的顺序排序。预览时在本机校验正则。' })
      EfAction({ label: this.revealFields ? '隐藏私有文字' : '显示私有文字', selected: this.revealFields,
        actionEnabled: !this.busy, onPress: () => { this.revealFields = !this.revealFields; } })
      this.recipeChoice('内置操作', () => STEP_CHOICES, () => this.operation, (i: number) => { this.operation = i; })
      EfAction({ label: '添加步骤', actionEnabled: !this.busy && this.options.steps.length < 32, onPress: () => {
        this.options.addStep(RECIPE_OPS[this.operation]);
        this.refreshSteps(this.options.steps.length - 1);
      } }).id('node-recipe-add')
      if (this.options.steps.length) {
        this.recipeStep()
        Row({ space: 8 }) {
          EfAction({ label: this.options.useRecipe ? '停用处理链' : '启用处理链', actionEnabled: !this.busy,
            onPress: () => { this.options.useRecipe = !this.options.useRecipe; } }).layoutWeight(1)
          EfAction({ label: '清空步骤', actionEnabled: !this.busy, onPress: () => {
            this.options.clearRecipe();
            this.refreshSteps(0);
          } }).layoutWeight(1)
        }.width('100%')
      }
      Divider().color($r('app.color.edge'))
      Detail({ value: '只保存步骤，不保存列表。应用私有目录内明文存储，最多 64 KiB。新建不覆盖，按名称载入会替换当前步骤。' })
      this.recipeField('本机处理链名称', () => this.recipeName, 40, (v: string) => { this.recipeName = v; })
      Row({ space: 8 }) {
        EfAction({ label: '保存为新链', actionEnabled: !this.busy && !!this.recipeName && !!this.options.steps.length,
          onPress: () => { this.recipeFile(true); } }).id('node-recipe-save').layoutWeight(1)
        EfAction({ label: '载入处理链', actionEnabled: !this.busy && !!this.recipeName,
          onPress: () => { this.recipeFile(false); } }).id('node-recipe-load').layoutWeight(1)
      }.width('100%')
      if (this.recipeNotice) { Detail({ value: this.recipeNotice }) }
    }
  }

  @Builder
  formatMenu(source: boolean, choices: ListFormat[], index: number) {
    Detail({ value: source ? '来源格式' : '目标格式' })
    Select(choices).menuStyle().selected(index).value(choices[index].value)
      .optionBgColor($r('app.color.surface')).optionFontColor($r('app.color.ink'))
      .width('100%').height(48).borderRadius(0).backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
      .accessibilityText((source ? '来源格式，' : '目标格式，') + choices[index].value)
      .enabled(!this.busy).onSelect((next: number) => {
        if (source) this.options.from = choices[next].code;
        else this.options.to = choices[next].code;
      })
  }

  @Builder
  inputList() {
    Detail({ value: '混合格式请选择逐文件自动识别。UTF-8 文件合计最多 8 MiB，每份 URI 列表最多 4 MiB。' })
    ForEach(this.sizes, (size: number, index: number) => {
      Column({ space: 6 }) {
        Text(`列表 ${index + 1} / ${size} 字节`).fontFamily(DISPLAY).fontSize(14).fontColor($r('app.color.ink'))
        Row({ space: 8 }) {
          EfAction({ label: `上移列表 ${index + 1}`, actionEnabled: index > 0 && !this.busy, onPress: () => {
            this.invalidate();
            this.lists.moveUp(index);
            this.sizes = this.lists.sizes();
          } }).layoutWeight(1)
          EfAction({ label: `移除列表 ${index + 1}`, actionEnabled: !this.busy, onPress: () => {
            this.invalidate();
            this.lists.remove(index);
            this.sizes = this.lists.sizes();
          } }).layoutWeight(1)
        }.width('100%')
      }.alignItems(HorizontalAlign.Start).width('100%')
    }, (size: number, index: number): string => `${index}:${size}`)
    EfAction({ label: '添加本地节点列表', actionEnabled: !this.busy, onPress: () => { this.add(); } })
    if (this.sizes.length) {
      EfAction({ label: '清空列表', actionEnabled: !this.busy, onPress: () => {
        this.invalidate();
        this.lists.clear();
        this.sizes = [];
      } })
    }
  }

  build() {
    Column({ space: 12 }) {
      EfAction({ label: '返回配置', onPress: () => this.leave() })
      SectionTitle({ title: '节点转换', label: 'NODE CONVERSION', category: 'NODES' })
      Detail({ value: '仅在本机转换节点列表，不联网、不应用配置。退出后清空输入和预览。' })
      this.formatMenu(true, LIST_SOURCES, LIST_SOURCES.findIndex((item: ListFormat): boolean => item.code === this.options.from))
      this.inputList()
      Divider().color($r('app.color.outline'))
      this.formatMenu(false, LIST_TARGETS, LIST_TARGETS.findIndex((item: ListFormat): boolean => item.code === this.options.to))
      TextInput({ text: this.options.filter, placeholder: '包含名称（正则，可选）' }).fieldStyle()
        .enableAutoFill(false).copyOption(CopyOptions.None).accessibilityText('包含名称正则表达式，可选')
        .enabled(!this.busy).onChange((value: string) => { this.options.filter = value; })
      TextInput({ text: this.options.exclude, placeholder: '排除名称（正则，可选）' }).fieldStyle()
        .enableAutoFill(false).copyOption(CopyOptions.None).accessibilityText('排除名称正则表达式，可选')
        .enabled(!this.busy).onChange((value: string) => { this.options.exclude = value; })
      this.recipePanel()
      if (!this.options.useRecipe) {
        EfAction({ label: this.options.sort ? '按名称排序：开' : '按名称排序：关', selected: this.options.sort,
          actionEnabled: !this.busy, onPress: () => { this.options.sort = !this.options.sort; } })
      }
      EfAction({ label: this.options.deduplicate ? '合并时同名同配置去重：开' : '合并时同名同配置去重：关', selected: this.options.deduplicate,
        actionEnabled: !this.busy, onPress: () => { this.options.deduplicate = !this.options.deduplicate; } })
      Detail({ value: `新文件名（自动添加 ${this.options.suffix()}）` })
      TextInput({ text: this.options.name, placeholder: '不含路径和扩展名' }).fieldStyle().maxLength(60)
        .enableAutoFill(false).accessibilityText('新文件名，不含路径和扩展名')
        .enabled(!this.busy).onChange((value: string) => { this.options.name = value; })
      Divider().color($r('app.color.outline'))
      if (this.summary) {
        SectionTitle({ title: '转换预览', label: 'PREVIEW', category: 'NODES' })
        Text(this.summary).fontFamily(DISPLAY).fontSize(16).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
        if (this.options.useRecipe) {
          Column({ space: 8 }) {
            ForEach(this.lists.stepSummary(), (line: string) => {
              Text(line).fontFamily(DISPLAY).fontSize(14).fontColor($r('app.color.ink')).width('100%')
              Divider().color($r('app.color.edge'))
            }, (line: string): string => line)
          }.width('100%').id('node-recipe-review')
        }
        Detail({ value: '新文件包含明文凭据。请选择安全的本地文件夹，不会覆盖原文件或同名文件。' })
        EfAction({ label: '确认明文导出并选择文件夹', primary: true, onPress: () => { this.run(true); } })
        EfAction({ label: '取消预览', onPress: () => this.invalidate() })
      } else {
        EfAction({ label: '预览转换', primary: true, actionEnabled: !!this.sizes.length && !this.busy,
          onPress: () => { this.run(false); } })
      }
      if (this.notice) { Detail({ value: this.notice }) }
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16).alignItems(HorizontalAlign.Start)
      .onKeyEvent((event: KeyEvent): boolean => {
        if (event.type !== KeyType.Down || event.keyCode !== KeyCode.KEYCODE_ESCAPE) return false;
        this.leave();
        return true;
      })
  }
}

@CustomDialog
struct DisconnectBand {
  controller?: CustomDialogController;
  onConfirm: () => void = () => {};

  build() {
    Stack({ alignContent: Alignment.Start }) {
      Text('CN').fontFamily(DISPLAY).fontWeight(FontWeight.Bolder).fontSize('112vp')
        .fontColor('#191B21').opacity(0.05).margin({ left: '2%' }).accessibilityLevel('no')
      Column({ space: 12 }) {
        Text('断开后，流量不再经过 ClashNext。').fontFamily(BODY).fontSize(17).fontWeight(FontWeight.Bold)
          .fontColor('#191B21').textAlign(TextAlign.Center)
        Text('是否断开连接？').fontFamily(BODY).fontSize(14).fontColor('#555963')
        Row({ space: 12 }) {
          EfAction({ label: '取消', onPress: () => { this.controller?.close(); } }).layoutWeight(1)
          EfAction({ label: '断开连接', primary: true, onPress: () => {
            this.controller?.close();
            this.onConfirm();
          } }).layoutWeight(1)
        }.width('90%').constraintSize({ maxWidth: 412 }).offset({ y: 18 })
      }.width('100%').padding({ top: 36, left: 16, right: 16 })
    }.width('100%').backgroundColor('#FAFAFA').margin({ bottom: 20 })
      .onKeyEvent((event: KeyEvent): boolean => {
        if (event.type !== KeyType.Down || event.keyCode !== KeyCode.KEYCODE_ESCAPE) return false;
        this.controller?.close();
        return true;
      })
  }
}

interface DnsField extends SelectOption {
  value: string;
  key: string;
  hint: string;
}

const OVERRIDE_OPTIONS = OVERRIDES.map((field: OverrideField): SelectOption => { return { value: field.value }; });
const SNIFFER = OVERRIDES.findIndex((field: OverrideField): boolean => field.key === 'sniffer.enable');
const GUARD_SCOPE = '仅对本次连接经过内核的流量生效，含直连。不是系统防火墙，VPN 断开或进程退出后系统可能直连。';
const LEVEL_OPTIONS = LOG_LEVELS.map((level: string): SelectOption => { return { value: logLevelLabel(level) }; });

const DNS_FIELDS: DnsField[] = [
  { value: 'DNS 解析模式', key: 'dns.enhanced-mode', hint: '' },
  { value: '主机映射', key: 'hosts', hint: '每行一组：example.org = 127.0.0.1' },
  { value: '直连上游', key: 'dns.direct-nameserver', hint: '每行一个上游地址' },
  { value: '引导上游', key: 'dns.default-nameserver', hint: '每行一个 IP 地址' },
  { value: '域名解析策略', key: 'dns.nameserver-policy', hint: '每行一组：+.example.org = 1.1.1.1' },
  { value: 'IPv4 地址池', key: 'dns.fake-ip-range', hint: '198.18.0.1/16' },
  { value: 'IPv6 地址池', key: 'dns.fake-ip-range6', hint: 'fd00::/64' },
  { value: 'Fake-IP 排除域名', key: 'dns.fake-ip-filter', hint: '每行一个域名或匹配规则' },
  { value: '本机监听', key: 'dns.listen', hint: '仅限回环，例如 127.0.0.1:1053' },
  { value: '排除单段主机名', key: 'dns.x-clashnext-exclude-simple-hostnames', hint: '' },
  { value: '启用 DNS', key: 'dns.enable', hint: '' }
];

@Entry
@Component
struct Index {
  @StorageLink('appearance') appearance: string = 'system';
  @StorageLink('openRouting') @Watch('openCard') openRouting: boolean = false;
  @StorageLink('backupBlur') @Watch('blurPreferences') backupBlur: number = 0;
  @State active: number = 0;
  @State wideHome: boolean = false;
  @State terminalSize: number = 168;
  @State traffic: TerminalTraffic = new TerminalTraffic();
  @State legendOpen: boolean = false;
  @State focusedShortcut: string = '';
  @State showTraffic: boolean = false;
  @State trafficDetails: TrafficDetails | null = null;
  @State pickedBar: Bar | null = null;
  @State nodeFilter: string = '';
  @State ruleFilter: number = -1;
  @State hitOffset: number = 0;
  @State profileTab: number = 3;
  @State featureNotice: string = '';
  private requestScroller: Scroller = new Scroller();
  @State today: string = dateLabel(new Date());
  @State toolPage: string = '偏好';
  @State policyPage: string = 'groups';
  @StorageProp('fontScale') fontScale: number = 1;
  @State preferredGrid: boolean | null = null;
  @State memberPane: number = 0;
  @State exitMap: boolean = false;
  @State expanded: string[] = [];
  @State ruleRows: EditField[] = [];
  @State ruleStart: number = 0;
  @State ruleCount: number = 0;
  @State ruleNotice: string = '';
  @State selectedNode: string = '';
  @State showNode: boolean = false;
  @State widePolicy: boolean = false;
  @State routingFirst: boolean = false;
  private readonly version: string = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT).versionName;
  private memberScroller: Scroller = new Scroller();
  @State requestQuery: string = '';
  @State requestRoute: string = '';
  @State subsFirst: boolean = false;
  @State summary: string = '';
  @State profileCounts: Counts | null = null;
  @State feedback: string = '';
  @State showTools: boolean = false;
  @State certificate: CertificateView = new CertificateView();
  private certificates: LocalCertificate = new LocalCertificate(() => systemDateTime.getUptime(systemDateTime.TimeType.STARTUP));
  private certificateTask?: taskpool.Task;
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
  @State dnsPending: string = '';
  @State dnsReply: string = '';
  @State nextRouting: string = '';
  @State routingMessage: string = '';
  @State routingSaved: boolean = false;
  private titles: string[] = ['首页', '路由策略', '连接与观测', '增强功能', '配置与订阅'];
  private sections: string[] = ['HOME', 'POLICY', 'REQUESTS', 'ENHANCE', 'PROFILE'];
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
  @State profileTarget: SyncTarget = new SyncTarget();
  @State preferenceTarget: SyncTarget = new SyncTarget();
  private cloud?: PreferenceCloud;
  private cloudReview?: CloudReview;
  private preferenceSession: string = util.generateRandomUUID();
  @State syncAuth: SyncCredentials = new SyncCredentials();
  private documents: BackupDocuments = new BackupDocuments();
  private preferenceDocuments: PreferenceDocuments = new PreferenceDocuments();
  private preferenceContext?: PreferenceContext;
  private preferenceReview?: PreferenceReview;
  private preferenceTimeout: number = -1;
  @State preferenceKeys: string[] = [];
  @State preferenceOptions: PreferenceOption[] = [];
  @State preferenceSummary: string = '';
  @State canUndoPreferences: boolean = false;
  private documentEpoch: number = 0;
  private documentUri: string = '';
  private documentPicker?: picker.DocumentViewPicker;
  @State temporaryDocument: boolean = false;
  @State canUndoDocument: boolean = false;
  @State showDocuments: boolean = false;
  @State fileAction: string = '';
  @State fileKey: string = '';
  @State fileRepeat: string = '';
  @State fileMessage: string = '';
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
  @State draftHidden: boolean = false;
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
  @State canUndoDraft: boolean = false;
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
  private confirmSession: string = '';
  private disconnectDialog: CustomDialogController = new CustomDialogController({
    builder: DisconnectBand({ onConfirm: () => { this.changeVpn(false, this.confirmSession); } }),
    alignment: DialogAlignment.Center, customStyle: true, autoCancel: true, maskColor: '#B8090A10'
  });
  private policyScroller: Scroller = new Scroller();
  private profileScroller: Scroller = new Scroller();
  private settingsScroller: Scroller = new Scroller();
  private scrollToRouting: boolean = false;
  private vpnDeadline: number = 0;
  @State view: View | null = null;
  @State requests: RequestInspector = new RequestInspector();
  @State probes: ProbeConsent = new ProbeConsent();
  private network?: NetworkReview;
  private controlReadAt: number = 0;
  @State networkBusy: boolean = false;
  @State guardMessage: string = '';
  @State query: string = '';
  @State searchFocused: boolean = false;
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
  @State converting: string = '';
  @State hiddenEpoch: number = 0;
  @State exportView: DocumentView = new DocumentView();
  private exporter?: ReviewedDocuments;
  private exportTask?: taskpool.Task;

  onBackPress(): boolean {
    if (!this.converting) return false;
    this.closeConverter();
    return true;
  }

  private openConverter(mode: string): void {
    this.subscriptionInput = '';
    this.converting = mode;
    if (mode !== 'nodes') {
      this.exportView = new DocumentView();
      this.exporter = new ReviewedDocuments(mode === 'artifact', uptime, (view: DocumentView) => {
        this.exportView = view;
      });
    }
  }

  private cancelExport(): void {
    this.exporter?.cancel();
    if (this.exportTask) {
      try { taskpool.cancel(this.exportTask); } catch { /* Already finished. */ }
      this.exportTask = undefined;
    }
  }

  private closeConverter(restoreFocus: boolean = true): void {
    const mode = this.converting;
    this.cancelExport();
    this.exporter = undefined;
    this.converting = '';
    if (restoreFocus && mode) {
      setTimeout(() => {
        if (this.active === this.profileTab && !this.converting) focusControl.requestFocus('convert-' + mode);
      }, 0);
    }
  }

  private async pickExport(folder: boolean): Promise<string> {
    const chooser = new picker.DocumentViewPicker(this.context);
    const selected = await chooser.select({ maxSelectNumber: 1,
      selectMode: folder ? picker.DocumentSelectMode.FOLDER : picker.DocumentSelectMode.FILE });
    return selected.length === 1 ? selected[0] : '';
  }

  private async executeExport(task: taskpool.Task): Promise<Object> {
    this.exportTask = task;
    try {
      return await taskpool.execute(task);
    } finally {
      if (this.exportTask === task) this.exportTask = undefined;
    }
  }

  private runExport(confirm: boolean): void {
    const read = async (uri: string, artifact: boolean, from: string, to: string, expected: string): Promise<DocumentReply> => {
      return await this.executeExport(new taskpool.Task(reviewedDocumentWorker, uri, artifact, from, to, expected)) as DocumentReply;
    };
    if (!confirm) {
      this.exporter?.preview((): Promise<string> => this.pickExport(false), read);
      return;
    }
    this.exporter?.confirm(read,
      async (folder: string, name: string, document: string, size: number, expires: number): Promise<void> => {
        await this.executeExport(new taskpool.Task(writeNewFileWorker, folder, name, document, size, expires));
      });
  }

  aboutToAppear(): void {
    this.discardRequestReply();
    this.applyTheme(this.appearance);
    const fonts = this.getUIContext().getFont();
    fonts.registerFont({ familyName: 'HYTangMeiRen', familySrc: $rawfile('HYTangMeiRen55W.ttf') });
    fonts.registerFont({ familyName: 'Saira', familySrc: $rawfile('Saira.ttf') });
    fonts.registerFont({ familyName: WORDMARK, familySrc: $rawfile('ClashNextDisplay.ttf') });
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
    if (this.converting) this.closeConverter(false);
    this.policyPage = 'groups';
    this.exitMap = false;
    this.routingFirst = true;
    this.showTools = false;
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
    if (this.editing) {
      this.draftHidden = true;
      this.edit?.invalidate();
      this.comparison = '';
    }
    if (this.converting || this.showTools) this.hiddenEpoch++;
    if (this.exporter && !this.exporter.inPicker()) this.closeConverter(false);
    this.hideSubscriptions();
    this.clearRequests();
    this.resetCertificate();
    this.clearCredentials();
    this.clearModuleInput();
    clearInterval(this.timer);
  }

  aboutToDisappear(): void {
    this.documentPicker = undefined;
    this.cancelExport();
    this.documents.reset();
    this.preferenceDocuments.reset();
    this.hideSubscriptions();
    this.clearRequests();
    this.resetCertificate();
    this.clearCredentials();
    this.clearModuleInput();
    clearInterval(this.timer);
  }

  private hideSubscriptions(): void {
    this.cancelNetwork();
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
        const summary = current ? `当前配置 → ${candidate ? '订阅候选' : '订阅存档'}\n` +
          this.compareProfiles(current.data, data) + '\n' : '首次导入，没有可对照的当前配置。\n';
        const runtimeRevision = revisionOf(runtime.bytes);
        AlertDialog.show({
          title: `导入订阅 ${scope.slice(0, 8)}？`,
          message: summary + `${counts.rules} 条规则 / ${counts.groups} 个策略组 / ${counts.nodes} 个节点\n` +
            `下次连接模式：${routingLabel(runtime.routing)}，恢复 ${saved.names.length} 个手选策略。` +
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

  private publish(session: ProfileSession, counts: Counts, scope: string = this.sourceScope,
    document: BackupSource | undefined = undefined): void {
    if (!document) {
      this.documents.reset();
      this.canUndoDocument = false;
    }
    this.blurPreferences();
    this.preferenceDocuments.reset();
    this.canUndoPreferences = false;
    this.preferenceSession = util.generateRandomUUID();
    this.temporaryDocument = document?.temporary ?? false;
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
    this.ruleRows = [];
    this.policyPage = 'groups';
    this.exitMap = false;
    this.selectedNode = '';
    this.decision = '';
    this.feedback = '';
    this.summary = `${counts.rules} 条规则 / ${counts.groups} 个策略组 / ${counts.nodes} 个节点`;
    this.loadPreferences();
  }

  private managedDir(): string {
    return this.context.filesDir + '/managed-profile';
  }

  private compareProfiles(before: ArrayBuffer, after: ArrayBuffer): string {
    return SourceEdit.describe(core.diff(before, after), before, after);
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
      const review = current && open ? '当前配置 → 所选副本\n' + this.compareProfiles(current.data, data) :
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
    this.syncAuth.clear();
    this.clearDocument();
  }

  private editTarget(): void {
    this.invalidateSync();
    this.syncAuth.clear();
  }

  private selectProvider(target: SyncTarget, s3: boolean): void {
    if (target.s3 === s3) return;
    this.editTarget();
    target.s3 = s3;
    target.endpoint = '';
    target.region = '';
    target.bucket = '';
    target.objectKey = '';
    target.pathStyle = false;
  }

  private async transferSync(dir: string, action: string): Promise<string> {
    const bytes = encodeText(JSON.stringify(this.profileTarget.request(action, this.syncAuth)));
    try {
      const task = new taskpool.Task(syncWorker, dir, bytes);
      return await taskpool.execute(task) as string;
    } finally {
      // Taskpool normally transfers ownership to the worker.
      if (bytes.byteLength) new Uint8Array(bytes).fill(0);
    }
  }

  private denySyncAccess(): void {
    this.clearCredentials();
    this.syncMessage = '存储服务拒绝访问。请核对账号和权限，重新填写凭据。若刚才推送，请先检查状态。';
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
    if (action !== 'undo' && !this.profileTarget.valid(this.syncAuth)) {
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
      if (op.accessDenied()) { this.denySyncAccess(); return; }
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
    const storage = this.profileTarget;
    const target = storage.s3 ? storage.endpoint.trim().replace(/\/+$/, '') + '/' + storage.bucket.trim() + '/' + storage.objectKey.trim() :
      storage.endpoint.trim();
    const from = undo ? '本机上一版' : storage.label() + ' / 对象 ' + hashText(target).slice(0, 12);
    const comparison = old ? `副本 ${this.slot} → ${from}\n` + this.compareProfiles(old, data) +
      `\n本地 SHA-256：${revisionOf(old)}` : `来源：${from}\n副本 ${this.slot} 尚无本地版本。`;
    const summary = `${comparison}\n候选：${counts.rules} 条规则 / ${counts.groups} 个策略组 / ` +
      `${counts.nodes} 个节点\n候选 SHA-256：${revisionOf(data)}`;
    const cancel = (): void => {
      if (this.syncOperation !== op) return;
      this.clearCredentials();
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
      message: summary + `\n下次连接模式：${routingLabel(runtime.routing)}，保留 ${saved.names.length} 个手选策略。` +
        '默认成员可能直连。\n' + (runtime.vpnBlock ? vpnBlockMessage(runtime.vpnBlock) + '\n' : '') +
        (undo ? '离线恢复一次，不回退远端或同步记录。下次同步视为本地修改。' : '确认时重新读取远端，版本不变才以明文保存到私有副本。') +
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
      if (op.accessDenied()) { this.denySyncAccess(); return; }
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
    if (this.temporaryDocument && this.session) {
      if (revisionOf(this.session.data) !== this.sourceRevision) throw new Error('stale source');
      return this.session.data;
    }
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

  private readDnsText(): string | undefined {
    const path = this.context.filesDir + DNS_SETTINGS;
    if (!fs.accessSync(path)) return undefined;
    if (!fs.lstatSync(path).isFile()) throw new Error('invalid settings file');
    return decodeText(readProfile(path, DNS_LIMIT));
  }

  private preferenceState(): PreferenceState {
    const dir = this.context.filesDir;
    const folder = core.settingsFolder(dir);
    const text = this.readDnsText();
    if (folder !== core.settingsFolder(dir)) throw new Error('stale settings');
    return new PreferenceState(text, hashText, folder);
  }

  private readDns(): DnsSettings {
    const text = this.readDnsText();
    return text === undefined ? new DnsSettings() : DnsSettings.parse(text);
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

  private openTools(page: string): void {
    this.blurPreferences();
    this.refresh();
    this.toolPage = page;
    this.showTools = true;
    if (page === '网络增强') this.overrideIndex = SNIFFER;
    if (page === '网络增强' || page === '测试') this.loadPreferences(true);
  }

  private captureSession(): string {
    const view = this.view;
    if (this.vpnAction || !view || !view.startedAt || !Number.isSafeInteger(view.startedAt) ||
      view.startedAt < 0 || view.startedAt > view.sampled ||
      publicationPhase(view, Date.now()) !== '已连接') return '';
    return view.session;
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

  private savePreferences(original: DnsSettings, candidate: DnsSettings, reviewed?: SettingsPreview,
    transaction?: PreferenceReview): boolean {
    let replaced = false;
    try {
      // Serialize the entire comparison and readback on a stable inode, not the replaced JSON file.
      if (transaction && core.settingsFolder(this.context.filesDir) !== transaction.before.folder) throw new Error('stale settings');
      const lock = fs.openSync(this.context.filesDir + DNS_SETTINGS + '.lock', fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE);
      let next: SettingsPreview;
      try {
        lock.tryLock(true);
        next = original.save(candidate, (value: DnsSettings): SettingsPreview => this.previewDns(value, true),
          (): boolean => !this.editing && (transaction ? transaction === this.preferenceReview &&
            Date.now() < transaction.expires && this.vpnIdle() && this.observedSession === this.preferenceContext?.vpn &&
            this.session === this.preferenceContext?.source?.session : this.offline()),
          (): DnsSettings => {
            if (!transaction) return this.readDns();
            return this.preferenceState().checked(replaced ? transaction.after : transaction.before.revision);
          },
          (text: string): void => {
            if (transaction) {
              core.publishPreferences(this.context.filesDir, transaction.before.folder, encodeText(text), transaction.restoreMissing);
            } else {
              replaceFile(this.context.filesDir + DNS_SETTINGS, text);
            }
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

  private routingSummary(): string {
    if (!this.dnsReady) return '本机偏好 / 未确认';
    const saved = `本机偏好 / ${routingLabel(this.dns.routing)}`;
    return this.nextRouting ? `${saved}　下次连接 / ${routingLabel(this.nextRouting)}` : saved;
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
      const next = this.imported && !this.sampleOnly ? `下次连接：${routingLabel(preview.routing)}。` : '';
      AlertDialog.show({
        title: '保存本机路由模式？',
        message: `${routingLabel(original.routing)} → ${routingLabel(mode)}\n${next}适用于所有配置，不修改订阅，也不会自动连接。`,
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
      this.draftHidden = false;
      this.editing = true;
      this.feedback = reread + (this.sampleOnly ? '示例仅在内存中修改。' : this.temporaryDocument ?
        '只修改本次恢复的会话，确认编辑后不能再撤销文件恢复。' : this.managed ? PLAINTEXT : '确认后更新应用缓存，不修改原文件。');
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
    this.edit.replaceDraft(this.draft, text);
    if (this.fieldView) this.resetFields();
    this.canUndoDraft = true;
    this.comparison = '';
    this.draft = text;
    this.feedback = this.sampleOnly ? '示例草稿已修改，仅在内存中生效。' : '草稿已修改，尚未应用。';
  }

  private undoDraft(): void {
    if (!this.edit || !this.canUndoDraft || this.fieldInput || this.destination) return;
    const offline = this.offline();
    if (!offline) {
      this.feedback = '请先确认 VPN 已断开。';
      return;
    }
    const offset = this.fieldOffset;
    try {
      this.draft = this.edit.undoDraft(this.draft, offline, this.profile, (): ArrayBuffer => this.currentSource());
    } catch (_) {
      this.feedback = '无法核对原配置或草稿已过期，未撤销。请放弃草稿并重新打开最新配置。';
      return;
    }
    this.canUndoDraft = false;
    this.comparison = '';
    if (this.fieldView) this.showPage(this.ruleView ? 0 : offset);
    else this.pageVersion++;
    this.feedback = '已撤销上一次草稿修改，原配置未改动。';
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
      const source = this.managed && this.openedSlot && !this.openedSlot.startsWith('@') ? '同步副本' : this.sourceLabel();
      const notice = this.sampleOnly ? '仅替换内存中的示例。' : this.temporaryDocument ?
        '只更新本次会话，确认后不能再撤销文件恢复。不会自动连接。' :
        (this.managed ? PLAINTEXT : '仅更新应用缓存，不修改原文件。') + '下次连接时生效。';
      this.comparison = `${source} → 编辑草稿\n${summary}\n不显示原文、地址、成员和规则正文。\n\n${notice}`;
      this.feedback = '';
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
          if (this.temporaryDocument) {
            const changed: BackupSource = { session: new ProfileSession(data, false), scope: this.sourceScope,
              slot: '', temporary: true };
            const counts = this.inspect(data);
            this.documents.reset();
            this.canUndoDocument = false;
            this.publish(changed.session, counts, changed.scope, changed);
          } else if (session.managed()) {
            const counts = this.inspect(data);
            this.publish(this.saveCopy(session, data), counts);
          } else this.accept(data, save, !save);
        });
      this.edit = null;
      this.editing = false;
      this.fieldView = false;
      this.resetFields();
      this.canUndoDraft = false;
      this.comparison = '';
      this.draft = '';
      this.feedback = apply ? (this.sampleOnly ? '已更新内存示例。' : this.temporaryDocument ?
        '已更新本次会话，未写入原件。' : '已更新应用内配置。') : '已保留原配置。';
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

  private moduleWorkerSource(): string | ArrayBuffer {
    if (this.temporaryDocument) return this.currentSource().slice(0);
    return (this.managed ? this.copyDir(this.openedSlot) : this.context.cacheDir) + PROFILE;
  }

  private checkRewrite(test: boolean): void {
    const session = this.session;
    const list = this.moduleList;
    if (!session || session.sample || !list || this.moduleForm || this.modulePreview || !this.showModules) return;
    this.rewrite.run(async (): Promise<string> => {
      if (!this.offline()) throw new Error('offline');
      const scope = checkedScope(this.sourceScope);
      const dir = this.context.filesDir + '/modules-' + scope;
      const task = new taskpool.Task(rewriteWorker, dir, this.moduleWorkerSource(), this.managed ? '' : scope, this.sourceRevision,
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
    const input = this.moduleWorkerSource();
    this.busy = true;
    try {
      const task = new taskpool.Task(remoteModuleWorker, dir, input, this.managed ? '' : scope,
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
      const comparison = this.compareProfiles(session.data, data);
      const overwrite = previous ? '\n上次候选 → 新候选\n' + this.compareProfiles(previous.data, data) : '';
      AlertDialog.show({
        title: '保存离线候选副本？',
        message: `基础配置 → 模块候选\n${comparison}${overwrite}\n${PLAINTEXT}不会切换当前配置。`,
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

  private blurPreferences(): void {
    this.cancelNetwork();
    if (this.exporter && !this.exporter.inPicker()) this.closeConverter(false);
    if (!this.preferenceContext) return;
    this.cancelPreferences();
  }

  private cancelPreferences(): void {
    const pushing = this.busy && this.cloudReview?.push;
    this.clearDocument();
    this.fileMessage = pushing ? '推送可能已写入，请重新审阅远端。' : '已取消偏好操作，请重新选择。';
  }

  private clearDocument(): void {
    this.documentEpoch++;
    if (this.preferenceContext) {
      this.cloud?.cancel();
      this.cloud = undefined;
      this.cloudReview = undefined;
      this.syncAuth.clear();
      this.preferenceTarget = new SyncTarget();
      clearTimeout(this.preferenceTimeout);
      this.preferenceDocuments.cancel();
      this.preferenceContext = undefined;
      this.preferenceReview = undefined;
      this.preferenceOptions = [];
      this.preferenceKeys = [];
      this.preferenceSummary = '';
    }
    this.fileAction = '';
    this.fileKey = '';
    this.fileRepeat = '';
    this.documentUri = '';
    this.documents.cancel();
  }

  private documentSource(): BackupSource | undefined {
    if (!this.session) return undefined;
    return { session: this.session, scope: this.sourceScope, slot: this.openedSlot, temporary: this.temporaryDocument };
  }

  private documentCurrent(source: BackupSource | undefined, vpn: string): boolean {
    if (!this.showDocuments || this.active !== this.profileTab || this.editing || !this.vpnIdle() ||
      this.observedSession !== vpn || this.session !== source?.session) return false;
    if (!source || source.session.sample) return true;
    return this.sourceScope === source.scope && this.openedSlot === source.slot &&
      this.sourceRevision === revisionOf(source.session.data) &&
      (source.temporary || sameBytes(source.session.data, this.currentSource()));
  }

  // The system picker may hide this page. It must never inherit a key or a
  // review. Only a finished ciphertext can wait for a save destination.
  private async pickDocument(create: boolean, preferences: boolean = false): Promise<string> {
    const chooser = new picker.DocumentViewPicker(this.context);
    this.documentPicker = chooser;
    this.clearDocument();
    try {
      const prefix = preferences ? 'ClashNext-偏好-' : 'ClashNext-';
      const suffix = create ? util.generateRandomUUID() + '.cns' : '';
      const uris = create ? await chooser.save({ newFileNames: [prefix + suffix] }) :
        await chooser.select({ maxSelectNumber: 1, fileSuffixFilters: ['.cns'] });
      if (this.documentPicker !== chooser || uris.length !== 1) return '';
      if (!uris[0].startsWith('file://')) throw new Error('invalid selection');
      // A zero-length file alone need not be new. Require the fresh name as
      // well as the locked empty-file check, without deriving a local path.
      if (create && preferences && !uris[0].endsWith(suffix)) throw new Error('unexpected destination');
      return uris[0];
    } finally {
      if (this.documentPicker === chooser) this.documentPicker = undefined;
    }
  }

  private async openDocument(preferences: boolean = false): Promise<void> {
    if (!this.showDocuments || !this.offline() || this.editing) return;
    const before = this.documentSource();
    const vpn = this.observedSession;
    this.busy = true;
    this.fileMessage = '';
    try {
      const uri = await this.pickDocument(false);
      if (!uri) { this.fileMessage = '已取消选择，当前配置未改变。'; return; }
      if (!this.documentCurrent(before, vpn)) throw new Error('stale');
      if (preferences) this.beginPreferences('importPreferences', uri);
      else {
        this.documentUri = uri;
        this.fileAction = 'restore';
      }
    } catch {
      this.fileMessage = '未能选取加密文件，请检查文件权限和连接状态。';
    } finally { this.busy = false; }
  }

  private async readDocument(uri: string): Promise<ArrayBuffer> {
    return await taskpool.execute(new taskpool.Task(readBackupWorker, uri)) as ArrayBuffer;
  }

  private async transferDocument(): Promise<void> {
    if (!this.showDocuments || !this.offline() || this.editing || !this.fileAction) return;
    if (this.preferenceReview || (this.preferenceContext && !this.preferenceKeys.length)) return;
    const create = this.fileAction === 'create' || this.fileAction === 'exportPreferences';
    const before = this.documentSource();
    const vpn = this.observedSession;
    const uri = this.documentUri;
    if (create && this.fileKey !== this.fileRepeat) { this.fileMessage = '两次口令不一致。'; return; }
    if (this.fileKey.length > 1024 || this.fileKey.includes('\0')) {
      this.fileMessage = '口令不能包含空字符或超过 1024 个 UTF-8 字节。';
      return;
    }
    const key = encodeText(this.fileKey);
    if (!key.byteLength || key.byteLength > 1024 ||
        util.TextDecoder.create('utf-8', { ignoreBOM: true }).decodeToString(new Uint8Array(key)) !== this.fileKey) {
      new Uint8Array(key).fill(0);
      this.fileMessage = '请输入 1 至 1024 个 UTF-8 字节的口令。';
      return;
    }
    if (this.preferenceContext) {
      await this.transferPreferences(this.preferenceContext, key, create);
      return;
    }
    this.clearDocument();
    const epoch = this.documentEpoch;
    this.busy = true;
    this.fileMessage = create ? '正在加密配置…' : '正在解密并检查配置…';
    try {
      if (!this.documentCurrent(before, vpn)) throw new Error('stale');
      if (create) {
        if (!before || before.session.sample || before.slot.startsWith('@')) throw new Error('not portable');
        // A taskpool transfer detaches the input. Never hand it the live buffer.
        const task = new taskpool.Task(backupWorker, false, before.session.data.slice(0), key);
        const vault = await taskpool.execute(task) as ArrayBuffer;
        if (epoch !== this.documentEpoch || !this.documentCurrent(before, vpn)) throw new Error('stale');
        const expected = revisionOf(vault);
        const selected = await this.pickDocument(true);
        if (!selected) { this.fileMessage = '已取消保存，当前配置未改变。'; return; }
        if (!this.documentCurrent(before, vpn)) throw new Error('stale');
        const written = await taskpool.execute(new taskpool.Task(writeBackupWorker, selected, vault)) as string;
        if (expected !== written) throw new Error('changed');
        this.fileMessage = '已核对新建的加密文件。云端上传状态请在存储服务中查看。';
      } else {
        const vault = await this.readDocument(uri);
        if (epoch !== this.documentEpoch) return;
        const encrypted = revisionOf(vault);
        const task = new taskpool.Task(backupWorker, true, vault, key);
        const data = await taskpool.execute(task) as ArrayBuffer;
        if (epoch !== this.documentEpoch || !this.documentCurrent(before, vpn)) throw new Error('stale');
        if (before && !before.session.sample && sameBytes(before.session.data, data)) {
          this.fileMessage = '备份和当前配置内容相同，未切换。';
          return;
        }
        const candidate: BackupSource = { session: new ProfileSession(data, false), scope: hashText('backup:' + uri),
          slot: '', temporary: true };
        this.reviewDocument(this.documents.review(candidate, encrypted, revisionOf), before, vpn, uri);
      }
    } catch {
      this.clearDocument();
      this.fileMessage = create ? '未能确认备份。请检查密钥字段、设备绑定、空文件和写入权限。' :
        '未能打开备份。请核对文件、口令和当前配置。';
    } finally {
      if (key.byteLength) new Uint8Array(key).fill(0);
      this.busy = false;
    }
  }

  private preferenceCurrent(context: PreferenceContext): boolean {
    return this.preferenceContext === context && !this.showTools && this.sourceRevision === context.sourceRevision &&
      this.temporaryDocument === (context.source?.temporary ?? false) && this.documentCurrent(context.source, context.vpn);
  }

  private beginPreferences(action: string, uri: string = ''): void {
    this.clearDocument();
    this.fileMessage = '';
    try {
      const state = this.preferenceState();
      const context: PreferenceContext = { source: this.documentSource(), sourceRevision: this.sourceRevision,
        vpn: this.observedSession, state: state };
      this.preferenceContext = context;
      if (!this.preferenceCurrent(context)) throw new Error('stale source');
      if (action === 'undoPreferences') {
        this.showPreferenceReview(this.preferenceDocuments.undo(state,
          (value: DnsSettings): SettingsPreview => this.previewDns(value, true), hashText));
        return;
      }
      const keys = PREFERENCE_FIELDS.map((field: PreferenceField) => field.key);
      const values = JSON.parse(state.settings.preferences(keys, false)) as Record<string, string | boolean>;
      this.preferenceOptions = PREFERENCE_FIELDS.map((field: PreferenceField): PreferenceOption => {
        const value = values[field.key];
        return { key: field.key, label: field.label + ' / ' + preferenceLabel(value),
          enabled: action === 'importPreferences' || action === 'pull' || value !== undefined };
      });
      if ((action === 'exportPreferences' || action === 'push') && !Object.keys(values).length) {
        this.clearDocument();
        this.fileMessage = '这五项都跟随配置，没有可导出的本机偏好。';
        return;
      }
      this.documentUri = uri;
      this.fileAction = action;
      if (action === 'push' || action === 'pull') this.expirePreference(context, Date.now() + 120000);
    } catch {
      this.clearDocument();
      this.fileMessage = '无法读取偏好或版本已变化。请断开连接并核对本机设置。';
    }
  }

  private showPreferenceReview(review: PreferenceReview): void {
    const keys = JSON.parse(review.selection) as string[];
    this.preferenceSummary = this.preferenceChanges(keys, review.before.settings.preferences(keys, false),
      review.candidate.preferences(keys, false), false);
    this.preferenceReview = review;
    this.preferenceKeys = keys;
    this.fileMessage = vpnBlockMessage(review.preview.vpnBlock);
    this.fileAction = review.undo ? 'undoPreferences' : 'reviewPreferences';
    if (this.preferenceContext) this.expirePreference(this.preferenceContext, review.expires);
  }

  private preferenceChanges(keys: string[], oldValues: string, newValues: string, push: boolean): string {
    const before = JSON.parse(oldValues) as Record<string, string | boolean>;
    const after = JSON.parse(newValues) as Record<string, string | boolean>;
    const lines: string[] = [];
    for (const field of PREFERENCE_FIELDS) {
      if (keys.includes(field.key)) {
        const prior = push && before[field.key] === undefined ? '未创建' : preferenceLabel(before[field.key]);
        lines.push(field.label + '：' + prior + ' → ' + preferenceLabel(after[field.key]));
      }
    }
    return lines.join('\n');
  }

  private expirePreference(context: PreferenceContext, expires: number): void {
    clearTimeout(this.preferenceTimeout);
    this.preferenceTimeout = setTimeout(() => {
      if (this.preferenceContext !== context) return;
      const pushing = this.busy && this.cloudReview?.push;
      this.clearDocument();
      this.fileMessage = pushing ? '推送结果未确认，请重新审阅远端。' : '偏好操作已过期，请重新审阅。';
    }, Math.max(0, expires - Date.now()));
  }

  private async sendPreferences(request: string): Promise<string> {
    const bytes = encodeText(request);
    try {
      if (bytes.byteLength > 65536) throw new Error('oversized request');
      return await taskpool.execute(new taskpool.Task(preferenceSyncWorker, bytes)) as string;
    } finally {
      if (bytes.byteLength) new Uint8Array(bytes).fill(0);
    }
  }

  private cloudInput(context: PreferenceContext): CloudInput {
    if (!this.preferenceCurrent(context)) throw new Error('stale session');
    this.preferenceState().checked(context.state.revision);
    return { target: this.preferenceTarget, auth: this.syncAuth, keys: this.preferenceKeys, state: context.state,
      source: context.sourceRevision || revisionOf(this.preferenceSource(true)), session: this.preferenceSession, vpn: context.vpn };
  }

  private async exchangePreferences(): Promise<void> {
    const context = this.preferenceContext;
    if (!context || this.busy) return;
    const review = this.cloudReview;
    if (!this.preferenceTarget.valid(this.syncAuth)) {
      this.fileMessage = '请填写不含凭据的 HTTPS 地址、完整参数和口令。';
      return;
    }
    this.busy = true;
    this.fileMessage = review ? '正在复核版本…' : '正在读取远端偏好…';
    try {
      if (!review) {
        const op = new PreferenceCloud((): CloudInput => this.cloudInput(context), hashText,
          (request: string): Promise<string> => this.sendPreferences(request), this.preferenceDocuments);
        this.cloud = op;
        const result = await op.preview(this.fileAction === 'push',
          (value: DnsSettings): SettingsPreview => this.previewDns(value, true));
        if (this.cloud !== op) return;
        if (!result) {
          this.clearDocument();
          this.fileMessage = '所选偏好一致，未写入。';
          return;
        }
        this.cloudReview = result;
        this.preferenceReview = result.local;
        this.preferenceSummary = result.target + '\n' + this.preferenceChanges(this.preferenceKeys,
          result.before, result.selected, result.push);
        this.fileMessage = result.local ? vpnBlockMessage(result.local.preview.vpnBlock) : '';
        this.expirePreference(context, result.expires);
        return;
      }
      const operation = this.cloud;
      if (!operation) throw new Error('expired');
      const status = await operation.confirm(review, (pending: PreferenceReview): boolean =>
        this.savePreferences(pending.before.settings, pending.candidate, pending.preview, pending));
      if (this.cloud !== operation) return;
      if (status === 'pulled') {
        this.canUndoPreferences = this.preferenceDocuments.canUndo();
        this.loadPreferences();
        this.fileMessage = '已保存并回读所选偏好。下次连接时使用，可离线撤销。';
      } else {
        this.fileMessage = status === 'pushed' ? '已推送并回读远端加密偏好。' : '所选偏好一致，未写入。';
      }
      this.clearDocument();
    } catch (error) {
      if (this.preferenceContext !== context) return;
      this.clearCredentials();
      const reason = (error as Error).message;
      if (reason === 'preference save failed') this.fileMessage = this.routingMessage;
      else if (reason === 'access_denied') this.fileMessage = '存储服务拒绝访问。请重新填写凭据并审阅远端。';
      else this.fileMessage = '未确认。请核对偏好对象、所选项目、口令和本机版本，再重新审阅。';
      if (review?.push) this.fileMessage += '推送可能已写入，请先核对远端。';
    } finally {
      this.busy = false;
    }
  }

  private async transferPreferences(context: PreferenceContext, key: ArrayBuffer, create: boolean): Promise<void> {
    const keys = this.preferenceKeys.slice();
    let choosing = false;
    this.fileKey = '';
    this.fileRepeat = '';
    this.busy = true;
    this.fileMessage = create ? '正在加密所选偏好…' : '正在核对所选偏好…';
    try {
      const selection = preferenceSelection(keys);
      const current = (): boolean => this.preferenceCurrent(context) && JSON.stringify(this.preferenceKeys) === selection;
      if (!current()) throw new Error('stale preferences');
      const state = context.state;
      this.preferenceState().checked(state.revision);
      if (create) {
        const data = encodeText(state.settings.preferences(keys));
        const task = new taskpool.Task(backupWorker, false, data, key, encodeText(selection));
        const vault = await taskpool.execute(task) as ArrayBuffer;
        if (key.byteLength) new Uint8Array(key).fill(0);
        if (!current()) throw new Error('stale preferences');
        const expected = revisionOf(vault);
        choosing = true;
        const selected = await this.pickDocument(true, true);
        if (!selected) { this.fileMessage = '已取消导出。'; return; }
        if (!this.documentCurrent(context.source, context.vpn) || this.sourceRevision !== context.sourceRevision) {
          throw new Error('stale source');
        }
        this.preferenceState().checked(state.revision);
        const written = await taskpool.execute(new taskpool.Task(writeBackupWorker, selected, vault)) as string;
        if (expected !== written) throw new Error('changed file');
        this.fileMessage = `已新建并回读加密偏好文件，共 ${keys.length} 项。`;
      } else {
        const file = await taskpool.execute(new taskpool.Task(readPreferenceWorker, this.documentUri)) as PreferenceFile;
        if (!current()) throw new Error('stale preferences');
        const task = new taskpool.Task(backupWorker, true, file.vault, key, encodeText(selection));
        const patch = await taskpool.execute(task) as ArrayBuffer;
        try {
          if (!current()) throw new Error('stale preferences');
          this.preferenceState().checked(state.revision);
          this.showPreferenceReview(this.preferenceDocuments.review(state, keys, decodeText(patch), file.identity,
            (value: DnsSettings): SettingsPreview => this.previewDns(value, true), hashText));
        } finally { new Uint8Array(patch).fill(0); }
      }
    } catch (error) {
      if (!choosing && this.preferenceContext !== context) return;
      this.clearDocument();
      const reason = (error as Error).message;
      if (reason === 'unchanged preferences') this.fileMessage = '所选偏好与本机相同，无需导入。';
      else if (reason.startsWith('stale ')) this.fileMessage = '配置或本机设置已变化，请重新选择。';
      else this.fileMessage = create ? '导出未确认。请保留默认文件名并检查写入权限。' : '未导入。请核对偏好文件、口令与所选项目。';
    } finally {
      if (key.byteLength) new Uint8Array(key).fill(0);
      this.busy = false;
    }
  }

  private async confirmPreferences(): Promise<void> {
    const review = this.preferenceReview;
    const context = this.preferenceContext;
    if (!review || !context || this.busy) return;
    const uri = this.documentUri;
    this.busy = true;
    try {
      await this.preferenceDocuments.confirm(review, (): string[] => this.preferenceKeys,
        (): boolean => this.documentUri === uri && this.preferenceCurrent(context), async (): Promise<string> => {
          const file = await taskpool.execute(new taskpool.Task(readPreferenceWorker, uri)) as PreferenceFile;
          return file.identity;
        }, (pending: PreferenceReview): boolean => this.savePreferences(pending.before.settings,
          pending.candidate, pending.preview, pending));
      this.canUndoPreferences = this.preferenceDocuments.canUndo();
      this.loadPreferences();
      this.fileMessage = (review.undo ? '已离线撤销本次偏好导入。' : '已保存并回读所选偏好。') + '下次连接时使用。';
    } catch (error) {
      if (review === this.preferenceReview) {
        this.fileMessage = (error as Error).message === 'preference save failed' ? this.routingMessage :
          '未写入。文件、设置或连接状态有变化，或预览已过期，请重新审阅。';
      }
    } finally {
      if (review === this.preferenceReview) this.clearDocument();
      this.busy = false;
    }
  }

  private undoDocument(): void {
    if (!this.session || !this.offline() || !this.showDocuments) return;
    this.clearDocument();
    try {
      this.reviewDocument(this.documents.undo(this.session, revisionOf), this.documentSource(), this.observedSession, '');
    } catch {
      this.documents.cancel();
      this.fileMessage = '没有可用的上一版，或原配置和手选策略已变化。';
    }
  }

  private reviewDocument(review: BackupReview, before: BackupSource | undefined, vpn: string, uri: string): void {
    const candidate = review.candidate;
    const data = candidate.session.data;
    const counts = this.inspect(data);
    const saved = readSelections(this.context.filesDir, candidate.scope);
    const settings = this.readDns();
    const overrides = settings.json();
    const runtime = this.runtime(data, settings);
    const preview = JSON.parse(core.selectionPreview(runtime.bytes, saved.launch())) as Snapshot;
    if (preview.origin !== 'live_runtime' || preview.status !== 'ok' || !preview.groups ||
        preview.takeover.tun_active !== false || preview.mode !== runtime.routing) throw new Error('invalid preview');
    saved.verify(preview.groups);
    const epoch = this.documentEpoch;
    const current = (): boolean => {
      if (epoch !== this.documentEpoch || !this.documentCurrent(before, vpn) ||
          !saved.matches(readSelections(this.context.filesDir, candidate.scope)) || this.readDns().json() !== overrides) return false;
      if (candidate.temporary) return true;
      if (candidate.session.managed()) return sameBytes(data, this.readCopy(candidate.slot));
      const original = readImport(this.context.cacheDir + PROFILE);
      return original.scope === candidate.scope && sameBytes(original.data, data);
    };
    if (!current()) throw new Error('stale');
    const diff = before ? `当前配置 → ${review.undo ? '上一会话' : '文件备份'}\n` +
      this.compareProfiles(before.session.data, data) + '\n' : '';
    const cancel = (): void => {
      if (epoch !== this.documentEpoch) return;
      this.clearDocument();
      this.fileMessage = '已取消，当前配置未改变。';
    };
    this.fileMessage = '';
    AlertDialog.show({
      title: review.undo ? '撤销本次文件恢复？' : '从加密文件恢复？',
      message: diff + `${counts.rules} 条规则 / ${counts.groups} 个策略组 / ${counts.nodes} 个节点\n` +
        `配置 SHA-256：${revisionOf(data).slice(0, 16)}…\n下次连接：${routingLabel(runtime.routing)}，` +
        `恢复 ${saved.names.length} 个手选策略。默认成员可能直连。\n` +
        (runtime.vpnBlock ? vpnBlockMessage(runtime.vpnBlock) + '\n' : '') +
        (review.undo ? '仅恢复上一会话，不读取备份文件。' : '确认时重新核对密文。仅替换本次会话，如需留存请另存托管副本。') +
        '不修改原文件和远端记录，不连接 VPN。',
      cancel: cancel, primaryButton: { value: '取消', action: cancel },
      secondaryButton: { value: review.undo ? '确认撤销' : '确认恢复', action: () => {
        if (epoch === this.documentEpoch) this.confirmDocument(review, before, uri, current);
      } }
    });
  }

  private async confirmDocument(review: BackupReview, before: BackupSource | undefined, uri: string,
    current: () => boolean): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    const epoch = this.documentEpoch;
    try {
      await this.documents.confirm(review, before, current, async (): Promise<string> => revisionOf(await this.readDocument(uri)),
        revisionOf, (source: BackupSource): void => {
          const counts = this.inspect(source.session.data);
          this.openedSlot = source.slot;
          this.publish(source.session, counts, source.scope, source);
        });
      this.canUndoDocument = this.documents.canUndo(this.session);
      this.fileMessage = review.undo ? '已离线撤销，原文件和同步记录未改变。' : '已恢复到本次会话，尚未连接。';
    } catch {
      if (epoch === this.documentEpoch) this.fileMessage = '未采用。文件、配置、手选策略或连接状态有变化，请重新审阅。';
    } finally { this.busy = false; }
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
      const review = '当前配置 → 所选文件\n' + this.compareProfiles(current.data, data);
      AlertDialog.show({
        title: '替换当前配置？',
        message: review + '\n仅更新应用缓存，不会自动连接。',
        primaryButton: { value: '取消', action: () => {} },
        secondaryButton: { value: '确认替换', action: () => {
          try {
            if (this.editing || current !== this.session || !this.offline()) throw new Error('stale');
            if (!current.sample && !sameBytes(current.data, this.currentSource())) throw new Error('stale source');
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
    this.pending = '';
    this.reply = '';
    this.inspecting = 0;
    this.dnsPending = '';
    this.dnsReply = '';
  }

  private clearRequests(): void {
    this.ruleFilter = -1;
    this.requestQuery = '';
    this.requestRoute = '';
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

  private cancelNetwork(review?: NetworkReview): void {
    if (!this.network || (review && this.network !== review)) return;
    this.network.cancel();
    this.network = undefined;
    this.networkBusy = false;
    this.probes.cancel();
    this.probes.completed(false);
  }

  private controlReady(): boolean {
    return !this.networkBusy && !this.busy && !this.pending && this.view?.controlsAvailable === true && !!this.captureSession();
  }

  private currentReview(review: NetworkReview): boolean {
    if (this.network !== review) return false;
    this.refresh();
    if (this.network !== review) return false;
    if (this.captureSession() === review.session && this.view?.controlsAvailable === true) return true;
    this.cancelNetwork(review);
    return false;
  }

  private controlReadback(review: NetworkReview): void {
    if (!this.view || this.view.session !== review.session || review.guard === undefined || review.probes === undefined) return;
    if (this.view.sampled > review.readStarted) return;
    this.controlReadAt = review.readStarted;
    this.view.guard = review.guard;
    this.view.healthProbes = review.probes;
    this.probes.observe(review.session, review.probes, this.probes.eligible);
  }

  private changeProbes(): void {
    if (this.probes.enabled === true) this.reviewNetwork(STOP_PROBES);
    else if (this.probes.enabled === false && this.probes.eligible) this.reviewNetwork(START_PROBES);
  }

  private async reviewNetwork(op: string): Promise<void> {
    const session = this.captureSession();
    this.refresh();
    if (!op || !session || session !== this.captureSession() || !this.controlReady()) return;
    const probe = op === START_PROBES || op === STOP_PROBES;
    if (probe) this.probes.message = '';
    else this.guardMessage = '';
    const review = new NetworkReview(session, op, async (id: string, request: string): Promise<string> => {
      const task = new taskpool.Task(networkWorker, this.context.cacheDir, id, request, uptime());
      return await taskpool.execute(task) as string;
    }, uptime);
    this.network = review;
    this.networkBusy = true;
    const ready = await review.begin();
    if (!this.currentReview(review)) return;
    this.controlReadback(review);
    const grant = op === START_PROBES && ready ? this.probes.begin() : null;
    if (!ready || (op === START_PROBES && !grant)) {
      const message = '状态已变化或未能确认，请核对本次连接后再试。';
      if (probe) this.probes.message = message;
      else this.guardMessage = message;
      this.cancelNetwork(review);
      return;
    }
    if (op === STOP_PROBES) {
      await this.confirmNetwork(review);
      return;
    }
    const action = guardAction(review.guard);
    const note = op === 'reset' ? '请先排除故障。解除后恢复流量，故障阻断仍待命，不会恢复测速授权。' :
      op === 'arm' ? '内核检测到故障时将阻断流量，需手动解除。' : '关闭后，本次连接不再因内核故障阻断流量。';
    AlertDialog.show({
      title: probe ? '仅本次 VPN 连接开启定期测速？' : action + '？',
      message: probe ? PROBE_NOTICE : note + '\n' + GUARD_SCOPE,
      cancel: () => this.cancelNetwork(review),
      primaryButton: { value: '取消', action: () => this.cancelNetwork(review) },
      secondaryButton: { value: probe ? '信任并仅本次开启' : action, action: () => {
        if (!this.currentReview(review)) return;
        if (grant && !this.probes.confirm(grant)) {
          this.cancelNetwork(review);
          return;
        }
        this.confirmNetwork(review);
      } }
    });
  }

  private async confirmNetwork(review: NetworkReview): Promise<void> {
    const probe = review.op === START_PROBES || review.op === STOP_PROBES;
    if (probe) this.probes.submitted(review.op);
    const accepted = await review.confirm(this.captureSession());
    if (!this.currentReview(review)) return;
    this.controlReadback(review);
    if (probe) this.probes.completed(accepted);
    else this.guardMessage = accepted ? '' : '操作未确认。请核对当前阻断状态后再试。';
    this.cancelNetwork(review);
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

  private localModules(): boolean {
    return !this.view && !this.dnsLocked && !this.vpnAction && this.imported && !this.sampleOnly &&
      !this.openedSlot.startsWith('@') && !this.editing && typeof core.moduleLibrary === 'function';
  }

  private updateTabs(): void {
    // A live declaration takes precedence. Disconnected, the local library and
    // rewrite inspector are independent of TUN and never enable runtime features.
    const profile = (this.view ? hasEnhancements(this.view.enhancements) : this.localModules()) ? 4 : 3;
    if (this.profileTab === profile) return;
    if (this.active === this.profileTab) this.active = profile;
    else if (this.active === 3) {
      this.active = 0;
      this.featureNotice = '增强功能在当前设备不可用，已返回首页。';
    }
    this.profileTab = profile;
  }

  private refresh(): void {
    const now = new Date();
    const day = dateLabel(now);
    const rollover = this.today !== day;
    this.today = day;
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
      const today = localDate(now.getTime());
      if (localDate(view.sampled) !== today) view.dns_today = undefined;
      if (this.view?.session !== view.session) {
        this.cancelNetwork();
        this.guardMessage = '';
        this.controlReadAt = 0;
        this.ruleFilter = -1;
        this.hitOffset = 0;
        this.query = '';
        this.nodeFilter = '';
        this.selectedNode = '';
        this.showNode = false;
        this.resetCommands();
        const group = homePolicyGroup(view);
        this.expanded = group ? [group.name] : [];
        this.requestQuery = '';
        this.requestRoute = '';
      }
      // A periodic file sample taken before the private readback must not
      // undo that result while waiting for the next heartbeat.
      if (this.view && view.sampled <= this.controlReadAt) {
        view.guard = this.view.guard;
        view.healthProbes = this.view.healthProbes;
      }
      const revoke = this.requests.observe(view.session, view.requestCapture);
      this.probes.observe(view.session, view.healthProbes, view.groups.some((g: Group): boolean =>
        g.kind === 'url-test' || g.kind === 'fallback' || g.kind === 'load-balance' || g.kind === 'smart-ewma'));
      // DNS may span two 3 s heartbeats plus the resolver's 5 s timeout.
      const expired = Date.now() - this.issued > (this.dnsPending ? 2 * MAX_AGE : MAX_AGE);
      if (this.pending && (view.replyId === this.pending || expired)) {
        const message = view.replyId === this.pending ? view.reply : '请求超时，请重试。';
        if (this.requests.pending) this.requests.completed(view.replyId === this.pending && view.reply === '');
        else if (this.dnsPending) this.dnsReply = message;
        else this.reply = message;
        this.dnsPending = '';
        this.pending = '';
      }
      if (rollover || this.view?.session !== view.session || this.view?.sampled !== view.sampled) {
        this.traffic = new TerminalTraffic(view, this.view);
        if (this.showTraffic) {
          if (view.history && this.traffic.window) {
            const key = this.view?.session === view.session ? this.pickedBar?.key : undefined;
            this.trafficDetails = new TrafficDetails(this.traffic.window, this.trafficDetails?.chart.week ?? false);
            this.pickedBar = this.trafficDetails.chart.selection(key ?? '');
          } else {
            this.showTraffic = false;
          }
        }
        this.view = view;
      }
      if (revoke) this.submit(view.session, STOP_CAPTURE);
      else if (this.active === 2 && !this.pending && !this.vpnAction && this.requests.authorized) {
        this.pollRequests(view.session);
      }
    } else if (this.view) {
      this.clearRequests();
      this.requests.observe('');
      this.cancelNetwork();
      this.guardMessage = '';
      this.probes.observe('');
      this.traffic = new TerminalTraffic();
      this.showTraffic = false;
      this.showNode = false;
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
    this.updateTabs();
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
    const dnsCommand = op === 'dns' || op === 'dns-clear';
    if (capture) {
      if (this.pending) this.resetCommands();
      this.requests.submitted(op);
      this.discardRequestReply();
    }
    const cmd: Command = { session: session, id: util.generateRandomUUID(), issued: Date.now(),
      op: op, group: group, member: member, connection: connection, dns: dns };
    if (!dnsCommand) this.inspecting = connection;
    try {
      replaceFile(this.context.cacheDir + COMMAND, JSON.stringify(cmd));
      this.pending = cmd.id;
      this.issued = cmd.issued;
      this.dnsPending = dnsCommand ? op : '';
      if (dnsCommand) this.dnsReply = '';
      else if (!capture) this.reply = '等待扩展响应…';
    } catch (_) {
      if (capture) this.requests.completed(false);
      else if (dnsCommand) this.dnsReply = '无法提交 DNS 操作。';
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
    return matchingMembers(group, this.query, this.sortRtt);
  }

  private readRuleRows(start: number): void {
    this.ruleRows = [];
    this.ruleStart = start;
    this.ruleCount = 0;
    this.ruleNotice = '';
    const source = this.profile;
    if (!source || source.byteLength > EDIT_LIMIT) {
      this.ruleNotice = source ? '配置超过 256 KiB，不能逐条预览。' : '导入本地配置后可查看规则。';
      return;
    }
    try {
      const reader = new SourceEdit(source, this.sampleOnly);
      const page = reader.rulePage(decodeText(source), start, encodeText, decodeText,
        (data: ArrayBuffer, path: ArrayBuffer, value: ArrayBuffer): string => core.patch(data, path, value));
      this.ruleRows = page.fields.filter((item: EditField): boolean => item.kind === 'rule');
      this.ruleCount = page.total;
      if (!page.total) this.ruleNotice = '当前配置没有自定义规则。';
    } catch (_) {
      this.ruleNotice = '当前配置不支持逐条预览，请在「配置」中查看原文。';
    }
  }

  private probeLabel(member?: Member): string {
    return member?.timeout ? '超时' : this.latency(member?.probe ?? null);
  }

  private latency(value: number | null): string {
    return value === null ? EMPTY : `${value} ms`;
  }

  private disconnecting(): boolean {
    return !!this.view || this.observedPhase === '断开失败' || this.vpnAction === '正在断开';
  }

  private guardReading(): string {
    return guardStatus(this.view, this.observedPhase, this.vpnAction, Date.now());
  }

  private vpnReading(): string {
    return vpnObservation(this.vpnAction, !!this.vpnError, this.view, this.dnsLocked, this.guardReading() === GUARD_BLOCKED);
  }

  private vpnStatus(): string {
    if (this.vpnError) return this.disconnecting() ? '断开失败' : '连接失败';
    if (!this.vpnAction && this.guardReading() === GUARD_BLOCKED) return '内核已阻断';
    return this.vpnAction || (this.observedPhase === '连接失败' ? '未连接' : this.observedPhase);
  }

  private switchEnabled(): boolean {
    return !this.busy && (!this.vpnAction || !!this.vpnError) &&
      this.observedPhase !== '正在连接' && this.observedPhase !== '正在断开' &&
      (this.disconnecting() || (this.imported && !this.sampleOnly && !this.editing));
  }

  private reviewVpn(): void {
    if (!this.disconnecting()) {
      this.changeVpn(true);
      return;
    }
    this.confirmSession = this.observedSession;
    this.disconnectDialog.open();
  }

  private async changeVpn(start: boolean, reviewedSession: string = ''): Promise<void> {
    if (this.busy) return;
    this.refresh();
    if (!this.switchEnabled() || start === this.disconnecting()) return;
    // A new extension may have replaced the session while the confirmation was open.
    if (!start && reviewedSession !== this.observedSession) return;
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
      Path({ width: 16, height: 32, commands: pixelPath('M0 8 L8 0 M0 16 L16 0 M0 24 L16 8 M0 32 L16 16 M8 32 L16 24') })
        .fill(Color.Transparent).stroke($r('app.color.secondary')).strokeWidth(1).opacity(0.42)
        .accessibilityLevel('no')
      Text(value).fontFamily(BODY).fontSize(14).fontColor($r('app.color.ink')).layoutWeight(1)
    }.width('100%').constraintSize({ minHeight: 48 }).padding({ left: 6, right: 10, top: 8, bottom: 8 })
      .backgroundColor($r('app.color.tint'))
  }

  @Builder
  tab(index: number, title: string, label: string) {
    Stack({ alignContent: Alignment.BottomEnd }) {
      Stack({ alignContent: Alignment.End }) {
        if (this.active === index) { contours() }
        Column({ space: 2 }) {
          terminalIcon({ key: label, selected: this.active === index })
          Text(title).fontFamily(BODY).minFontSize('12vp').maxFontSize(13).maxLines(1).layoutWeight(1).width('100%')
            .fontWeight(this.active === index ? FontWeight.Bold : FontWeight.Medium)
            .fontColor(labelInk(label, this.active === index))
            .textAlign(TextAlign.Center)
        }.width('100%').height('100%').padding({ top: 2, bottom: 2 })
      }.width('100%').height('100%').clip(true)
        .border({ width: this.active === index ? 1.5 : 0, color: $r('app.color.command') })
        .backgroundColor(this.active === index ? $r('app.color.accent') : $r('app.color.surface'))
        .shadow({ radius: 0.1, color: this.active === index ? '#E6121212' : Color.Transparent, offsetX: 2, offsetY: 2 })
      if (this.active === index) {
        Path({ width: 6, height: 6, commands: pixelPath('M6 0 L6 6 L0 6 Z') }).fill($r('app.color.surface'))
          .accessibilityLevel('no')
        Path({ width: 6, height: 6, commands: pixelPath('M6 0 L0 6') }).stroke($r('app.color.command'))
          .strokeWidth(1.5).accessibilityLevel('no')
      }
    }.width('100%').height('100%').padding({ left: 4, right: 4, top: 4, bottom: 6 })
      .accessibilityGroup(true).accessibilityText(title + (this.active === index ? '，当前标签' : ''))
  }

  @Builder
  commandBar() {
    Row({ space: 9 }) {
      Stack({ alignContent: Alignment.BottomEnd }) {
        Text('C').fontSize('15vp').fontWeight(FontWeight.Bolder).fontFamily(DISPLAY)
          .fontColor($r('app.color.command')).width(29).height(29).textAlign(TextAlign.Center)
          .backgroundColor($r('app.color.accent'))
        Path({ width: 6, height: 6, commands: pixelPath('M6 0 L6 6 L0 6 Z') }).fill($r('app.color.graphite'))
      }.accessibilityLevel('no-hide-descendants')
      Text('CLASHNEXT').layoutWeight(1).minFontSize('11vp').maxFontSize(15).maxLines(1)
        .fontWeight(FontWeight.Bolder).fontFamily(DISPLAY).letterSpacing(1.4).fontColor($r('app.color.command_text'))
        .accessibilityText('ClashNext')
      this.smallAction('偏好', () => this.openTools('偏好'))
    }.width('100%').constraintSize({ minHeight: 53 }).padding({ left: 16, right: 12 })
      .backgroundColor($r('app.color.graphite'))
    Row() {
      Row().layoutWeight(1).height(3).backgroundColor('#FF00F0')
      Row().layoutWeight(1).height(3).backgroundColor($r('app.color.accent'))
      Row().layoutWeight(1).height(3).backgroundColor('#00FFA2')
    }.width('100%').accessibilityLevel('no-hide-descendants')
  }

  @Builder
  smallAction(label: string, action: () => void) {
    Button({ type: ButtonType.Normal }) {
      Stack({ alignContent: Alignment.End }) {
        Image($r('app.media.card_hatch')).width(36).height(36).objectFit(ImageFit.Fill).accessibilityLevel('no')
        Row({ space: 6 }) {
          Row().width(label.length > 2 ? 12 : 28).height(1).backgroundColor($r('app.color.command_muted')).opacity(0.6)
          Text(label).fontFamily(BODY).fontSize(12).fontColor($r('app.color.command_text')).constraintSize({ maxWidth: 114 })
          targetMark(14, $r('app.color.command_text'))
        }.constraintSize({ minWidth: 100, minHeight: 36 }).justifyContent(FlexAlign.End)
          .padding({ left: 12, right: 9, top: 4, bottom: 4 })
      }.backgroundColor($r('app.color.command_button')).borderRadius(32).clip(true).border({ width: 1, color: '#C7FFFFFF' })
    }.padding(0).constraintSize({ minHeight: 48 }).backgroundColor(Color.Transparent)
      .accessibilityText(label).onClick(() => action())
  }

  private pageCategory(): string {
    return this.sections[this.active === this.profileTab ? 4 : this.active];
  }

  @Builder
  pageTop() {
    Flex({ wrap: FlexWrap.Wrap, justifyContent: FlexAlign.SpaceBetween, alignItems: ItemAlign.Center }) {
      Column({ space: 2 }) {
        eyebrow({ label: terminalEnglish(this.pageCategory()), category: this.pageCategory() })
        Text(this.titles[this.active === this.profileTab ? 4 : this.active]).fontFamily(BODY)
          .fontSize(18).fontWeight(FontWeight.Bold).fontColor(labelInk(this.pageCategory()))
      }.alignItems(HorizontalAlign.Start).margin({ right: 12 })
      if (this.active === 1 && this.controlReady() && this.probes.enabled !== undefined &&
        (this.probes.enabled || (this.probes.eligible && this.view?.guard !== 'blocked'))) {
        this.smallAction(this.probes.enabled ? '停止本次测速' : '定期测速', () => this.changeProbes())
      } else if (this.active === 2) {
        Text(this.view?.active === undefined ? '活动连接 / 未采样' : `${quantity(this.view?.active)} 个活动连接`)
          .fontFamily(DISPLAY).fontSize(13).fontColor($r('app.color.secondary')).textAlign(TextAlign.End)
      } else if (this.active === this.profileTab && !this.editing && !this.showSync && !this.showModules &&
        !this.showDocuments && !this.converting) {
        this.smallAction('偏好', () => this.openTools('偏好'))
      }
    }.width('100%').constraintSize({ maxWidth: 720, minHeight: 64 }).padding({ left: 16, right: 16, top: 8, bottom: 8 })
      .border({ width: { bottom: 1 }, color: $r('app.color.edge') })
  }

  private count(value: number | undefined, unit: string = ''): string {
    return value === undefined ? EMPTY : `${quantity(value)}${unit}`;
  }

  private profileLabel(): string {
    return this.editing ? '配置编辑中' : this.sourceLabel();
  }

  private sourceLabel(): string {
    if (!this.imported) return '无配置';
    if (this.sampleOnly) return '示例配置';
    if (this.temporaryDocument) return '加密文件 / 本次会话';
    if (this.openedSlot.startsWith('@')) return '模块候选副本';
    if (this.managed) return this.openedSlot || '托管副本';
    return this.feeds.some((row: SubscriptionRow): boolean => row.scope === this.sourceScope) ? '订阅配置' : '本地配置';
  }

  private sessionLabel(): string {
    const profile = this.view && !this.boundToLive() ? '运行配置' : this.profileLabel();
    if (!this.view) return profile;
    const start = this.view.startedAt;
    if (!start || start > this.view.sampled) return profile;
    const seconds = Math.floor((this.view.sampled - start) / 1000);
    if (seconds < 60) return `${profile} · ${seconds} 秒`;
    const minutes = Math.floor(seconds / 60);
    return `${profile} · ` + (minutes >= 60 ? `${Math.floor(minutes / 60)} 小时 ` : '') + `${minutes % 60} 分`;
  }

  private openPolicy(page: string): void {
    if (this.active === 0 && (page === 'groups' || page === 'nodes')) {
      this.query = '';
      this.nodeFilter = '';
    }
    this.policyPage = page;
    this.routingFirst = false;
    if (page !== 'nodes') this.exitMap = false;
    this.selectedNode = '';
    if (page === 'rules') {
      this.hitOffset = 0;
      this.readRuleRows(0);
    }
    if (this.active === 1) {
      this.policyScroller.scrollEdge(Edge.Top);
      if (this.widePolicy) this.memberScroller.scrollEdge(Edge.Top);
    } else {
      this.scrollToRouting = true;
      this.active = 1;
    }
  }

  private goProfile(subscriptions: boolean): void {
    this.subsFirst = subscriptions;
    this.active = this.profileTab;
  }

  private switchLabel(): string {
    if (this.vpnError) return this.disconnecting() ? '重试断开' : '重试连接';
    if (this.vpnAction) return this.vpnAction + '…';
    if (this.observedPhase === '正在连接' || this.observedPhase === '正在断开') return this.observedPhase + '…';
    return this.disconnecting() ? '断开连接' : '连接';
  }

  @Builder
  displayWord(word: string) {
    Text(word).fontFamily(WORDMARK).fontSize(`${this.wordSize()}vp`).lineHeight(`${this.wordSize()}vp`)
      .fontWeight(FontWeight.Regular).maxLines(1).fontColor($r('app.color.ink')).accessibilityLevel('no')
  }

  private wordSize(): number {
    // Two equal columns, 16 vp side insets and an 8 vp gap: 380 / 414 vp breakpoints.
    if (this.terminalSize >= 187) return 92;
    if (this.terminalSize >= 170) return 84;
    return Math.min(this.terminalSize / 2, 76);
  }

  @Builder
  wordmark() {
    Column() {
      // Both the solid and hollow shapes are filled glyphs in the same regular face.
      this.displayWord('便携')
      this.displayWord('终端')
    }.accessibilityGroup(true).accessibilityText('便携终端')
  }

  @Builder
  homeNotice(flag: string, message: string, ink: Resource) {
    Row({ space: 8 }) {
      Text(flag).fontFamily(BODY).fontSize(12).fontWeight(FontWeight.Bold).padding(4)
        .backgroundColor($r('app.color.accent')).fontColor($r('app.color.command'))
        .border({ width: 1, color: $r('app.color.command') })
      Text(message).fontFamily(BODY).layoutWeight(1).fontSize(13).fontColor(ink)
    }.width('100%').constraintSize({ minHeight: 48 }).padding(8).backgroundColor($r('app.color.surface'))
      .border({ width: 1, color: $r('app.color.ink') }).accessibilityGroup(true)
  }

  @Builder
  policyLegend() {
    if (!this.traffic.window) {
      this.emptyState('收到 VPN 流量采样后，这里会按策略列出今日用量和占比。')
    } else {
      this.ringLegend({ ring: this.traffic.policy })
    }
    if (this.view?.history && this.view?.daily) { this.trafficLink() }
  }

  @Builder
  transferPair(pair: Transfers) {
    Text() {
      Span(`↑ ${pair.up}`).fontColor($r('app.color.rules_text'))
      Span(`　↓ ${pair.down}`).fontColor($r('app.color.requests_text'))
    }.fontFamily(DISPLAY).fontSize(13).fontWeight(FontWeight.Bold).accessibilityText(`上传 ${pair.up}，下载 ${pair.down}`)
  }

  @Builder
  hero() {
    Column({ space: 4 }) {
      Text(`// PORTABLE TERMINAL / ${this.today}`).fontFamily(DISPLAY).letterSpacing(1.1)
        .fontSize(11).fontWeight(FontWeight.Bold).fontColor($r('app.color.requests_text'))
      Row({ space: 8 }) {
        Column({ space: 2 }) {
          this.wordmark()
          Flex({ wrap: FlexWrap.Wrap, alignItems: ItemAlign.Center }) {
            Text(this.vpnStatus()).fontFamily(BODY).fontSize(14).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
              .margin({ right: 8, top: 3, bottom: 3 })
            Text('增强模式').fontFamily(BODY).fontSize(11)
              .fontColor(this.vpnStatus() === '已连接' ? $r('app.color.ink') : $r('app.color.secondary'))
              .padding({ left: 5, right: 5, top: 2, bottom: 2 })
              .border({ width: 1, style: this.vpnStatus() === '已连接' ? BorderStyle.Solid : BorderStyle.Dashed,
                color: this.vpnStatus() === '已连接' ? $r('app.color.ink') : $r('app.color.secondary') })
              .accessibilityText('增强模式（系统 VPN）')
          }.width('100%')
        }.layoutWeight(1).alignItems(HorizontalAlign.Start)
        Column() {
          TrafficDial({ dialSize: Math.min(this.terminalSize, 172), reading: this.traffic.policy, scope: this.traffic.scope })
          EfAction({ label: this.switchLabel(), primary: true, actionEnabled: this.switchEnabled(),
            onPress: () => this.reviewVpn() }).id('connection-switch').width('100%')
            .constraintSize({ maxWidth: 172 }).margin({ top: -4 })
        }.layoutWeight(1)
      }.width('100%').margin({ bottom: 4 }).onAreaChange((_old: Area, area: Area) => {
        const size = Math.floor((Number(area.width) - 8) / 2);
        if (size > 0) this.terminalSize = Math.min(187, size);
      })
      if (this.vpnError) { this.homeNotice('出错', this.vpnError, $r('app.color.ink')) }
      if (this.guardReading() === GUARD_BLOCKED) { this.homeNotice('阻断', GUARD_NOTICE, $r('app.color.ink')) }
      if (this.view?.historyNote) { Detail({ value: this.view.historyNote }) }
      if (!this.view && (!this.imported || this.sampleOnly || this.editing)) {
        Button({ type: ButtonType.Normal }) {
          this.homeNotice('提示', this.editing ? '配置编辑中。返回编辑' :
            this.sampleOnly ? '示例配置仅供预览。去导入' : '还没有配置，先导入一个才能连接。去导入', labelInk('PROFILE'))
        }.width('100%').constraintSize({ minHeight: 48 }).padding(0).backgroundColor(Color.Transparent)
          .accessibilityText(this.editing ? '配置编辑中，返回编辑' : '去导入 Clash YAML 配置')
          .onClick(() => this.goProfile(false))
      }
      Divider().strokeWidth(1).color($r('app.color.edge')).margin({ top: 4, bottom: 3 })
      Flex({ wrap: FlexWrap.Wrap, justifyContent: FlexAlign.SpaceBetween, alignItems: ItemAlign.Center }) {
        Text(this.sessionLabel()).fontFamily(BODY).fontSize(13).fontColor($r('app.color.ink')).margin({ right: 4 })
        this.transferPair({ up: this.traffic.up, down: this.traffic.down })
      }.width('100%')
      Button({ type: ButtonType.Normal }) {
        Row({ space: 6 }) {
          Path({ width: 7, height: 8, commands: pixelPath('M0 0 L7 4 L0 8 Z') }).fill($r('app.color.policies_text'))
            .rotate({ angle: this.legendOpen ? 90 : 0 }).accessibilityLevel('no')
          Flex({ wrap: FlexWrap.Wrap, alignItems: ItemAlign.Center }) {
            Text('今日策略流量').fontFamily(BODY).fontWeight(FontWeight.Medium).fontSize(12)
              .fontColor($r('app.color.policies_text')).margin({ right: 10 })
            if (this.traffic.window && this.traffic.window.total !== undefined) {
              this.transferPair({ up: bytesLabel(this.traffic.window.daily.uploaded), down: bytesLabel(this.traffic.window.daily.downloaded) })
            } else {
              Text(EMPTY).fontFamily(BODY).fontSize(12).fontColor($r('app.color.secondary'))
            }
          }.layoutWeight(1)
        }.width('100%')
      }.id('policy-legend').width('100%').constraintSize({ minHeight: 48 }).padding(0).backgroundColor(Color.Transparent)
        .accessibilityText(`今日策略流量 ${this.traffic.summary}，${this.legendOpen ? '收起' : '展开'}图例`)
        .onClick(() => { this.legendOpen = !this.legendOpen; })
      if (this.legendOpen) { this.policyLegend() }
    }.width('100%').alignItems(HorizontalAlign.Start)
  }

  @Builder
  ringLegend(data: Legend) {
    Detail({ value: data.ring.total === 0 ? `${data.ring.window} │ ${data.ring.queries ? '这个时段还没有数据' : data.ring.amount(0)}` : data.ring.legend() })
    ForEach(data.ring.segments, (slice: Slice) => {
      Row({ space: 8 }) {
        Row().width(9).height(9).backgroundColor(series(slice.color)).accessibilityLevel('no')
        Text(slice.label).fontFamily(BODY).fontSize(13).fontColor($r('app.color.ink')).layoutWeight(1).wordBreak(WordBreak.BREAK_ALL)
        Text(data.ring.amount(slice.value)).fontFamily(DISPLAY).fontSize(13).fontColor($r('app.color.secondary'))
        Text(slice.share).fontFamily(DISPLAY).fontSize(13).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
      }.width('100%').constraintSize({ minHeight: 26 }).accessibilityGroup(true)
        .accessibilityText(`${slice.label}，${data.ring.amount(slice.value)}，占 ${slice.share}`)
    })
  }

  @Builder
  trafficLink() {
    EfAction({ label: '流量明细', onPress: () => {
      if (!this.traffic.window) return;
      this.trafficDetails = new TrafficDetails(this.traffic.window, false);
      this.pickedBar = null;
      this.showTraffic = true;
    } })
  }

  private switchTraffic(week: boolean): void {
    if (!this.trafficDetails || this.trafficDetails.chart.week === week) return;
    this.pickedBar = null;
    this.trafficDetails.chart = new TrafficChart(this.trafficDetails.window, week);
  }

  @Builder
  trafficBar(bar: Bar) {
    Button({ type: ButtonType.Normal }) {
      Column({ space: 3 }) {
        Stack({ alignContent: Alignment.Bottom }) {
          if (bar.state === '未到') {
            Row().width('100%').height(1).backgroundColor($r('app.color.secondary'))
          } else if (!bar.covered) {
            Row().width('100%').height('100%').border({ width: 1, color: $r('app.color.secondary'), style: BorderStyle.Dashed })
          } else if (bar.value === 0) {
            Row().width('100%').height(3).backgroundColor($r('app.color.secondary')).margin({ bottom: 2 })
          } else {
            Column() {
              if (bar.pair.uploaded) { Row().width('100%').height(bar.uploadHeight).backgroundColor(series('steel')) }
              if (bar.pair.downloaded) { Row().width('100%').height(bar.height - bar.uploadHeight).backgroundColor(series('teal')) }
            }.width('100%').height(bar.height).margin({ bottom: 2 })
          }
        }.width('100%').height(108).backgroundColor(bar.covered ? $r('app.color.tint') : Color.Transparent)
          .border({ width: this.pickedBar?.key === bar.key ? 2 : 0, color: $r('app.color.ink') })
        Text(bar.label).fontFamily(DISPLAY).minFontSize('8vp').maxFontSize(11).maxLines(1)
          .fontWeight(bar.current ? FontWeight.Bold : FontWeight.Medium).textAlign(TextAlign.Center)
          .fontColor(bar.current ? $r('app.color.command') : $r('app.color.secondary')).width('100%').height(22)
          .backgroundColor(bar.current ? $r('app.color.accent') : Color.Transparent)
          .border({ width: bar.current ? 1 : 0, color: $r('app.color.command') })
      }.width('100%')
    }.width('100%').height(133).padding(0).backgroundColor(Color.Transparent).enabled(bar.covered)
      .accessibilityGroup(true).accessibilityText(bar.spoken(this.pickedBar?.key === bar.key))
      .onClick(() => { this.pickedBar = this.trafficDetails?.chart.selection(bar.key) ?? null; })
  }

  @Builder
  trafficBars() {
    if (this.trafficDetails && this.trafficDetails.chart.bars.length) {
      List({ space: 4, initialIndex: this.trafficDetails.chart.initialIndex }) {
        ForEach(this.trafficDetails.chart.bars, (bar: Bar) => {
          ListItem() {
            this.trafficBar(bar)
          }.width(this.trafficDetails?.chart.week ? '14%' : 48).constraintSize({ minWidth: 48 })
        }, (bar: Bar): string => `${bar.key}:${bar.state}:${bar.current}:${bar.pair.uploaded}:${bar.pair.downloaded}:${bar.height}`)
      }.width('100%').height(142).listDirection(Axis.Horizontal)
      if (!this.trafficDetails.chart.week) { Detail({ value: '左右滑动查看时段。虚线框为未采样，短横线为未到，实心底线为实测零。' }) }
      if (this.pickedBar) {
        Text() {
          Span(`${this.pickedBar.title} │ 合计 ${bytesLabel(this.pickedBar.value)}`)
          Span(`　↑ ${bytesLabel(this.pickedBar.pair.uploaded)}`).fontColor($r('app.color.rules_text'))
          Span(`　↓ ${bytesLabel(this.pickedBar.pair.downloaded)}`).fontColor($r('app.color.requests_text'))
        }.fontFamily(DISPLAY).fontSize(14).fontColor($r('app.color.ink')).accessibilityText(this.pickedBar.spoken(true))
      }
    }
  }

  @Builder
  trafficContent() {
    if (this.trafficDetails) {
      Column({ space: 10 }) {
        SectionTitle({ title: `今日 ${this.traffic.policy.amount(this.trafficDetails.window.total)}`, label: 'TODAY' })
        Detail({ value: this.trafficDetails.window.label })
        Flex({ wrap: FlexWrap.Wrap }) {
          ForEach(this.trafficDetails.window.daily.days, (day: Day) => {
            Column({ space: 6 }) {
              Text(day.date.slice(5)).fontSize(12).fontFamily(DISPLAY)
                .fontColor(day.date === this.trafficDetails?.window.daily.date ? $r('app.color.command_text') : $r('app.color.secondary'))
              if (this.trafficDetails?.window.dayCovered(day)) {
                Text(bytesLabel(byteTotal(day))).fontFamily(DISPLAY).minFontSize('10vp').maxFontSize(15).maxLines(1)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(day.date === this.trafficDetails?.window.daily.date ? $r('app.color.command_text') : $r('app.color.ink'))
              } else {
                Text(EMPTY).fontFamily(BODY).fontSize(13).fontColor($r('app.color.command_text'))
              }
            }.width(this.wideHome ? '14%' : '25%').padding(6).alignItems(HorizontalAlign.Start)
              .backgroundColor(day.date === this.trafficDetails?.window.daily.date ? $r('app.color.graphite') : $r('app.color.surface'))
              .border({ width: { top: 3 }, color: day.date === this.trafficDetails?.window.daily.date ? series('teal') : $r('app.color.edge') })
              .accessibilityGroup(true).accessibilityText(this.trafficDetails?.window.daySpoken(day) ?? EMPTY)
          })
        }.width('100%')
        if (this.trafficDetails.window.total) {
          Row() {
            if (this.trafficDetails.window.daily.uploaded) {
              Row().layoutWeight(this.trafficDetails.window.daily.uploaded).height(12).backgroundColor(series('steel'))
            }
            if (this.trafficDetails.window.daily.downloaded) {
              Row().layoutWeight(this.trafficDetails.window.daily.downloaded).height(12).backgroundColor(series('teal'))
            }
          }.width('100%')
        }
        if (this.trafficDetails.window.total !== undefined) {
          Row({ space: 6 }) {
            Row().width(9).height(9).backgroundColor(series('steel'))
            Text('上传 ' + bytesLabel(this.trafficDetails.window.daily.uploaded)).fontFamily(DISPLAY).fontSize(13)
              .fontColor($r('app.color.rules_text')).layoutWeight(1)
            Row().width(9).height(9).backgroundColor(series('teal'))
            Text('下载 ' + bytesLabel(this.trafficDetails.window.daily.downloaded)).fontFamily(DISPLAY).fontSize(13)
              .fontColor($r('app.color.requests_text')).layoutWeight(1)
          }.width('100%')
        }
        Row() {
          this.segment('今日', () => !this.trafficDetails?.chart.week, () => this.switchTraffic(false))
          this.segment('近 7 天', () => this.trafficDetails?.chart.week ?? false, () => this.switchTraffic(true))
        }.width('100%').border({ width: 1, color: $r('app.color.ink') })
        SectionTitle({ title: this.trafficDetails.chart.week ? '每天' : '每小时', label: this.trafficDetails.chart.week ? 'DAILY' : 'HOURLY' })
        Detail({ value: this.trafficDetails.chart.caption })
        ForEach([this.trafficDetails.chart.scope], (_scope: string) => { this.trafficBars() })
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 8 }) {
        SectionTitle({ title: '今日按策略', label: 'POLICIES', category: 'POLICY' })
        this.ringLegend({ ring: this.traffic.policy })
        SectionTitle({ title: '今日按节点', label: 'NODES', category: 'NODES' })
        this.ringLegend({ ring: this.trafficDetails.node })
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 8 }) {
        SectionTitle({ title: '今日按实测出口', label: 'MEASURED EXITS', category: 'TRACE' })
        Row() {
          TrafficDial({ reading: this.trafficDetails.exit, scope: this.traffic.scope, dialSize: 184,
            center: `${this.trafficDetails.exit.segments.filter((s: Slice): boolean => !!s.key).length} 个地区`,
            note: `当前 IP 已核验 ${quantity(this.view?.verifiedCount)} / ${quantity(this.view?.nodeCount)}` })
        }.width('100%').justifyContent(FlexAlign.Center)
        this.ringLegend({ ring: this.trafficDetails.exit })
      }.alignItems(HorizontalAlign.Start).panel()
      Detail({ value: `本次 VPN 累计上传 ${this.count(this.view?.uploaded, ' B')} │ 累计下载 ${this.count(this.view?.downloaded, ' B')}` })
    }
  }

  @Builder
  trafficSheet() {
    Column({ space: 12 }) {
      Row() {
        SectionTitle({ title: '流量', label: 'TRAFFIC', category: 'TRAFFIC' }).layoutWeight(1)
        this.smallAction('完成', () => { this.showTraffic = false; })
      }.width('100%')
      Scroll() {
        Column({ space: 16 }) {
          this.trafficContent()
        }.width('100%').constraintSize({ maxWidth: 720 }).alignItems(HorizontalAlign.Start)
      }.width('100%').layoutWeight(1).align(Alignment.Top)
    }.width('100%').height('100%').padding(16).backgroundColor($r('app.color.launch_bg'))
  }

  @Builder
  seriesRow(label: string, value: number, total: number, color: Resource) {
    Row({ space: 8 }) {
      Blank().width(9).height(9).backgroundColor(color)
      Text(`${label} / ${value} 次 / ${(100 * value / total).toFixed(1)}%`).fontFamily(DISPLAY)
        .fontSize(14).fontColor($r('app.color.ink')).layoutWeight(1)
    }.width('100%')
  }

  @Builder
  distribution(values: number[], total: number) {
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
  metric(key: string, label: string, value: () => string, color: Resource, action: () => void) {
    Button({ type: ButtonType.Normal }) {
      Flex({ wrap: FlexWrap.Wrap, justifyContent: FlexAlign.End, alignItems: ItemAlign.Center }) {
        Row({ space: 4 }) {
          terminalIcon({ key: key, selected: this.focusedShortcut === key })
          Column() {
            Text(terminalEnglish(key)).fontFamily(DISPLAY).letterSpacing(0.35)
              .fontSize(9.5).fontWeight(FontWeight.Medium).wordBreak(WordBreak.BREAK_ALL)
              .fontColor(labelInk(key, this.focusedShortcut === key))
            Text(label).fontFamily(BODY).fontSize(14).fontWeight(FontWeight.Bold)
              .fontColor(labelInk(key, this.focusedShortcut === key))
          }.alignItems(HorizontalAlign.Start).flexShrink(1)
        }.padding({ right: 4 }).flexGrow(1)
        Text(value()).fontFamily(value() === EMPTY ? BODY : DISPLAY).fontWeight(value() === EMPTY ? FontWeight.Medium : FontWeight.Bolder)
          .fontColor(this.focusedShortcut === key ? $r('app.color.command') :
            value() === EMPTY ? $r('app.color.secondary') : $r('app.color.ink')).textAlign(TextAlign.End)
          .fontSize(value() === EMPTY ? 12 : 18).wordBreak(WordBreak.BREAK_ALL)
      }.width('100%').padding({ top: 6, bottom: 6, left: 6, right: 6 })
    }.id('home-' + key).layoutWeight(1).constraintSize({ minHeight: 48 }).padding(0).borderRadius(0)
      .backgroundColor(this.focusedShortcut === key ? $r('app.color.accent') : $r('app.color.surface'))
      .border({ width: { bottom: 3 }, color: color })
      .onFocus(() => { this.focusedShortcut = key; })
      .onBlur(() => { if (this.focusedShortcut === key) this.focusedShortcut = ''; })
      .accessibilityText(`${label} / ${value()}`).onClick(() => action())
  }

  @Builder
  shortcuts() {
    Column({ space: 8 }) {
      Row({ space: 8 }) {
        this.metric('REQUESTS', '活动请求', () => quantity(this.view?.active), $r('app.color.request_series'),
          () => { this.active = 2; })
        EfAction({ label: '网络增强', onPress: () => this.openTools('网络增强') }).layoutWeight(1)
      }.width('100%')
      SectionTitle({ title: '工具', label: 'TOOLS', category: 'TOOLS' })
      Row({ space: 6 }) {
        EfAction({ label: '测试', onPress: () => this.openTools('测试') }).layoutWeight(1)
        EfAction({ label: '抓包', onPress: () => this.openTools('抓包') }).layoutWeight(1)
        EfAction({ label: '诊断', onPress: () => this.openTools('诊断') }).layoutWeight(1)
      }.width('100%')
      SectionTitle({ title: '配置与订阅', label: 'PROFILES', category: 'PROFILE' })
      Row({ space: 8 }) {
        EfAction({ label: '配置文件', onPress: () => this.goProfile(false) }).layoutWeight(1)
        this.metric('SUBS', '订阅', () => quantity(this.subscriptions ? this.feeds.length : undefined),
          $r('app.color.subscription_series'), () => this.goProfile(true))
      }.width('100%')
      SectionTitle({ title: '路由', label: 'ROUTING', category: 'POLICY' })
      Row({ space: 8 }) {
        this.metric('POLICY', '策略组', () => quantity(this.view?.groups.length ?? this.profileCounts?.groups),
          $r('app.color.proxy_series'), () => this.openPolicy('groups'))
        this.metric('RULES', '规则', () => quantity(this.view?.rules ?? this.profileCounts?.rules),
          $r('app.color.direct_series'), () => this.openPolicy('rules'))
      }.width('100%')
      Row({ space: 8 }) {
        this.metric('NODES', '节点', () => quantity(this.view ? this.view.nodeCount : this.profileCounts?.nodes),
          $r('app.color.node_series'), () => this.openPolicy('nodes'))
        this.metric('DNS', '今日 DNS', () => quantity(this.traffic.matrix.ring.total), $r('app.color.dns_series'), () => this.openPolicy('dns'))
      }.width('100%')
    }.width('100%').alignItems(HorizontalAlign.Start)
  }

  private effectiveMode(): string {
    if (this.view) return this.view.mode;
    return this.dnsReady ? this.nextRouting || this.dns.routing : '';
  }

  @Builder
  segment(label: string, selected: () => boolean, action: () => void) {
    this.categorySegment(label, selected, action, '')
  }

  @Builder
  categorySegment(label: string, selected: () => boolean, action: () => void, category: string) {
    Button({ type: ButtonType.Normal }) {
      Text(label).fontFamily(BODY).fontSize(14).fontWeight(FontWeight.Bold).textAlign(TextAlign.Center)
        .fontColor(selected() ? $r('app.color.launch_bg') : category ? labelInk(category) : $r('app.color.ink'))
    }.layoutWeight(1).constraintSize({ minHeight: 48 }).padding(4).borderRadius(0)
      .backgroundColor(selected() ? $r('app.color.ink') : Color.Transparent)
      .accessibilityText(label + (selected() ? '，已选中' : '')).onClick(() => action())
  }

  private homeMode(mode: string): void {
    if (this.dnsEditable()) this.reviewRouting(mode);
    else {
      this.openPolicy('groups');
      this.routingFirst = true;
    }
  }

  private currentChain(view: View): Group[] {
    let group = homePolicyGroup(view);
    const path: Group[] = [];
    while (group && !path.includes(group)) {
      path.push(group);
      if (!group.now) break;
      const member = group.now;
      group = view.groups.find((g: Group): boolean => g.name === member);
    }
    return path;
  }

  @Builder
  policyFacts(groups: Group[]) {
    Flex({ wrap: FlexWrap.Wrap, alignItems: ItemAlign.Center }) {
      if (this.view?.mode === 'global') {
        Text('全局  ›  ').fontFamily(BODY).fontSize(17).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
      }
      ForEach(groups, (group: Group) => {
        Row({ space: 5 }) {
          Row().width(8).height(8).backgroundColor(series(policyColor(group.name))).accessibilityLevel('no')
          Text(group.name).fontFamily(BODY).fontSize(17).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
            .flexShrink(1).wordBreak(WordBreak.BREAK_ALL)
          Text('›').fontFamily(BODY).fontSize(15).fontColor($r('app.color.secondary'))
        }.constraintSize({ maxWidth: '100%' }).margin({ right: 5 })
      })
      Text(groups[groups.length - 1].now || EMPTY).fontFamily(BODY).fontSize(17).fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.ink')).wordBreak(WordBreak.BREAK_ALL)
    }.width('100%')
    if (this.view?.mode === 'rule') {
      Text(groups[0].name === '节点选择' ? '规则 │ 实际路径以请求为准' : '规则 │ 首个策略组，实际路径以请求为准')
        .fontFamily(BODY).fontSize(12).fontColor($r('app.color.secondary'))
    }
    this.currentMember(this.selectedMember(groups[groups.length - 1]))
  }

  private exitReading(member: Member): string {
    const state = member.verified === '已核验' ? 'IP 已核验' : member.verified ?? '未核验';
    const verdict = member.mismatch ? '出口不符 │ ' : !member.claimed ? '标称不明 │ ' : '';
    return verdict + state + (member.exit ? ' │ ' + member.exit : '');
  }

  private measuredLabel(member: Member): string {
    if (member.verified !== '已核验') return member.verified ?? '未核验';
    return member.measured ? '实测 ' + region(member.measured) : '地区未知';
  }

  @Builder
  nodeMetric(label: string, value: string) {
    Text() {
      Span(label + ' ').fontFamily(BODY)
      Span(value).fontFamily(value === EMPTY || value === '超时' ? BODY : DISPLAY)
    }.fontSize(13).fontColor($r('app.color.secondary')).margin({ right: 10, bottom: 3 })
  }

  @Builder
  currentMember(member: Member | undefined) {
    if (member && member.protocol) {
      Flex({ wrap: FlexWrap.Wrap, alignItems: ItemAlign.Center }) {
        seriesTag(protocolLabel(member.protocol), protocolColor(member.protocol))
        if (member.claimed) { seriesTag('标称：' + region(member.claimed), regionColor(member.claimed)) }
        if (member.measured) { seriesTag('实测：' + region(member.measured), regionColor(member.measured)) }
        if (member.mismatch) { seriesTag('出口不符', 'orange') }
        if (member.verified === '核验失败') {
          Text('核验失败').fontFamily(BODY).fontSize(11).padding(3).fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.command')).backgroundColor($r('app.color.accent'))
            .border({ width: 1.5, color: $r('app.color.command') })
        } else {
          Text(member.verified === '已核验' ? 'IP 已核验' : member.verified ?? '未核验')
            .fontFamily(BODY).fontSize(11).padding(3).fontColor($r('app.color.ink'))
            .border({ width: 1, color: $r('app.color.outline'), style: member.verified === '已核验' ? BorderStyle.Solid : BorderStyle.Dashed })
        }
      }.width('100%')
      Text('可用性：' + availability(member)).fontFamily(BODY).fontSize(13).fontColor($r('app.color.ink'))
      Flex({ wrap: FlexWrap.Wrap, alignItems: ItemAlign.Center }) {
        this.nodeMetric('握手 RTT', this.latency(member.handshake))
        this.nodeMetric('端到端 RTT', this.probeLabel(member))
        this.nodeMetric('RTT EWMA', this.latency(member.ewma))
        this.nodeMetric('最近 RTT', this.latency(member.latest ?? null))
        this.nodeMetric('成功率 EWMA', successRate(member.success))
        this.nodeMetric('掉线', this.count(member.disconnects, ' 次'))
      }.width('100%')
      if (this.view?.paths) {
        Text('路径　' + pathLabel(this.view.paths['node:' + member.name])).fontFamily(BODY).fontSize(12).fontColor($r('app.color.secondary'))
          .wordBreak(WordBreak.BREAK_ALL)
      }
      Text('出口观测　' + this.exitReading(member)).fontFamily(BODY).fontSize(12).fontColor($r('app.color.secondary'))
    }
  }

  @Builder
  currentPolicy() {
    Button({ type: ButtonType.Normal }) {
      Column({ space: 4 }) {
        Text() {
          Span('// CURRENT POLICY / ').fontFamily(DISPLAY).letterSpacing(1.5)
          Span('当前策略').fontFamily(BODY)
        }.fontSize(11).fontWeight(FontWeight.Bold).fontColor($r('app.color.policies_text'))
        if (this.guardReading() === GUARD_BLOCKED) {
          Text('内核已阻断流量（含直连）').fontFamily(BODY).fontSize(17).fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.ink'))
        } else if (this.view?.mode === 'direct') {
          Row({ space: 5 }) {
            Row().width(8).height(8).backgroundColor(series(policyColor('DIRECT'))).accessibilityLevel('no')
            Text('直连  ›  DIRECT')
              .fontFamily(BODY).fontSize(17).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink')).flexShrink(1)
          }
        } else if (this.view && homePolicyGroup(this.view)) {
          this.policyFacts(this.currentChain(this.view))
        } else {
          Text(!this.imported && !this.view ? '还没有配置' : '策略组 / 未采样')
            .fontFamily(BODY).fontSize(17).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
        }
        if (this.view || this.imported) {
          Text(`路由模式 / ${this.view ? routingLabel(this.view.mode) : EMPTY}　${this.routingSummary()}`)
            .fontFamily(BODY).fontSize(12).fontColor($r('app.color.secondary'))
        }
      }.width('100%').alignItems(HorizontalAlign.Start)
    }.padding(12).width('100%').borderRadius(0).backgroundColor($r('app.color.surface'))
      .onClick(() => {
        if (this.view && this.view.mode !== 'direct' && this.view.groups.length) {
          for (const group of this.currentChain(this.view)) {
            if (!this.expanded.includes(group.name)) this.expanded.push(group.name);
          }
        }
        this.openPolicy('groups');
      })
  }

  private selectedMember(group: Group): Member | undefined {
    return group.members.find((member: Member): boolean => member.name === group.now);
  }

  @Builder
  console() {
    if (this.wideHome) {
      Row({ space: 16 }) {
        Column({ space: 12 }) {
          Scroll() { this.homeControls() }.align(Alignment.Top).layoutWeight(1).width('100%')
        }.alignItems(HorizontalAlign.Start).height('100%').layoutWeight(1)
        Column({ space: 12 }) {
          SectionTitle({ title: '实时流量', label: 'LIVE TRAFFIC', category: 'TRAFFIC' })
          Scroll() { this.homeReadings() }.align(Alignment.Top).layoutWeight(1).width('100%')
        }.alignItems(HorizontalAlign.Start).height('100%').layoutWeight(1)
      }.width('100%').constraintSize({ maxWidth: 1440 }).height('100%').padding(16)
    } else {
      Scroll() {
        Column({ space: 16 }) {
          this.homeControls()
          this.homeReadings()
        }.width('100%').constraintSize({ maxWidth: 720 }).padding({ left: 16, right: 16, top: 12, bottom: 16 })
      }.align(Alignment.Top)
    }
  }

  @Builder
  homeControls() {
    Column({ space: 12 }) {
      if (this.featureNotice) {
        Button({ type: ButtonType.Normal }) {
          this.homeNotice('提示', this.featureNotice + '　知道了', $r('app.color.ink'))
        }.width('100%').padding(0).backgroundColor(Color.Transparent)
          .accessibilityText(this.featureNotice + '，知道了').onClick(() => { this.featureNotice = ''; })
      }
      Column({ space: 8 }) {
        this.hero()
        this.shortcuts()
      }.width('100%')
      Row() {
        this.segment('规则', () => this.effectiveMode() === 'rule', () => this.homeMode('rule'))
        this.segment('全局', () => this.effectiveMode() === 'global', () => this.homeMode('global'))
        this.segment('直连', () => this.effectiveMode() === 'direct', () => this.homeMode('direct'))
      }.width('100%').border({ width: 1, color: $r('app.color.ink') })
      if (this.routingMessage) {
        Detail({ value: this.routingMessage })
        EfAction({ label: '重新读取本机设置', actionEnabled: !this.busy, onPress: () => this.loadPreferences(true) })
      } else if (this.routingSaved && !this.view) {
        Detail({ value: '已保存到本机，下次连接时使用。' })
      }
      this.currentPolicy()
      if (this.imported || this.view) {
        Row({ space: 8 }) {
          SectionTitle({ label: 'ROUTE EXPLAIN', category: 'TRACE', title: '这条请求怎么走' }).layoutWeight(1)
          Button('追踪其他地址', { type: ButtonType.Normal }).fontFamily(BODY).fontColor($r('app.color.trace_text')).fontSize(13)
            .backgroundColor(Color.Transparent).constraintSize({ minHeight: 48 }).onClick(() => this.openTools('测试'))
        }.width('100%').border({ width: { bottom: 1 }, color: $r('app.color.ink') })
        if (this.view && this.view.connections.length) {
          this.routeSummary(this.view.connections[0])
        } else {
          Detail({ value: '尚无活动连接。可输入地址，在本地模拟路由。' })
        }
      }
    }.width('100%').alignItems(HorizontalAlign.Start)
  }

  @Builder
  routeSummary(row: ConnectionRow) {
    Column({ space: 6 }) {
      Text(row.host || row.destination_ip || `连接 #${row.id}`).fontFamily(row.host || row.destination_ip ? CODE : DISPLAY)
        .fontWeight(FontWeight.Bold).fontColor($r('app.color.ink')).wordBreak(WordBreak.BREAK_ALL)
      Text() {
        Span('命中规则　').fontFamily(BODY)
        Span(row.rule || EMPTY).fontFamily(row.rule ? CODE : BODY)
      }.fontSize(14).fontColor($r('app.color.secondary'))
      Detail({ value: `策略链　${row.chains.join(' ← ') || EMPTY}` })
      this.requestRouteFacts(row)
      Detail({ value: `建立时出口　${row.exit}` })
      if (this.inspecting === row.id && this.reply) { Detail({ value: this.reply }) }
      EfAction({ label: this.inspecting === row.id ? '收起建立时路由' : '查看建立时路由',
        actionEnabled: !this.pending, onPress: () => this.toggleTrace(row.id) })
    }.alignItems(HorizontalAlign.Start).width('100%')
  }

  @Builder
  homeReadings() {
    Column({ space: 16 }) {
      Column({ space: 10 }) {
        if (!this.wideHome) {
          SectionTitle({ title: '实时流量', label: 'LIVE TRAFFIC', category: 'TRAFFIC' })
        }
        if (this.view) {
          Row({ space: 14 }) {
            EfCounter({ label: '累计上传', upload: true, value: this.count(this.view.uploaded, ' B') }).layoutWeight(1)
            EfCounter({ label: '累计下载', value: this.count(this.view.downloaded, ' B') }).layoutWeight(1)
          }.width('100%').alignItems(VerticalAlign.Top)
        } else {
          this.emptyState('连接 VPN 后，这里会显示隧道流量。')
        }
        Detail({ value: `今日流量 │ ${this.traffic.summary}` })
        if (this.view?.history && this.view?.daily) { this.trafficLink() }
        this.distribution(this.view?.classified ?? [], classifiedTotal(this.view?.classified ?? []))
        Detail({ value: this.vpnReading() })
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 10 }) {
        SectionTitle({ title: '最近一次扩展观测', label: 'LATEST EXTENSION SAMPLE', category: 'DIAGNOSTICS' })
        Text(this.observation).fontSize(14).fontFamily(CODE).fontColor($r('app.color.ink'))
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
      SectionTitle({ title: '路由模式', label: 'ROUTING MODE', category: 'POLICY' })
      Detail({ value: `运行模式 / ${this.view ? routingLabel(this.view.mode) : '未采样'}` })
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
      SectionTitle({ title: '下次连接', label: 'SAVED SELECTIONS', category: 'POLICY' })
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
  policySegments() {
    Row() {
      this.categorySegment('策略组', () => this.policyPage === 'groups', () => this.openPolicy('groups'), 'POLICY')
      this.categorySegment('节点', () => this.policyPage === 'nodes', () => this.openPolicy('nodes'), 'NODES')
      this.categorySegment('规则', () => this.policyPage === 'rules', () => this.openPolicy('rules'), 'RULES')
      this.categorySegment('DNS', () => this.policyPage === 'dns', () => this.openPolicy('dns'), 'DNS')
    }.width('100%').border({ width: 1, color: $r('app.color.ink') })
  }

  private get gridMembers(): boolean {
    return memberGrid(this.fontScale, this.preferredGrid, this.exitMap);
  }

  @Builder
  layoutButton(grid: boolean, label: string, map: boolean) {
    Button({ type: ButtonType.Capsule }) {
      Text(label).fontFamily(BODY).fontSize(14).textAlign(TextAlign.Center)
        .fontColor(this.exitMap === map && this.gridMembers === grid ? $r('app.color.command') : $r('app.color.command_text'))
    }.constraintSize({ minHeight: 48, minWidth: 48 }).layoutWeight(this.fontScale > 1.2 ? 1 : 0)
      .padding({ left: 9, right: 9 })
      .backgroundColor(this.exitMap === map && this.gridMembers === grid ? $r('app.color.command_text') : Color.Transparent)
      .accessibilityText(label + (this.exitMap === map && this.gridMembers === grid ? '，已选中' : ''))
      .onClick(() => {
        if (!map) this.preferredGrid = grid;
        this.exitMap = map;
      })
  }

  @Builder
  policyLayout() {
    Flex({ wrap: FlexWrap.Wrap, justifyContent: FlexAlign.SpaceBetween, alignItems: ItemAlign.Center }) {
      Text(this.policyPage === 'groups' ? '已选策略 · 端到端 RTT' : `${quantity(this.view?.nodeCount)} 节点`)
        .fontFamily(DISPLAY).fontSize(13).fontColor($r('app.color.ink')).margin({ right: 8 })
      Row() {
        this.layoutButton(true, '格子', false)
        if (this.policyPage === 'nodes') { this.layoutButton(true, '出口图', true) }
        this.layoutButton(false, '列表', false)
      }.width(this.fontScale > 1.2 ? '100%' : 'auto').padding(2).borderRadius(32).backgroundColor($r('app.color.command_button'))
    }.width('100%')
    if (this.policyPage === 'nodes') {
      Row() {
        this.segment('全部', () => !this.nodeFilter, () => { this.nodeFilter = ''; })
        this.segment('超时', () => this.nodeFilter === 'timeout', () => { this.nodeFilter = 'timeout'; })
        this.segment('出口不符', () => this.nodeFilter === 'mismatch', () => { this.nodeFilter = 'mismatch'; })
        this.segment('未确认', () => this.nodeFilter === 'unknown', () => { this.nodeFilter = 'unknown'; })
      }.width('100%').border({ width: 1, color: $r('app.color.ink') })
      Detail({ value: this.view?.availableCount === undefined ? '可用性：未采样' :
        `实测可用 ${quantity(this.view.availableCount)} / ${quantity(this.view.nodeCount)} 个节点` })
      Detail({ value: `IP 已核验 ${quantity(this.view?.verifiedCount)} / ${quantity(this.view?.nodeCount)} │ ` +
        (this.view?.comparedCount ? `地区可比 ${quantity(this.view.comparedCount)} │ 出口不符 ${quantity(this.view.mismatchCount)}` : '暂无可比较地区') })
      Detail({ value: (this.exitMap ? '底色和顶边按当前实测地区着色，斜纹表示实测地区未知。' : '顶边按标称地区着色，不代表实测出口。') +
        '橙色方标表示出口不符。未确认表示没有当前实测地区。' })
    }
    if (!this.inspecting && this.reply) { Detail({ value: this.reply }) }
    if (this.probes.message) { Detail({ value: this.probes.message }) }
  }

  @Builder
  memberTools() {
    Row() {
      Text('//').fontFamily(DISPLAY).fontSize(14).fontColor($r('app.color.secondary')).accessibilityLevel('no')
      TextInput({ placeholder: this.policyPage === 'nodes' ? '搜索节点名、地区或协议' : '搜索策略组或节点', text: this.query })
        .fieldStyle().borderWidth(0).layoutWeight(1).id('policy-search').enableAutoFill(false)
        .accessibilityText(this.policyPage === 'nodes' ? '搜索节点名、地区或协议' : '搜索策略组或节点')
        .onFocus(() => { this.searchFocused = true; }).onBlur(() => { this.searchFocused = false; })
        .onChange((value: string) => { this.query = value; })
      if (this.query.length > 0) {
        Button('清空', { type: ButtonType.Normal }).fontFamily(BODY).fontSize(14).padding({ left: 8, right: 8 })
          .constraintSize({ minWidth: 48, minHeight: 48 }).fontColor($r('app.color.policies_text')).backgroundColor(Color.Transparent)
          .accessibilityText(this.policyPage === 'nodes' ? '清空节点搜索' : '清空策略组搜索')
          .onClick(() => {
            this.query = '';
            focusControl.requestFocus('policy-search');
          })
      }
    }.width('100%').padding({ left: 12 }).backgroundColor($r('app.color.surface'))
      .border({ width: 1, color: $r('app.color.outline') })
      .borderColor({ bottom: this.searchFocused ? $r('app.color.ink') : $r('app.color.outline'),
        left: $r('app.color.outline'), top: $r('app.color.outline'), right: $r('app.color.outline') })
    Button(this.sortRtt ? '延迟顺序' : '配置顺序', { type: ButtonType.Normal }).fontFamily(BODY).fontSize(13)
      .backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink')).constraintSize({ minHeight: 48 })
      .accessibilityText(this.sortRtt ? '当前按延迟排序，切换为配置顺序' : '当前按配置排序，切换为延迟顺序')
      .onClick(() => { this.sortRtt = !this.sortRtt; })
  }

  private toggleGroup(name: string): void {
    const index = this.expanded.indexOf(name);
    if (index < 0) this.expanded.push(name);
    else this.expanded.splice(index, 1);
  }

  @Builder
  groupHead(group: Group) {
    Button({ type: ButtonType.Normal }) {
      Row({ space: 8 }) {
        Column({ space: 3 }) {
          Text() {
            Span(group.kind.toUpperCase()).fontFamily(DISPLAY).letterSpacing(1)
            Span(group.kind === 'select' ? ' / 手选 / ' : ' / 自动 / ').fontFamily(BODY)
            Span(String(group.members.length)).fontFamily(DISPLAY)
          }.fontSize(11).fontWeight(FontWeight.Bold).fontColor($r('app.color.policies_text'))
          Row({ space: 6 }) {
            Row().width(10).height(10).backgroundColor(series(policyColor(group.name)))
            Text(group.name).fontFamily(BODY).fontSize(16).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink')).flexShrink(1)
          }.width('100%')
        }.alignItems(HorizontalAlign.Start).layoutWeight(1)
        Column({ space: 2 }) {
          Text(group.now || EMPTY).fontFamily(BODY).fontSize(14).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
          Text(this.probeLabel(this.selectedMember(group))).fontFamily(DISPLAY).fontSize(12).fontColor($r('app.color.secondary'))
        }.alignItems(HorizontalAlign.End).constraintSize({ maxWidth: '42%' })
        Text(this.expanded.includes(group.name) ? '−' : '+').fontFamily(BODY).fontSize(18).fontColor($r('app.color.ink'))
      }.width('100%')
    }.padding({ left: 4, right: 4, top: 10, bottom: 10 }).constraintSize({ minHeight: 60 })
      .width('100%').backgroundColor(Color.Transparent).border({ width: { top: 1 }, color: $r('app.color.edge') })
      .accessibilityText(`${group.name}，当前 ${group.now || EMPTY}，${this.expanded.includes(group.name) ? '收起' : '展开'}`)
      .onClick(() => this.toggleGroup(group.name))
  }

  private pickMember(member: Member, group: Group | null): void {
    if (group && group.kind === 'select' && member.name !== group.now) {
      if (!this.pending) this.send('select', group.name, member.name, 0);
    } else if (member.protocol) {
      this.selectedNode = member.name;
      this.showNode = true;
    } else if (this.view?.groups.some((g: Group): boolean => g.name === member.name)) {
      this.query = member.name;
      if (!this.expanded.includes(member.name)) this.expanded.push(member.name);
    }
  }

  private memberColor(member: Member): Resource {
    return series(member.protocol ? regionColor(member.claimed ?? '') : policyColor(member.name));
  }

  private memberLabel(member: Member, group: Group | null, selected: boolean): string {
    const action = selected ? '，已选中' : group?.kind === 'select' ? '，临时切换' : '';
    if (!member.protocol) {
      if (member.name === 'DIRECT') return member.name + '，直连' + action;
      if (member.name === 'REJECT' || member.name === 'REJECT-DROP') return member.name + '，拦截' + action;
      return member.name + (action || '，查看策略组');
    }
    const claimed = member.claimed ? '，名称地区 ' + region(member.claimed) : '';
    return `${member.name}，${protocolLabel(member.protocol)}${claimed}，可用性：${availability(member)}，` +
      `握手 RTT ${this.latency(member.handshake)}，端到端 RTT ${this.probeLabel(member)}，` +
      `RTT EWMA ${this.latency(member.ewma)}，最近 RTT ${this.latency(member.latest ?? null)}，` +
      `成功率 EWMA ${successRate(member.success)}，掉线 ${this.count(member.disconnects, ' 次')}，${this.exitReading(member)}` +
      (action || '，查看详情');
  }

  @Builder
  memberCard(member: Member, group: Group | null, selected: boolean) {
    Button({ type: ButtonType.Normal }) {
      Column({ space: 3 }) {
        if (selected || member.timeout) {
          Row() {
            Text((selected ? '已选 ' : '') + (member.timeout ? '超时' : ''))
              .fontFamily(BODY).fontSize(11).fontWeight(FontWeight.Bold).fontColor($r('app.color.command'))
              .padding({ left: 5, right: 5, top: 1, bottom: 1 }).backgroundColor($r('app.color.accent'))
              .border({ width: 1, color: $r('app.color.command') })
          }.width('100%')
        }
        Text(member.name).fontFamily(BODY).fontSize(13).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
          .wordBreak(WordBreak.BREAK_ALL).textAlign(this.gridMembers ? TextAlign.End : TextAlign.Start)
        if (member.protocol) {
          if (member.success === undefined && this.gridMembers) {
            Path({ width: 32, height: 6, commands: pixelPath('M0 6 L6 0 M6 6 L12 0 M12 6 L18 0 M18 6 L24 0 M24 6 L30 0') })
              .fill(Color.Transparent).stroke($r('app.color.secondary')).strokeWidth(1).opacity(0.45).accessibilityLevel('no')
          }
          if (this.gridMembers) {
            if (member.mismatch) { seriesTag('出口不符', 'orange') }
            Text(this.measuredLabel(member)).fontFamily(BODY).fontSize(12).fontColor($r('app.color.ink')).textAlign(TextAlign.End)
            seriesTag(protocolLabel(member.protocol), protocolColor(member.protocol))
            Text() {
              Span('EWMA ').fontFamily(DISPLAY)
              Span(successRate(member.success)).fontFamily(member.success === undefined ? BODY : DISPLAY)
            }.fontSize(11).fontColor($r('app.color.secondary')).textAlign(TextAlign.End)
            Text('可用性：' + availability(member)).fontFamily(BODY).fontSize(11).fontColor($r('app.color.ink')).textAlign(TextAlign.End)
            Text() {
              if (this.fontScale > 1.2) { Span('端到端 RTT ').fontFamily(BODY).fontSize(13) }
              Span(this.probeLabel(member)).fontFamily(member.probe === null ? BODY : DISPLAY)
            }.fontWeight(FontWeight.Bolder).fontSize(17).textAlign(TextAlign.End).fontColor($r('app.color.ink'))
          }
        } else if (member.name === 'DIRECT' || member.name === 'REJECT' || member.name === 'REJECT-DROP') {
          Text(member.name === 'DIRECT' ? '直连' : '拦截').fontFamily(BODY).fontSize(13).fontColor($r('app.color.secondary'))
        } else {
          Text('› ' + (this.view?.groups.find((g: Group): boolean => g.name === member.name)?.now || EMPTY))
            .fontFamily(BODY).fontSize(12).fontColor($r('app.color.secondary'))
        }
        if (!this.gridMembers) {
          if (member.protocol) { this.currentMember(member) }
          Row().width(38).height(2).backgroundColor(this.memberColor(member)).accessibilityLevel('no')
          if (group && group.kind === 'select' && !selected) {
            Text('临时切换').fontFamily(BODY).fontSize(12).fontWeight(FontWeight.Bold).fontColor($r('app.color.policies_text'))
          }
        }
      }.alignItems(this.gridMembers ? HorizontalAlign.End : HorizontalAlign.Start).justifyContent(FlexAlign.End)
        .width('100%').constraintSize({ minHeight: this.gridMembers ? 108 : 60 }).padding(6)
    }.width('100%').padding(0).borderRadius(0)
      .backgroundColor(this.gridMembers ? $r('app.color.surface') : Color.Transparent)
      .border({ width: { top: this.gridMembers ? 4 : 1, left: selected ? 2 : 0, right: selected ? 2 : 0, bottom: selected ? 2 : 0 },
        color: { top: this.memberColor(member), left: $r('app.color.ink'), right: $r('app.color.ink'), bottom: $r('app.color.ink') } })
      .accessibilityText(this.memberLabel(member, group, selected))
      .enabled(!!member.protocol || (group?.kind === 'select' && !selected) ||
        (member.name !== 'DIRECT' && member.name !== 'REJECT' && member.name !== 'REJECT-DROP'))
      .onClick(() => this.pickMember(member, group))
  }

  private pathClass(kind: string): string {
    if (kind === 'metro') return '城域';
    if (kind === 'backbone') return '骨干';
    if (kind === 'premium') return '精品';
    return kind === 'international' ? '国际' : '未知';
  }

  @Builder
  pathDetails(path: PathSummary) {
    SectionTitle({ title: '网络路径', label: 'NETWORK PATH', category: 'TRACE' })
    Row({ space: 2 }) {
      ForEach(path.segments, (span: PathSpan) => {
        Column() {
          Text(`AS${span.asn}`).fontFamily(DISPLAY).fontSize(10).maxLines(1).fontColor($r('app.color.ink'))
        }.layoutWeight(span.hops).padding({ top: 5, bottom: 5 }).backgroundColor($r('app.color.tint'))
          .border({ width: { top: 4 }, color: series(pathColor(span.class)) })
          .accessibilityText(`AS${span.asn}，${this.pathClass(span.class)}，${span.hops} 跳`)
      })
    }.width('100%')
    Row({ space: 6 }) {
      seriesTag('入口', pathColor('entry'))
      Column() { this.emptyState('加密隧道，看不到中间跳。') }.layoutWeight(1)
    }.width('100%')
    if (path.silent_tail_from !== null) {
      Detail({ value: `第 ${path.silent_tail_from} 跳起无响应，不代表节点故障。` })
    } else if (path.silent_hops) {
      Detail({ value: `${path.silent_hops} 跳未响应，不代表节点故障。` })
    }
    ForEach(path.details, (hop: PathHop) => {
      Column({ space: 3 }) {
        Text() {
          Span(`${hop.ttl} │ `)
          Span(hop.addr ?? '* * *').fontFamily(CODE)
          Span(' │ ' + (hop.rtt_ms === null ? EMPTY : hop.rtt_ms.toFixed(1) + ' ms'))
        }.fontFamily(DISPLAY).fontSize(13).fontColor($r('app.color.ink'))
        if (hop.addr) {
          seriesTag(`${hop.asn === null ? 'ASN 未知' : 'AS' + hop.asn} │ ${hop.name ?? '网络未知'} │ ${this.pathClass(hop.class)}`,
            pathColor(hop.class))
        }
      }.alignItems(HorizontalAlign.Start).record()
    })
  }

  @Builder
  nodeDetails(member: Member, path: PathSummary | undefined) {
    Column({ space: 6 }) {
      SectionTitle({ title: `[ ${member.name} ]`, label: 'NODE', category: 'NODES' })
      Detail({ value: `${protocolLabel(member.protocol)} │ 活动连接 ${quantity(member.active)} │ 样本 ${quantity(member.samples)}` })
      this.currentMember(member)
      Flex({ wrap: FlexWrap.Wrap, alignItems: ItemAlign.Center }) {
        Text('所在策略组　').fontFamily(BODY).fontSize(12).fontColor($r('app.color.policies_text'))
        ForEach(this.view?.groups.filter((g: Group): boolean =>
          g.members.some((m: Member): boolean => m.name === member.name)) ?? [], (group: Group) => {
          seriesTag(group.name, policyColor(group.name))
        })
      }.width('100%')
      if (path) {
        this.pathDetails(path)
        if (member.measured) { seriesTag('出口 │ ' + region(member.measured), pathColor('exit')) }
      }
      EfAction({ label: '收起详情', onPress: () => { this.showNode = false; } })
    }.alignItems(HorizontalAlign.Start).panel()
  }

  private selectedReadings(): Member[] {
    if (!this.view || !this.selectedNode) return [];
    for (const group of this.view.groups) {
      const reading = group.members.find((m: Member): boolean => m.name === this.selectedNode);
      if (reading) return [reading];
    }
    return this.view.ungrouped?.filter((m: Member): boolean => m.name === this.selectedNode) ?? [];
  }

  @Builder
  nodeSheet() {
    Scroll() {
      Column() {
        ForEach(this.selectedReadings(), (member: Member) => {
          this.nodeDetails(member, this.view?.paths?.['node:' + member.name])
        }, (member: Member): string => `${member.name}:${this.view?.sampled}`)
      }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
    }.width('100%').height('100%').align(Alignment.Top)
  }

  @Builder
  mapTint(color: string) {
    Row().width('100%').height('100%').backgroundColor(series(color)).opacity(0.24)
  }

  @Builder
  measuredCell(member: Member, color: string) {
    Button({ type: ButtonType.Normal }) {
      Column({ space: 4 }) {
        if (!member.measured) {
          Path({ width: 50, height: 12, commands: pixelPath('M0 12 L12 0 M6 12 L18 0 M12 12 L24 0 M18 12 L30 0 M24 12 L36 0 M30 12 L42 0 M36 12 L48 0') })
            .fill(Color.Transparent).stroke($r('app.color.ink')).opacity(0.5)
            .strokeWidth(1.5).accessibilityLevel('no')
        }
        if (member.mismatch) { seriesTag('出口不符', 'orange') }
        Text(member.name).fontFamily(BODY).fontSize(13).fontWeight(FontWeight.Bold).textAlign(TextAlign.End)
          .wordBreak(WordBreak.BREAK_ALL).fontColor($r('app.color.ink'))
        Text(this.measuredLabel(member)).fontFamily(BODY).fontSize(13).fontColor($r('app.color.ink'))
      }.alignItems(HorizontalAlign.End).justifyContent(FlexAlign.End).padding(8).width('100%')
        .constraintSize({ minHeight: 112 }).background(this.mapTint(color))
    }.width('100%').padding(0).borderRadius(0).backgroundColor($r('app.color.surface'))
      .border({ width: { top: 4 }, color: series(color) })
      .accessibilityText(`${member.name}，${this.exitReading(member)}，查看详情`)
      .onClick(() => this.pickMember(member, null))
  }

  private memberInset(count: number): number {
    return memberWidth(this.memberPane, this.fontScale, count, true, false) === '100%' ? 0 : 4;
  }

  @Builder
  memberSet(rows: Member[], group: Group | null) {
    Flex({ wrap: FlexWrap.Wrap }) {
      ForEach(rows, (member: Member) => {
        Column() {
          if (!group && this.exitMap) {
            this.measuredCell(member, mapColor(member.measured ?? '', member.verified ?? ''))
          } else {
            this.memberCard(member, group, member.name === group?.now)
          }
        }.width(memberWidth(this.memberPane, this.fontScale, rows.length, this.gridMembers,
          !group && this.exitMap && member.mismatch === true))
          .padding(this.gridMembers ? { top: 4, bottom: 4, left: this.memberInset(rows.length), right: this.memberInset(rows.length) } : 0)
      })
    }.width('100%')
  }

  @Builder
  groupBody(group: Group, rows: Member[]) {
    if (rows.length || !this.query) {
      this.groupHead(group)
      if (this.expanded.includes(group.name) || this.query.trim()) {
        this.memberSet(rows, group)
        if (group.kind === 'select' && this.boundToLive() && this.selections?.valid) {
          Detail({ value: `下次连接 / ${this.selections.member(group.name) || '跟随配置'}` })
          if (this.selections.member(group.name) !== group.now) {
            EfAction({ label: '保存当前成员', actionEnabled: !this.pending && !this.busy && !this.vpnAction,
              onPress: () => this.reviewSelection(group) })
          }
        }
      }
    }
  }

  @Builder
  matrixCell(value: string, strong: boolean) {
    Text(value).fontFamily(DISPLAY).fontSize(12).textAlign(TextAlign.End).wordBreak(WordBreak.BREAK_ALL)
      .fontWeight(strong ? FontWeight.Bold : FontWeight.Regular)
      .fontColor(value === '—' ? $r('app.color.secondary') : $r('app.color.ink')).layoutWeight(1)
  }

  private dnsNumber(value?: number): string {
    return value === undefined ? '—' : quantity(value);
  }

  @Builder
  dnsStats(matrix: DnsMatrix) {
    Column({ space: 8 }) {
      SectionTitle({ title: '今日 DNS / 路由 × 结果', label: 'DNS', category: 'DNS' })
      if (matrix.ring.total !== undefined) {
        Row({ space: 4 }) {
          Text('结果').fontFamily(BODY).fontSize(12).fontColor($r('app.color.secondary')).width(66)
          ForEach(DNS_ROUTES, (route: DnsRoute) => {
            Column({ space: 3 }) {
              Text(route.label).fontFamily(BODY).minFontSize('9vp').maxFontSize(12).maxLines(1)
                .fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
              Row().width('100%').height(3).backgroundColor(series(route.color))
            }.alignItems(HorizontalAlign.End).layoutWeight(1)
          })
          this.matrixCell('合计', true)
        }.width('100%')
        ForEach(matrix.rows, (row: ResultRow) => {
          Row({ space: 4 }) {
            Row({ space: 4 }) {
              Row().width(7).height(7).backgroundColor(series(row.color))
              Text(row.label).fontFamily(BODY).fontSize(12).fontColor($r('app.color.ink')).layoutWeight(1)
            }.width(66)
            this.matrixCell(this.dnsNumber(row.cells[0]), false)
            this.matrixCell(this.dnsNumber(row.cells[1]), false)
            this.matrixCell(this.dnsNumber(row.cells[2]), false)
            this.matrixCell(this.dnsNumber(row.total), true)
          }.width('100%').constraintSize({ minHeight: 30 }).border({ width: { top: 1 }, color: $r('app.color.edge') })
            .accessibilityGroup(true).accessibilityText(`${row.label}，代理 ${this.dnsNumber(row.cells[0])}，` +
              `直连 ${this.dnsNumber(row.cells[1])}，Tailnet ${this.dnsNumber(row.cells[2])}，合计 ${this.dnsNumber(row.total)}`)
        })
        Row({ space: 4 }) {
          Text('合计').fontFamily(BODY).fontSize(12).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink')).width(66)
          this.matrixCell(this.dnsNumber(matrix.routes[0]), true)
          this.matrixCell(this.dnsNumber(matrix.routes[1]), true)
          this.matrixCell(this.dnsNumber(matrix.routes[2]), true)
          this.matrixCell(quantity(matrix.ring.total), true)
        }.width('100%').constraintSize({ minHeight: 30 }).border({ width: { top: 1 }, color: $r('app.color.ink') })
        Detail({ value: '“—” 表示不适用。重试不重复计，本地静态命中不计为缓存。' })
        Row() { TrafficDial({ reading: matrix.ring, note: '今日，按查询' }) }.width('100%').justifyContent(FlexAlign.Center)
        this.ringLegend({ ring: matrix.ring })
        Detail({ value: `缓存命中率 │ ${matrix.cacheRate}` })
      } else {
        this.emptyState('今日 DNS 查询 / 未采样')
      }
      if (this.view?.fakePool) {
        Detail({ value: `Fake-IP 池 / 已分配 │ IPv4 ${quantity(this.view.fakePool.ipv4_used)} / ${quantity(this.view.fakePool.ipv4_capacity)}` +
          ` │ IPv6 ${quantity(this.view.fakePool.ipv6_used)} / ${quantity(this.view.fakePool.ipv6_capacity)}` })
      } else {
        Detail({ value: 'Fake-IP 池 / 未采样' })
      }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  private drillRule(index: number): void {
    this.requestQuery = '';
    this.requestRoute = '';
    this.inspecting = 0;
    this.ruleFilter = index;
    this.active = 2;
  }

  @Builder
  hitRow(index: number, hits: number) {
    Row({ space: 6 }) {
      Column({ space: 3 }) {
        Text(`${ruleNumber(index)} │ 命中 ${quantity(hits)} 次`).fontFamily(DISPLAY).fontSize(13).fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.ink'))
        if (this.view?.rule_kinds?.[String(index)] || this.view?.rule_targets?.[String(index)]) {
          seriesTag(`${this.view?.rule_kinds?.[String(index)] ?? EMPTY} › ${this.view?.rule_targets?.[String(index)] || '策略未确认'}`,
            policyColor(this.view?.rule_targets?.[String(index)] ?? ''))
        }
      }.alignItems(HorizontalAlign.Start).layoutWeight(1)
      if (hits > 0) {
        Button('查看请求', { type: ButtonType.Normal }).fontFamily(BODY).fontSize(13).fontColor($r('app.color.requests_text'))
          .backgroundColor($r('app.color.tint')).borderRadius(0).constraintSize({ minHeight: 48 })
          .accessibilityText(`查看命中 ${ruleNumber(index)} 的请求`).onClick(() => this.drillRule(index))
      }
    }.width('100%')
  }

  @Builder
  runningHits(rows: RuleHit[]) {
    SectionTitle({ title: `运行规则 / ${quantity(this.view?.rules)} 条`, label: 'RULE HITS', category: 'RULES' })
    Detail({ value: '本次规则集 │ ' + quantity(rows.reduce((total: number, item: RuleHit): number => total + item.hits, 0)) +
      ' 次命中。编号为运行时比对顺序，按命中次数排序。' })
    if (rows.length && this.view?.rule_targets) {
      SectionTitle({ title: '按策略', label: 'TARGETS', category: 'POLICY' })
      this.ringLegend({ ring: rulePolicies(rows, this.view.rule_targets) })
    }
    if (rows.length) { SectionTitle({ title: '命中最多', label: 'TOP RULES', category: 'RULES' }) }
    ForEach(rows.slice(this.hitOffset, this.hitOffset + 6), (hit: RuleHit) => {
      Column() {
        this.hitRow(hit.index, hit.hits)
        Row().height(6).width(`${hit.hits * 100 / rows[0].hits}%`)
          .backgroundColor(series(policyColor(this.view?.rule_targets?.[String(hit.index)] ?? '')))
      }.width('100%').alignItems(HorizontalAlign.Start)
    })
    if (rows.length > 6) {
      Row({ space: 6 }) {
        EfAction({ label: '上一组', actionEnabled: this.hitOffset > 0,
          onPress: () => { this.hitOffset -= 6; } }).layoutWeight(1)
        EfAction({ label: '下一组', actionEnabled: this.hitOffset + 6 < rows.length,
          onPress: () => { this.hitOffset += 6; } }).layoutWeight(1)
      }.width('100%')
    }
  }

  @Builder
  rulesList() {
    if (this.view?.rule_hits) {
      ForEach([hitRanking(this.view.rule_hits)], (rows: RuleHit[]) => { this.runningHits(rows) })
    } else {
      Detail({ value: '运行规则命中 / 未采样' })
    }
    SectionTitle({ title: `本地配置规则 / ${quantity(this.profileCounts?.rules)}`, label: 'RULES', category: 'RULES' })
    if (this.view && (!this.boundToLive() || this.view.rules !== this.ruleCount)) {
      Detail({ value: `运行规则 ${quantity(this.view.rules)} 条。以下为导入原文，不代表当前运行顺序。` })
    }
    if (this.ruleNotice) { this.emptyState(this.ruleNotice) }
    ForEach(this.ruleRows, (field: EditField, index: number) => {
      Column({ space: 4 }) {
        eyebrow({ label: field.label, category: 'RULES' })
        Text(field.rule || '').fontFamily(CODE).fontSize(14).fontColor($r('app.color.ink')).wordBreak(WordBreak.BREAK_ALL)
        if (this.boundToLive() && this.view?.rule_hits && this.ruleCount === this.view.rules) {
          this.hitRow(this.ruleStart + index, this.view.rule_hits[String(this.ruleStart + index)] ?? 0)
        }
      }.alignItems(HorizontalAlign.Start).record()
    })
    if (this.ruleCount > PAGE_SIZE) {
      Row({ space: 8 }) {
        EfAction({ label: '上一页', actionEnabled: this.ruleStart > 0,
          onPress: () => this.ruleOffset(this.ruleStart - PAGE_SIZE) }).layoutWeight(1)
        EfAction({ label: '下一页', actionEnabled: this.ruleStart + PAGE_SIZE < this.ruleCount,
          onPress: () => this.ruleOffset(this.ruleStart + PAGE_SIZE) }).layoutWeight(1)
      }.width('100%')
    }
    EfAction({ label: '在「配置」中管理', onPress: () => this.goProfile(false) })
  }

  private ruleOffset(start: number): void {
    this.readRuleRows(start);
    if (this.widePolicy) this.memberScroller.scrollEdge(Edge.Top);
    else this.policyScroller.scrollEdge(Edge.Top);
  }

  @Builder
  policyContents() {
    Column({ space: 8 }) {
      if (this.policyPage === 'dns') {
        ForEach([this.traffic.matrix], (matrix: DnsMatrix) => { this.dnsStats(matrix) })
        this.dnsPanel()
      } else if (this.policyPage === 'rules') {
        this.rulesList()
      } else if (this.view) {
        if (this.policyPage === 'nodes') {
          this.nodeList(matchingNodes(this.view, this.query, this.sortRtt, this.nodeFilter, this.exitMap))
        } else if (!this.view.groups.length) {
          this.emptyState('当前运行配置没有策略组。')
        } else {
          if (this.query && !this.view.groups.some((g: Group) => this.members(g).length > 0)) {
            this.emptyState('没有匹配的策略组成员，请换一个搜索词。')
          }
          ForEach(this.view.groups, (group: Group) => {
            this.groupBody(group, this.members(group))
          })
        }
        Detail({ value: '握手 RTT、端到端 RTT 与 EWMA RTT 分开统计。EWMA 成功率来自真实连接；未采样不表示失败。' })
      } else {
        if (this.policyPage === 'nodes') {
          SectionTitle({ title: '暂无实时节点', label: 'NODES', category: 'NODES' })
          this.emptyState('连接 VPN 后可查看节点、端到端延迟和实测出口。')
        } else {
          SectionTitle({ title: '暂无实时策略', label: 'LIVE POLICY', category: 'POLICY' })
          this.emptyState('连接 VPN 后可查看并切换运行时策略。')
        }
        if (this.imported) { Detail({ value: this.summary }) }
        if (!this.imported) { EfAction({ label: '导入配置', onPress: () => this.goProfile(false) }) }
      }
    }.width('100%').alignItems(HorizontalAlign.Start).onAreaChange((_old: Area, area: Area) => {
      this.memberPane = Number(area.width);
    })
  }

  @Builder
  nodeList(nodes: Member[]) {
    Text(`匹配 ${quantity(nodes.length)} / ${quantity(this.view?.nodeCount)}`)
      .fontFamily(DISPLAY).fontSize(14).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
      .accessibilityText(`匹配 ${quantity(nodes.length)} 个节点，共 ${quantity(this.view?.nodeCount)} 个节点`)
    if (nodes.length) {
      if (this.view?.paths && this.view.nodeCount) {
        SectionTitle({ title: '全部节点线路分布', label: 'NETWORK PATHS', category: 'TRACE' })
        ForEach(lineMix(this.view.paths, this.view.nodeCount), (row: SeriesCount) => {
          Row({ space: 8 }) {
            Text(row.label).fontFamily(BODY).fontSize(13).fontColor($r('app.color.ink')).width(62)
            Row() {
              Row().height(6).width(`${row.count * 100 / (this.view?.nodeCount ?? 1)}%`).backgroundColor(series(row.color))
            }.backgroundColor($r('app.color.tint')).layoutWeight(1)
            Text(quantity(row.count)).fontFamily(DISPLAY).fontSize(13).fontColor($r('app.color.ink'))
          }.width('100%').accessibilityGroup(true)
        })
        Detail({ value: '按入口路径统计；探测中断不代表节点故障。' })
      }
      this.memberSet(nodes, null)
    } else {
      this.emptyState(this.query.trim() || this.nodeFilter ? '没有匹配的节点，请调整筛选或搜索词。' : '当前运行配置没有可展示的节点。')
    }
  }

  @Builder
  policyPreferences() {
    this.routingPanel()
    if (this.imported && !this.sampleOnly) { this.selectionPanel() }
  }

  @Builder
  strategy() {
    if (this.widePolicy) {
      Row({ space: 16 }) {
        Column({ space: 12 }) {
          this.policySegments()
          Scroll(this.policyScroller) {
            Column({ space: 12 }) { this.policyPreferences() }.width('100%')
          }.layoutWeight(1).width('100%').align(Alignment.Top)
        }.layoutWeight(1).height('100%')
        Scroll(this.memberScroller) {
          Column({ space: 12 }) {
            if (this.view && (this.policyPage === 'groups' || this.policyPage === 'nodes')) {
              this.policyLayout()
              this.memberTools()
            }
            this.policyContents()
          }.width('100%').alignItems(HorizontalAlign.Start)
        }.layoutWeight(1).height('100%').align(Alignment.Top)
      }.width('100%').height('100%').padding(16).constraintSize({ maxWidth: 1440 })
    } else {
      Scroll(this.policyScroller) {
        Column({ space: 12 }) {
          this.policySegments()
          if (this.routingFirst) { this.policyPreferences() }
          if (this.view && (this.policyPage === 'groups' || this.policyPage === 'nodes')) {
            this.policyLayout()
            this.memberTools()
          }
          this.policyContents()
          if (!this.routingFirst) { this.policyPreferences() }
        }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
      }.align(Alignment.Top)
    }
  }

  private routeKind(chains: string[]): string {
    if (!chains.length) return '';
    if (chains[0] === 'DIRECT') return 'direct';
    if (chains[0] === 'REJECT' || chains[0] === 'REJECT-DROP') return 'reject';
    return 'proxy';
  }

  private routeColor(chains: string[]): Resource {
    return series(routeSeries(chains));
  }

  private matchesRequest(chains: string[], text: string): boolean {
    if (this.requestRoute && this.routeKind(chains) !== this.requestRoute) return false;
    const q = this.requestQuery.trim().toLowerCase();
    return !q || text.toLowerCase().includes(q) || chains.some((name: string) => name.toLowerCase().includes(q));
  }

  private scopedConnections(): ConnectionRow[] {
    const rows = this.view?.connections ?? [];
    if (this.ruleFilter < 0) return rows;
    return rows.filter((row: ConnectionRow): boolean => matchesRule(this.ruleFilter, row.rule, row.rule_index));
  }

  private connectionRows(rows: ConnectionRow[]): ConnectionRow[] {
    if (!this.requestQuery && !this.requestRoute) return rows;
    return rows.filter((row: ConnectionRow): boolean => this.matchesRequest(row.chains,
      `${row.host} ${row.destination_ip ?? ''} ${row.network} ${row.rule} ${row.selected_node ?? ''}`));
  }

  private recentRows(): RequestSample[] {
    const rows = this.requests.visible();
    if (!this.requestQuery && !this.requestRoute && this.ruleFilter < 0) return rows;
    return rows.filter((row: RequestSample): boolean => matchesRule(this.ruleFilter, row.rule) &&
      this.matchesRequest(row.chains, `${row.rule} ${row.protocol} ${row.method ?? ''}`));
  }

  @Builder
  requestDirection(label: string, kind: string, count: number) {
    Button({ type: ButtonType.Normal }) {
      Text() {
        Span(label + ' ').fontFamily(BODY)
        Span(String(count)).fontFamily(DISPLAY)
      }.fontSize(13).fontColor(this.requestRoute === kind ? $r('app.color.command') : $r('app.color.ink'))
    }.padding({ left: 8, right: 8, top: 6, bottom: 6 })
      .borderRadius(0).backgroundColor(this.requestRoute === kind ? $r('app.color.accent') : $r('app.color.tint'))
      .border({ width: this.requestRoute === kind ? 1.5 : 0, color: $r('app.color.command') })
      .margin({ right: 6, bottom: 4 }).constraintSize({ minHeight: 48 })
      .accessibilityText(`${label} ${count} 条活动连接` + (this.requestRoute === kind ? '，已选中' : ''))
      .onClick(() => { this.requestRoute = kind; this.requests.selected = -1; })
  }

  @Builder
  requestSearch() {
    if (this.ruleFilter >= 0) {
      Button(`规则 ${ruleNumber(this.ruleFilter)} │ 本次 VPN ${this.view?.startedAt ? clock(this.view.startedAt) + ' 起' : ''}　×`,
        { type: ButtonType.Normal }).fontFamily(BODY).constraintSize({ minHeight: 48 }).fontSize(13).borderRadius(0)
        .backgroundColor($r('app.color.accent')).fontColor($r('app.color.command'))
        .border({ width: 1.5, color: $r('app.color.command') })
        .accessibilityText(`移除规则筛选 ${ruleNumber(this.ruleFilter)}`).onClick(() => {
          this.ruleFilter = -1;
          this.requests.selected = -1;
        })
      Detail({ value: '仅显示建立时命中此规则的活动连接及已授权的最近请求，已结束的连接可能不在列表中。' })
    }
    TextInput({ text: this.requestQuery, placeholder: '//  搜索域名、规则或节点' }).fieldStyle()
      .accessibilityText('搜索请求').enableAutoFill(false).onChange((value: string) => {
        this.requestQuery = value;
        this.requests.selected = -1;
      })
    Flex({ wrap: FlexWrap.Wrap }) {
      ForEach([this.directionCounts(this.scopedConnections())], (counts: number[]) => {
        this.requestDirection('全部', '', counts[0])
        this.requestDirection('代理', 'proxy', counts[1])
        this.requestDirection('直连', 'direct', counts[2])
        this.requestDirection('拦截', 'reject', counts[3])
      })
    }.width('100%')
  }

  private directionCounts(rows: ConnectionRow[]): number[] {
    const counts = [rows.length, 0, 0, 0];
    for (const row of rows) {
      const kind = this.routeKind(row.chains);
      if (kind === 'proxy') counts[1]++;
      else if (kind === 'direct') counts[2]++;
      else if (kind === 'reject') counts[3]++;
    }
    return counts;
  }

  @Builder
  requestFilter(label: string, value: string, protocol: boolean) {
    this.segment(label, () => (protocol ? this.requests.protocol : this.requests.outcome) === value, () => {
      this.requests.selected = -1;
      if (protocol) this.requests.protocol = value;
      else this.requests.outcome = value;
    })
  }

  @Builder
  requestTime(time: string) {
    Text() {
      Span(time.slice(0, 2))
      Span('╱').fontSize(15).fontColor($r('app.color.secondary'))
      Span(time.slice(3, 5))
      Span(time.slice(5)).fontSize(12)
    }.fontFamily(DISPLAY).fontSize(20).fontWeight(FontWeight.Bolder).fontColor($r('app.color.ink'))
      .accessibilityText(time)
  }

  @Builder
  requestRouteFacts(row: ConnectionRow) {
    Detail({ value: `选中节点　${row.selected_node ?? EMPTY}` })
    Detail({ value: `实际节点　${row.chains[0] || EMPTY}` })
    Flex({ wrap: FlexWrap.Wrap }) {
      if (row.chains.length > 1) { seriesTag(row.chains[row.chains.length - 1] || '策略未确认', routeSeries(row.chains)) }
      if (row.measured) { seriesTag('实测：' + region(row.measured), regionColor(row.measured)) }
    }.width('100%')
    if (row.fallback_reason) {
      Text(row.fallback_reason === 'candidate_failed' ? '回退 │ 候选节点失败' :
        row.fallback_reason === 'selection_changed' ? '之后改过 │ 已沿用建立时路由' : '回退原因未识别')
        .fontFamily(BODY).fontSize(12).fontWeight(FontWeight.Bold).padding(4).fontColor($r('app.color.command'))
        .backgroundColor($r('app.color.accent')).border({ width: 1.5, color: $r('app.color.command') })
    }
  }

  @Builder
  requestRows() {
    if (!this.recentRows().length) {
      this.emptyState(this.requests.rows.length ? '没有符合筛选条件的请求。' : '等待本次连接的新请求。')
    } else {
      ForEach(this.recentRows(), (row: RequestSample) => {
        Button({ type: ButtonType.Normal }) {
          Column({ space: 6 }) {
            Row({ space: 8 }) {
              this.requestTime(clock(row.unix_ms))
              Text(row.protocol.toUpperCase()).fontFamily(DISPLAY).fontSize(12).fontColor($r('app.color.secondary'))
              Text('下行 ' + bytesLabel(row.download)).fontFamily(DISPLAY).fontSize(12).fontColor($r('app.color.requests_text'))
                .layoutWeight(1).textAlign(TextAlign.End)
            }.width('100%')
            Text(`${row.method ?? ''} ${requestStatus(row)}`).fontFamily(DISPLAY).fontSize(15).fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.ink'))
            Text(row.rule || '未观测').fontFamily(row.rule ? CODE : BODY).fontSize(12).fontColor($r('app.color.secondary'))
            Text(row.chains.join(' ← ') || '未观测').fontFamily(BODY).fontSize(13).fontColor($r('app.color.ink'))
            if (this.requests.selected === row.seq) { Detail({ value: requestDetail(row) }) }
            Row().width(38).height(2).backgroundColor(this.routeColor(row.chains)).accessibilityLevel('no')
          }.alignItems(HorizontalAlign.Start).width('100%')
        }.padding({ top: 10, left: 8, right: 4 }).width('100%').borderRadius(0)
          .border({ width: { top: 1 }, color: $r('app.color.edge') })
          .backgroundColor(this.requests.selected === row.seq ? $r('app.color.tint') : Color.Transparent)
          .onClick(() => { this.requests.selected = this.requests.selected === row.seq ? -1 : row.seq; })
      })
    }
  }

  @Builder
  requestPanel() {
    Column({ space: 8 }) {
      SectionTitle({ title: '最近请求', label: 'RECENT REQUESTS', category: 'REQUESTS' })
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
          this.requestRows()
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

  private toggleTrace(id: number): void {
    if (this.inspecting === id) {
      this.inspecting = 0;
      this.reply = '';
    } else {
      this.send('trace', '', '', id);
    }
  }

  @Builder
  liveConnections() {
    if (!this.connectionRows(this.scopedConnections()).length) {
      this.emptyState(this.requestQuery || this.requestRoute || this.ruleFilter >= 0 ? '没有符合筛选条件的连接。' : '观测到的连接将显示在这里。')
    }
    ForEach(this.connectionRows(this.scopedConnections()), (row: ConnectionRow) => {
      Button({ type: ButtonType.Normal }) {
        Column({ space: 6 }) {
          Row({ space: 8 }) {
            if (row.started_unix_ms !== undefined) { this.requestTime(clock(row.started_unix_ms)) }
            Text(`#${row.id}`).fontFamily(DISPLAY).fontSize(12).fontColor($r('app.color.secondary'))
            Text(`${row.network.toUpperCase()} / ${row.destination_port}`).fontFamily(DISPLAY).fontSize(12).fontColor($r('app.color.secondary'))
            Text('下行 ' + bytesLabel(row.download)).fontFamily(DISPLAY).layoutWeight(1).textAlign(TextAlign.End)
              .fontSize(12).fontColor($r('app.color.requests_text'))
          }.width('100%')
          Text(row.host || row.destination_ip || '未知目标').fontFamily(row.host || row.destination_ip ? CODE : BODY)
            .fontSize(15).fontWeight(FontWeight.Medium).fontColor($r('app.color.ink')).wordBreak(WordBreak.BREAK_ALL)
          Text(row.rule || EMPTY).fontFamily(row.rule ? CODE : BODY).fontSize(12).fontColor($r('app.color.secondary'))
          Text(row.chains.join(' ← ') || EMPTY).fontFamily(BODY).fontSize(13).fontColor($r('app.color.ink'))
          this.requestRouteFacts(row)
          if (this.inspecting === row.id) {
            Detail({ value: `建立时出口 / ${row.exit}` })
            this.transferPair({ up: `${row.upload} B`, down: `${row.download} B` })
            if (this.reply) { Detail({ value: this.reply }) }
          }
          Row().width(38).height(2).backgroundColor(this.routeColor(row.chains)).accessibilityLevel('no')
        }.alignItems(HorizontalAlign.Start).width('100%')
      }.width('100%').padding({ left: 10, right: 5, top: 10 }).borderRadius(0)
        .border({ width: { top: 1 }, color: $r('app.color.edge') })
        .backgroundColor(this.inspecting === row.id ? $r('app.color.surface') : Color.Transparent)
        .accessibilityText(`${row.host || row.destination_ip || '未知目标'}，${row.rule || EMPTY}，策略链 ${row.chains.join('，') || EMPTY}，` +
          (row.measured ? `实测地区 ${region(row.measured)}，` : '') +
          `选中 ${row.selected_node ?? EMPTY}，实际 ${row.chains[0] || EMPTY}，` +
          (row.fallback_reason === 'candidate_failed' ? '候选节点失败，已回退，' : row.fallback_reason === 'selection_changed' ? '之后改过，' : '') +
          (this.inspecting === row.id ? `${row.exit}，上传 ${row.upload} B，下载 ${row.download} B，${this.reply}，收起` : '查看建立时路由'))
        .enabled(!this.pending).onClick(() => this.toggleTrace(row.id))
    })
  }

  @Builder
  connections() {
    Column({ space: 12 }) {
      if (this.view) {
        this.requestSearch()
        if (this.requests.enabled || this.requests.pending || this.requests.message) { this.requestPanel() }
        if (this.inspecting && this.reply && !this.view.connections.some((row: ConnectionRow) => row.id === this.inspecting)) {
          SectionTitle({ title: `路由详情 / #${this.inspecting}`, label: 'ROUTE DETAILS', category: 'TRACE' })
          Detail({ value: this.reply })
        }
        this.liveConnections()
        Detail({ value: '上方计数为活动连接样本。点按查看建立时路由；已有连接沿用建立时出口。' })
        if (!this.requests.enabled && !this.requests.pending && !this.requests.message) { this.requestPanel() }
      } else {
        SectionTitle({ title: '暂无实时连接数据', label: 'LIVE CONNECTIONS', category: 'REQUESTS' })
        this.emptyState('收到 VPN 扩展采样后，这里会显示活跃连接。')
      }
    }.width('100%').alignItems(HorizontalAlign.Start).constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  documentPassword(label: string, value: string, repeat: boolean) {
    Column({ space: 4 }) {
      Detail({ value: label })
      TextInput({ text: value }).fieldStyle().type(InputType.Password).showPasswordIcon(false)
        .enableAutoFill(false).copyOption(CopyOptions.None).accessibilityText(label)
        .enabled(!this.busy).onChange((text: string) => {
          if (repeat) this.fileRepeat = text;
          else this.fileKey = text;
          this.fileMessage = '';
        })
    }.alignItems(HorizontalAlign.Start).width('100%')
  }

  @Builder
  preferencePanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: '偏好备份与同步', category: 'SETTINGS' })
      if (this.preferenceSummary) {
        Detail({ value: this.fileAction === 'push' ? '推送预览 / 远端 → 本机所选值' :
          this.fileAction === 'pull' ? '拉取预览 / 本机 → 远端所选值' :
          this.fileAction === 'undoPreferences' ? '撤销预览 / 当前值 → 恢复值' : '导入预览 / 当前值 → 写入值' })
        Text(this.preferenceSummary).fontFamily(BODY).fontSize(15).fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.ink')).width('100%')
        Detail({ value: this.fileAction === 'push' ? '只更新远端偏好对象，不改本机或配置副本。预览两分钟后失效。' :
          '只更改以上偏好，适用于所有配置，不会自动连接。预览在两分钟后失效。' })
        if (this.fileMessage) { Detail({ value: this.fileMessage }) }
        EfAction({ label: this.fileAction === 'push' ? '确认推送所选偏好' : this.fileAction === 'pull' ? '确认保存所选偏好' :
          this.fileAction === 'undoPreferences' ? '确认离线撤销' : '确认导入所选偏好', primary: true,
          actionEnabled: !this.busy && !this.view && !this.vpnAction, onPress: () => {
            if (this.cloudReview) this.exchangePreferences();
            else this.confirmPreferences();
          } })
      } else if (this.fileAction) {
        Detail({ value: this.fileAction === 'push' ? '请选择显式设置的项目。更新已有对象时，项目须与远端一致。' :
          this.fileAction === 'pull' ? '请选择远端对象包含的项目。下方显示本机当前值。' :
          this.fileAction === 'exportPreferences' ? '选择要导出的本机设置。跟随配置的项目不能导出。' :
          '请选择文件里包含的项目。下方显示本机当前值，解密后可逐项核对。' })
        ForEach(this.preferenceOptions, (item: PreferenceOption) => {
          EfAction({ label: item.label, selected: this.preferenceKeys.includes(item.key),
            actionEnabled: item.enabled && !this.busy, onPress: () => {
              this.preferenceKeys = this.preferenceKeys.includes(item.key) ?
                this.preferenceKeys.filter((key: string) => key !== item.key) : this.preferenceKeys.concat(item.key);
              this.fileMessage = '';
            } })
        }, (item: PreferenceOption) => item.key)
        Detail({ value: `已选 ${this.preferenceKeys.length} 项` })
        if (this.fileAction === 'push' || this.fileAction === 'pull') {
          Detail({ value: '请使用独立的偏好文件地址或对象键，不要填写配置副本地址。凭据只用于本次操作，两分钟内请完成填写。' })
          this.storageForm(this.preferenceTarget)
          if (this.fileMessage) { Detail({ value: this.fileMessage }) }
          EfAction({ label: this.fileAction === 'push' ? '预览推送差异' : '预览拉取差异', primary: true,
            actionEnabled: !this.busy && this.preferenceKeys.length > 0, onPress: () => { this.exchangePreferences(); } })
        } else {
          this.documentPassword('偏好文件口令', this.fileKey, false)
          if (this.fileAction === 'exportPreferences') {
            this.documentPassword('再次输入口令', this.fileRepeat, true)
            Detail({ value: '请保留默认文件名，单独保管口令。忘记口令将无法恢复。' })
          }
          if (this.fileMessage) { Detail({ value: this.fileMessage }) }
          EfAction({ label: this.fileAction === 'exportPreferences' ? '加密并新建偏好文件' : '解密并预览所选偏好', primary: true,
            actionEnabled: !this.busy && this.preferenceKeys.length > 0 && !!this.fileKey &&
              (this.fileAction !== 'exportPreferences' || !!this.fileRepeat), onPress: () => { this.transferDocument(); } })
        }
      } else {
        Detail({ value: '单独迁移路由模式、IPv6 和 DNS 选项。不含配置原文、端口、账号、手选策略或 VPN 授权。' })
        EfAction({ label: '选择偏好并导出', actionEnabled: !this.busy && !this.view && !this.vpnAction,
          onPress: () => { this.beginPreferences('exportPreferences'); } })
        EfAction({ label: '从偏好文件导入', actionEnabled: !this.busy && !this.view && !this.vpnAction,
          onPress: () => { this.openDocument(true); } })
        Detail({ value: 'WebDAV / S3 仅同步所选偏好，使用独立加密对象。' })
        EfAction({ label: '推送偏好到远端', actionEnabled: !this.busy && !this.view && !this.vpnAction,
          onPress: () => { this.beginPreferences('push'); } })
        EfAction({ label: '从远端拉取偏好', actionEnabled: !this.busy && !this.view && !this.vpnAction,
          onPress: () => { this.beginPreferences('pull'); } })
        if (this.canUndoPreferences) {
          EfAction({ label: '撤销本次偏好导入', actionEnabled: !this.busy && !this.view && !this.vpnAction,
            onPress: () => { this.beginPreferences('undoPreferences'); } })
          Detail({ value: '本次会话内可离线撤销，无需原文件、远端服务或口令。' })
        }
      }
      if (this.fileAction) {
        EfAction({ label: '取消偏好操作', onPress: () => { this.cancelPreferences(); } })
      }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  documentPage() {
    Column({ space: 12 }) {
      EfAction({ label: '返回配置', onPress: () => {
        this.documentPicker = undefined;
        this.clearDocument();
        this.showDocuments = false;
      } })
      if (!this.fileAction && this.fileMessage) { Detail({ value: this.fileMessage }) }
      if (!this.fileAction || this.fileAction === 'create' || this.fileAction === 'restore') {
        this.profileDocumentPanel()
      }
      if (this.fileAction !== 'create' && this.fileAction !== 'restore') {
        this.preferencePanel()
      }
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  profileDocumentPanel() {
      Column({ space: 12 }) {
        SectionTitle({ title: '加密文件备份与恢复 / 偏好同步', label: 'ENCRYPTED BACKUP', category: 'PROFILE' })
        Detail({ value: this.sourceRevision ? `当前配置 / ${this.sourceRevision.slice(0, 12)}` : '可从加密文件恢复配置。' })
        if (this.fileAction) {
          this.documentPassword('文件加密口令', this.fileKey, false)
          if (this.fileAction === 'create') {
            this.documentPassword('再次输入口令', this.fileRepeat, true)
            Detail({ value: '请单独保管口令，忘记口令将无法恢复。加密后再选择新文件。' })
          }
          EfAction({ label: this.fileAction === 'create' ? '加密并选择保存位置' : '解密并审阅', primary: true,
            actionEnabled: !this.busy && !!this.fileKey && (this.fileAction !== 'create' || !!this.fileRepeat),
            onPress: () => { this.transferDocument(); } })
          EfAction({ label: '取消文件操作', onPress: () => { this.clearDocument(); this.fileMessage = '已取消。'; } })
        } else {
          Detail({ value: '只备份当前 Clash YAML，含注释。请勿写入密钥。本机覆写、手选策略与 VPN 授权不随文件迁移。' })
          EfAction({ label: '新建加密备份', actionEnabled: this.imported && !this.sampleOnly && !this.busy &&
            !this.openedSlot.startsWith('@') && !this.view && !this.vpnAction, onPress: () => {
              this.clearDocument(); this.fileMessage = ''; this.fileAction = 'create';
            } })
          EfAction({ label: '从加密文件恢复', primary: true, actionEnabled: !this.busy && !this.view && !this.vpnAction,
            onPress: () => { this.openDocument(); } })
          if (this.canUndoDocument) {
            EfAction({ label: '撤销本次文件恢复', actionEnabled: !this.busy && !this.view && !this.vpnAction,
              onPress: () => this.undoDocument() })
          }
        }
        if (this.fileAction && this.fileMessage) { Detail({ value: this.fileMessage }) }
        Detail({ value: '只切换本次会话。若要在下次启动后使用，请在配置页另存托管副本。' })
      }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  syncInput(label: string, value: string, masked: boolean, update: (text: string) => void) {
    TextInput({ placeholder: label, text: value }).fieldStyle().fontFamily(CODE).accessibilityText(label)
      .type(masked ? InputType.Password : InputType.Normal).showPasswordIcon(false).enableAutoFill(false)
      .copyOption(masked ? CopyOptions.None : CopyOptions.InApp)
      .enabled(!this.busy).onChange((text: string) => {
        if (masked) this.invalidateSync();
        else this.editTarget();
        update(text);
      })
  }

  @Builder
  storageForm(target: SyncTarget) {
    Row({ space: 4 }) {
      EfAction({ label: 'WebDAV', selected: !target.s3, actionEnabled: !this.busy,
        onPress: () => { this.selectProvider(target, false); } }).layoutWeight(1)
      EfAction({ label: 'S3', selected: target.s3, actionEnabled: !this.busy,
        onPress: () => { this.selectProvider(target, true); } }).layoutWeight(1)
    }.width('100%')
    this.syncInput(target.s3 ? 'HTTPS 服务端点' : 'HTTPS 文件地址', target.endpoint, false,
      (v: string) => { target.endpoint = v; })
    if (target.s3) {
      this.syncInput('区域 / Region', target.region, false, (v: string) => { target.region = v; })
      this.syncInput('存储桶 / Bucket', target.bucket, false, (v: string) => { target.bucket = v; })
      this.syncInput('对象键 / Key', target.objectKey, false, (v: string) => { target.objectKey = v; })
      Row() {
        Detail({ value: '路径式寻址 / Path style' }).layoutWeight(1)
        Toggle({ type: ToggleType.Switch, isOn: target.pathStyle }).enabled(!this.busy)
          .selectedColor($r('app.color.accent')).accessibilityText('路径式寻址')
          .onChange((on: boolean) => {
            if (target.pathStyle !== on) {
              this.editTarget();
              target.pathStyle = on;
            }
          })
      }.width('100%')
    }
    if (!this.showDocuments) {
      Detail({ value: '更换目标或账号、取消审阅或离开页面会清除口令。远端路径会保存在本地，请勿包含密钥。' })
    }
    this.syncInput(target.s3 ? 'Access Key ID' : '用户名', this.syncAuth.user, true,
      (v: string) => { this.syncAuth.setUser(v); })
    this.syncInput(target.s3 ? 'Secret Access Key' : '服务密码', this.syncAuth.secret, true,
      (v: string) => { this.syncAuth.secret = v; })
    this.syncInput('独立加密口令', this.syncAuth.password, true, (v: string) => { this.syncAuth.password = v; })
  }

  @Builder
  syncPage() {
    Column({ space: 12 }) {
      EfAction({ label: '返回配置', onPress: () => { this.clearCredentials(); this.showSync = false; } })
      Column({ space: 12 }) {
        SectionTitle({ title: '手动同步', label: 'PROFILE SYNC', category: 'PROFILE' })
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
        SectionTitle({ title: '远端设置', label: 'REMOTE VAULT', category: 'PROFILE' })
        this.storageForm(this.profileTarget)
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
    Row() {
      SectionTitle({ title: '模块', label: 'MODULES', category: 'ENHANCE' }).layoutWeight(1)
      Text(`${list.rows.filter((item: ModuleRow) => item.enabled).length} / ${list.rows.length} 已启用`).fontFamily(DISPLAY)
        .fontColor($r('app.color.ink')).fontSize(13)
    }.width('100%').padding({ bottom: 6 }).border({ width: { bottom: 1 }, color: $r('app.color.ink') })
    Detail({ value: '越靠后优先级越高。切换后需确认保存。' })
    ForEach(list.rows, (row: ModuleRow) => {
      Row({ space: 10 }) {
        Text(row.summary).fontFamily(BODY).fontSize(14).fontColor($r('app.color.ink')).layoutWeight(1)
        if (!preview) {
          Button({ type: ButtonType.Normal }) {
            Row() {
              Row().width(19).height(19).backgroundColor(row.enabled ? $r('app.color.command') : $r('app.color.surface'))
            }.width(48).height(26).padding(3).justifyContent(row.enabled ? FlexAlign.End : FlexAlign.Start)
              .backgroundColor(row.enabled ? $r('app.color.accent') : $r('app.color.tint'))
              .border({ width: 1.5, color: row.enabled ? $r('app.color.command') : $r('app.color.edge') })
          }.width(48).height(48).padding(0).backgroundColor(Color.Transparent)
            .accessibilityText(`${row.enabled ? '已启用，停用' : '已停用，启用'}模块 ${row.index + 1}`)
            .onClick(() => this.reviewModule({ op: 'enable', index: row.index, enabled: !row.enabled },
              `${row.enabled ? '停用' : '启用'}模块 ${row.index + 1}`))
        }
      }.record()
      if (!preview) { this.moduleActions(row, list.rows.length) }
    }, (row: ModuleRow): string => `${list.revision}:${row.index}`)
  }

  @Builder
  moduleInput() {
    SectionTitle({ category: 'ENHANCE', title: this.moduleRemote ? (this.moduleTarget < 0 ? '远程添加' : `远程更新模块 ${this.moduleTarget + 1}`) :
      (this.moduleTarget < 0 ? '导入模块' : `替换模块 ${this.moduleTarget + 1}`) })
    Detail({ value: '原文和参数以明文存放在应用私有目录。新增默认停用；更新保留启用状态，替换全部参数。' })
    if (this.moduleRemote) {
      Detail({ value: '仅限 HTTPS 公网域名，端口 443，最多 8192 字节。地址不能包含凭据、查询或片段。地址不会保存。' })
      TextInput({ text: this.moduleSource, placeholder: 'HTTPS 模块地址' })
        .fieldStyle().fontFamily(CODE).type(InputType.Password).enableAutoFill(false).copyOption(CopyOptions.InApp)
        .accessibilityText('远程模块 HTTPS 地址').enabled(!this.busy)
        .onChange((text: string) => {
          if (this.moduleRemote && !this.remoteReview && !this.busy) this.moduleSource = text;
        })
    } else {
      TextArea({ text: this.moduleSource, placeholder: 'Surge 或 Egern 模块原文，最多 1 MiB' })
        .fontFamily(CODE).placeholderFont({ family: BODY })
        .width('100%').height(200).borderRadius(0).fontColor($r('app.color.ink')).backgroundColor($r('app.color.tint'))
        .accessibilityText('本地模块原文').enableAutoFill(false).copyOption(CopyOptions.InApp)
        .onChange((text: string) => {
          if (this.moduleForm && !this.moduleRemote && !this.modulePreview) this.moduleSource = text;
        })
    }
    TextArea({ text: this.moduleArgs, placeholder: '可选参数，每行一组：名称=值' })
      .fontFamily(CODE).placeholderFont({ family: BODY })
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
    SectionTitle({ title: '离线重写', label: 'OFFLINE REWRITES', category: 'ENHANCE' })
    Detail({ value: '仅检查本配置已保存并启用的模块。不发送请求、不读取映射文件、不解密 HTTPS。' })
    TextInput({ text: this.rewriteUrl, placeholder: '试匹配地址（HTTP 或 HTTPS）' })
      .fieldStyle().fontFamily(CODE).type(InputType.Password).enableAutoFill(false).copyOption(CopyOptions.InApp)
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
  enhancementPage() {
    if (this.active === 3 && this.localModules() && this.showModules) {
      this.modulePage()
    } else {
      Column({ space: 12 }) {
        EfAction({ label: '网络增强', onPress: () => this.openTools('网络增强') })
        if (this.localModules()) {
          SectionTitle({ title: '模块 / 改写', label: 'MODULES / REWRITE', category: 'ENHANCE' })
          Detail({ value: `${this.profileLabel()} │ 查看与管理本地模块、检查改写规则或试匹配地址。` })
          EfAction({ label: '本地模块与离线重写', primary: true, actionEnabled: !this.busy, onPress: () => this.loadModules() })
        }
        if (this.view?.enhancements?.modules === true) {
          SectionTitle({ title: '模块', label: 'MODULES', category: 'ENHANCE' })
          Detail({ value: `${this.sessionLabel()} │ 当前会话支持模块。断开 VPN 后可管理本地模块库。` })
          EfAction({ label: '查看配置', onPress: () => this.goProfile(false) })
        }
        if (this.view?.enhancements?.rewrite === true) {
          SectionTitle({ title: '改写', label: 'REWRITE', category: 'ENHANCE' })
          Detail({ value: '运行时已启用改写。断开 VPN 后可在本地模块中离线检查和试匹配。' })
          EfAction({ label: '查看请求', onPress: () => { this.active = 2; } })
        }
        if (this.view?.enhancements?.scripts === true) {
          SectionTitle({ title: '脚本', label: 'SCRIPTS', category: 'ENHANCE' })
          Detail({ value: `${this.sessionLabel()} │ 当前会话支持脚本。` })
          EfAction({ label: '查看配置文件', onPress: () => this.goProfile(false) })
        }
        if (this.view?.enhancements?.mitm === true) {
          SectionTitle({ title: 'HTTPS 解密', label: 'MITM', category: 'MITM' })
          Detail({ value: '运行时已启用 MITM。本机证书状态不代表系统信任。' })
          this.certificatePanel()
        }
      }.width('100%').constraintSize({ maxWidth: 720 }).padding(16).alignItems(HorizontalAlign.Start)
    }
  }

  @Builder
  modulePage() {
    Column({ space: 12 }) {
      SectionTitle({ title: '本地模块', label: 'LOCAL MODULES', category: 'ENHANCE' })
      Detail({ value: '仅规则和主机映射参与离线合成。脚本、重写与 MITM 均不生效。' })
      if (this.moduleMessage) { Detail({ value: this.moduleMessage }) }
      if (this.feedback) { Detail({ value: this.feedback }) }
      if (this.modulePreview) {
        SectionTitle({ title: this.moduleTitle, category: 'ENHANCE' })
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
        EfAction({ label: '返回配置', onPress: () => {
          this.clearModuleInput();
          this.showModules = false;
          this.goProfile(false);
        } })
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
      SectionTitle({ title: '定期测速', label: 'VPN HEALTH', category: 'SPEED' })
      if (!this.captureSession() || this.probes.enabled === undefined) {
        Detail({ value: this.view ? '本次测速状态未确认，请等待 VPN 采样。' : '默认关闭。连接 VPN 后可为本次连接授权。' })
      } else if (!this.view?.controlsAvailable) {
        Detail({ value: this.probes.enabled ? '本次已开启。控制不可用，请断开 VPN 停止测速。' : '未开启。本次连接无法授权。' })
      } else if (this.view?.guard === 'blocked') {
        Detail({ value: '内核已阻断，不能开启测速。排除故障后请到「网络增强」解除阻断。' })
      } else if (!this.probes.enabled && !this.probes.eligible) {
        Detail({ value: '未开启。当前连接没有可测自动组。' })
      } else {
        Detail({ value: this.probes.enabled ? '本次连接：自动组测速已开启' : '本次连接：自动组测速未开启' })
        Detail({ value: PROBE_NOTICE })
        EfAction({ label: this.probes.enabled ? '停止本次测速' : '仅本次连接开启测速', selected: this.probes.enabled === true,
          actionEnabled: this.controlReady(), onPress: () => this.changeProbes() })
      }
      if (this.probes.message) { Detail({ value: this.probes.message }) }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  subscriptionPanel() {
    Column({ space: 10 }) {
      Row() {
        SectionTitle({ title: 'Clash 订阅', label: 'SUBSCRIPTIONS', category: 'SUBS' }).layoutWeight(1)
        Text(this.subscriptions ? `${this.feeds.length} 个` : EMPTY).fontFamily(DISPLAY).fontSize(13).fontColor($r('app.color.ink'))
      }.width('100%').padding({ bottom: 6 }).border({ width: { bottom: 1 }, color: $r('app.color.ink') })
      if (this.subscriptions && !this.feeds.length) {
        this.emptyState('还没有订阅。添加后在此更新和审阅配置。')
      }
      Detail({ value: '最多 8 个 HTTPS 域名地址，限 443 端口，最多 8192 个 ASCII 字符。可含查询参数，不支持用户信息、片段或跳转。' })
      TextInput({ text: this.subscriptionInput, placeholder: 'HTTPS 订阅地址' }).fieldStyle().fontFamily(CODE)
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
    }.width('100%').alignItems(HorizontalAlign.Start)
  }

  @Builder
  importActions() {
    Row({ space: 8 }) {
      EfAction({ label: '导入配置', actionEnabled: !this.busy && !this.view && !this.vpnAction,
        onPress: () => { this.choose(); } }).layoutWeight(1)
      EfAction({ label: '从链接导入', actionEnabled: !!this.subscriptions,
        onPress: () => { this.subsFirst = true; this.profileScroller.scrollEdge(Edge.Top); } }).layoutWeight(1)
    }.width('100%')
    Detail({ value: '文件上限为 8 MiB。已有配置需确认差异后替换。' })
  }

  @Builder
  profileFormat(source: boolean, choices: ListFormat[], index: number) {
    Detail({ value: source ? '来源格式' : '目标格式' })
    Select(choices).menuStyle().selected(index).value(choices[index].value)
      .width('100%').constraintSize({ minHeight: 48 }).borderRadius(0)
      .backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
      .accessibilityText((source ? '完整配置来源格式，' : '完整配置目标格式，') + choices[index].value)
      .enabled(!this.exportView.busy).onSelect((next: number) => {
        this.exporter?.format(source, choices[next].code);
      })
  }

  @Builder
  reviewedExport() {
    Column({ space: 12 }) {
      EfAction({ label: '返回配置', onPress: () => this.closeConverter() })
      if (this.converting === 'artifact') {
        SectionTitle({ title: '模板产物', label: 'TEMPLATE ARTIFACT', category: 'PROFILE' })
        Detail({ value: '选择一份本地 UTF-8 JSON 模板，最多 16 MiB。version 为 1，artifact.kind 决定产物类型。' })
        Detail({ value: '规则集 / rule-set：提供 behavior、format 和不带策略的 rules，生成文本或 JSON。' })
        Detail({ value: '模块 / module：提供 name 和带策略的 rules，可添加 hosts。不接受脚本。' })
        Detail({ value: '订阅 / subscription：提供 selector、目标为 Clash 的 nodes 和有序 rules，生成 Clash 配置。' })
      } else {
        SectionTitle({ title: '完整配置转换', label: 'PROFILE CONVERSION', category: 'PROFILE' })
        Detail({ value: '选择一份独立的本地 UTF-8 配置，最多 8 MiB。核对节点、策略组、路由和 DNS 等设置，无法无损转换时停止。' })
        this.profileFormat(true, PROFILE_SOURCES, PROFILE_SOURCES.findIndex((item: ListFormat): boolean => item.code === this.exportView.from))
        this.profileFormat(false, PROFILE_TARGETS, PROFILE_TARGETS.findIndex((item: ListFormat): boolean => item.code === this.exportView.to))
      }
      Divider().color($r('app.color.outline'))
      Detail({ value: '仅在本机处理，不联网、不应用。退出后清空预览。' })
      EfAction({ label: this.converting === 'artifact' ? '选择模板并预览' : '选择配置并预览',
        primary: !this.exportView.summary, actionEnabled: !this.exportView.busy, onPress: () => this.runExport(false) })
      if (this.exportView.summary) {
        SectionTitle({ title: '导出预览', label: 'PREVIEW', category: 'PROFILE' })
        Text(this.exportView.summary).fontFamily(DISPLAY).fontSize(16).fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.ink')).width('100%').padding(12).backgroundColor($r('app.color.tint'))
        Detail({ value: '文件可能含明文凭据。请选择私密的本地文件夹，2 分钟内确认。自动命名，不覆盖已有文件。' })
        EfAction({ label: this.exportView.ready ? '更换文件夹' : '选择本地文件夹', primary: !this.exportView.ready,
          actionEnabled: !this.exportView.busy, onPress: () => {
            this.exporter?.destination((): Promise<string> => this.pickExport(true));
          } })
      }
      if (this.exportView.message) { Detail({ value: this.exportView.message }) }
      if (this.exportView.ready) {
        EfAction({ label: '确认明文导出到新文件', primary: true, onPress: () => this.runExport(true) })
      }
      if (this.exportView.summary || this.exportView.busy) {
        EfAction({ label: '取消导出', onPress: () => this.cancelExport() })
      }
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16).alignItems(HorizontalAlign.Start)
      .onKeyEvent((event: KeyEvent): boolean => {
        if (event.type !== KeyType.Down || event.keyCode !== KeyCode.KEYCODE_ESCAPE) return false;
        this.closeConverter();
        return true;
      })
  }

  @Builder
  profilePage() {
    Column({ space: 16 }) {
      Column({ space: 8 }) {
        SectionTitle({ title: '离线转换', label: 'OFFLINE CONVERSION', category: 'PROFILE' })
        EfAction({ label: '节点转换', onPress: () => this.openConverter('nodes') }).id('convert-nodes')
        EfAction({ label: '模板产物', onPress: () => this.openConverter('artifact') }).id('convert-artifact')
        EfAction({ label: '完整配置转换', onPress: () => this.openConverter('profile') }).id('convert-profile')
      }.width('100%').alignItems(HorizontalAlign.Start)
      if (this.subsFirst) { this.subscriptionPanel() }
      if (!this.imported) {
        Column({ space: 12 }) {
          this.emptyState('导入一个配置文件或订阅，就可以开始使用。')
          this.importActions()
        }.padding(14).width('100%').border({ width: 1, color: $r('app.color.edge') })
        Column({ space: 10 }) {
          SectionTitle({ title: '示例配置', label: 'SAMPLE PROFILE', category: 'PROFILE' })
          Detail({ value: '仅在内存中预览和编辑，不会连接 VPN。' })
          EfAction({ label: '打开示例配置', actionEnabled: !this.busy, primary: true, onPress: () => { this.openSample(); } })
        }.alignItems(HorizontalAlign.Start).panel()
      }
      Column({ space: 10 }) {
        if (this.imported) {
          Row() {
            SectionTitle({ title: '配置文件', label: 'PROFILES', category: 'PROFILE' }).layoutWeight(1)
            Text('本地 Clash YAML').fontFamily(BODY).fontSize(13).fontColor($r('app.color.secondary'))
          }.width('100%').padding({ bottom: 6 }).border({ width: { bottom: 1 }, color: $r('app.color.ink') })
          Row({ space: 8 }) {
            Text('No.01').fontFamily(DISPLAY).fontSize(13).fontWeight(FontWeight.Bold).padding(4)
              .backgroundColor($r('app.color.accent')).fontColor($r('app.color.command'))
              .border({ width: 1, color: $r('app.color.command') })
            Text(this.profileLabel()).fontFamily(BODY).fontSize(16).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink')).layoutWeight(1)
            Text(this.sampleOnly ? '仅预览' : this.boundToLive() ? '使用中' : '已载入').fontFamily(BODY).fontSize(11).padding(4)
              .fontColor($r('app.color.ink')).border({ width: 1, color: $r('app.color.ink') })
          }.width('100%')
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
          if (this.localModules()) {
            EfAction({ label: '本地模块', actionEnabled: !this.busy,
              onPress: () => this.loadModules() })
          }
          EfAction({ label: '编辑源文本', actionEnabled: !this.busy && !this.view && !this.vpnAction,
            onPress: () => { this.beginEdit(); } })
        } else {
          SectionTitle({ title: '配置文件', label: 'PROFILES', category: 'PROFILE' })
          this.emptyState('通过检查的本地配置会显示在这里。')
        }
        EfAction({ label: '重新打开托管副本', actionEnabled: !this.busy && !this.view && !this.vpnAction,
          onPress: () => { this.reviewCopy(true); } })
        EfAction({ label: '加密文件备份与恢复 / 偏好同步', actionEnabled: !this.busy && !this.view && !this.vpnAction, onPress: () => {
          this.clearCredentials();
          this.fileMessage = '';
          this.showDocuments = true;
        } })
        EfAction({ label: '配置同步 / WebDAV · S3', actionEnabled: !this.busy, onPress: () => {
          this.feedback = '';
          this.showSync = true;
        } })
        if (this.feedback) { Detail({ value: this.feedback }) }
      }.alignItems(HorizontalAlign.Start).width('100%')
      if (!this.subsFirst) { this.subscriptionPanel() }
      if (this.imported) {
        SectionTitle({ title: '节点', label: 'NODES', category: 'NODES' })
        EfAction({ label: `节点 / ${quantity(this.profileCounts?.nodes)}`, onPress: () => this.openPolicy('nodes') })
        SectionTitle({ title: '导入', label: 'IMPORT', category: 'PROFILE' })
        this.importActions()
      }
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  ruleControl(field: EditField, version: number) {
    if (field.rule) {
      Text(field.rule).fontFamily(CODE).width('100%').fontSize(14).fontColor($r('app.color.ink')).privacySensitive(true)
    }
    TextInput({ text: this.fieldInput, placeholder: '完整的单行规则' }).fieldStyle().fontFamily(CODE)
      .accessibilityText('新规则').enableAutoFill(false).copyOption(CopyOptions.None).enabled(!this.destination)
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
          TextInput({ text: this.destination, placeholder: `目标序号 1–${this.fieldTotal}` }).fieldStyle().fontFamily(DISPLAY)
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
        EfAction({ label: '虚拟地址（Fake-IP）', onPress: () => this.patchField(field, 'fake-ip', version) })
        EfAction({ label: '真实地址（Redir-Host）', onPress: () => this.patchField(field, 'redir-host', version) })
      } else if (field.kind === 'level') {
        Select(LEVEL_OPTIONS)
          .menuStyle().value('写入新级别').fontColor($r('app.color.ink')).backgroundColor($r('app.color.tint'))
          .onSelect((index: number) => this.patchField(field, LOG_LEVELS[index], version))
      } else {
        TextInput({ text: this.fieldInput, placeholder: field.kind === 'port' ? '1–65535' :
          field.kind === 'server' ? '域名或 IP 地址' : field.kind === 'member' ? '节点或策略组名称' : '完整的单行规则' })
          .fieldStyle().fontFamily(field.kind === 'port' ? DISPLAY : field.kind === 'member' ? BODY : CODE)
          .type(field.kind === 'port' ? InputType.Number : InputType.Normal)
          .accessibilityText(field.label + '新值').enableAutoFill(false).copyOption(CopyOptions.None)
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
        Text(field.rule).fontFamily(CODE).width('100%').fontSize(14).fontColor($r('app.color.ink')).maxLines(3)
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
      SectionTitle({ title: this.comparison ? '替换预览' : '编辑草稿', label: 'CLASH YAML', category: 'PROFILE' })
      if (this.comparison) {
        Scroll() {
          Column({ space: 12 }) {
            Text(this.comparison).fontFamily(BODY).fontSize(15).fontColor($r('app.color.ink'))
              .width('100%').wordBreak(WordBreak.BREAK_ALL).id('source-comparison')
            if (this.feedback) { Detail({ value: this.feedback }) }
            EfAction({ label: '继续编辑', onPress: () => {
              this.edit?.invalidate();
              this.comparison = '';
              this.feedback = '草稿尚未应用。';
            } })
            if (this.canUndoDraft) {
              EfAction({ label: '撤销上次修改', onPress: () => this.undoDraft() }).id('undo-reviewed-draft')
            }
            EfAction({ label: this.managed ? '确认更新托管副本' : '确认应用', primary: true,
              onPress: () => { this.resolveEdit(true); } })
            EfAction({ label: '保留原配置', onPress: () => { this.resolveEdit(false); } })
          }.width('100%').alignItems(HorizontalAlign.Start)
        }.layoutWeight(1).width('100%').align(Alignment.Top)
      } else {
        Detail({ value: this.feedback })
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
          if (this.canUndoDraft) {
            EfAction({ label: '撤销', actionEnabled: !this.fieldInput && !this.destination,
              onPress: () => this.undoDraft() }).layoutWeight(1).id('undo-source-draft')
          }
        }.width('100%')
        if (this.fieldView) {
          this.fieldEditor()
        } else {
          ForEach([this.pageVersion], (version: number) => {
            TextArea({ text: this.draft }).layoutWeight(1).width('100%').fontFamily(CODE)
              .fontColor($r('app.color.ink')).backgroundColor($r('app.color.surface')).borderRadius(0)
              .accessibilityText('配置源文本').enableAutoFill(false).copyOption(CopyOptions.None)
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
    this.segment(label, () => this.appearance === mode, () => this.applyTheme(mode))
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
      SectionTitle({ title: 'DNS 查询', label: 'DNS LOOKUP', category: 'DNS' })
      Row({ space: 6 }) {
        this.dnsChoice('A', 'A')
        this.dnsChoice('AAAA', 'AAAA')
        this.dnsChoice('Fake-IP 反查', 'reverse')
      }.width('100%')
      TextInput({ text: this.dnsName, placeholder: this.dnsType === 'reverse' ? 'Fake-IP 地址' : '域名' })
        .fieldStyle().fontFamily(CODE).enabled(!this.dnsPending)
        .accessibilityText(this.dnsType === 'reverse' ? '待反查的 Fake-IP 地址' : '待查询的域名')
        .onChange((value: string) => {
          this.dnsName = value;
          this.dnsReply = '';
        })
      EfAction({ label: this.dnsPending === 'dns' ? '查询中…' : (this.dnsType === 'reverse' ? '反查映射' : '查询地址'),
        primary: true, actionEnabled: !!this.view && !this.vpnAction && !this.pending && !!this.dnsName.trim(),
        onPress: () => this.lookupDns() })
      if (this.view?.dns_cache_entries !== undefined) {
        Detail({ value: `DNS 上游缓存 │ ${quantity(this.view.dns_cache_entries)} 条。清空不影响 Fake-IP 映射。` })
        EfAction({ label: this.dnsPending === 'dns-clear' ? '清空中…' : '清空缓存',
          actionEnabled: !this.vpnAction && !this.pending && this.view.dns_cache_entries > 0,
          onPress: () => this.send('dns-clear', '', '', 0) })
      }
      if (!this.view) {
        Detail({ value: '连接 VPN 后可查询当前运行配置的 DNS。' })
      } else if (this.dnsReply) {
        Text(this.dnsReply).fontFamily(CODE).fontSize(14).fontColor($r('app.color.ink')).width('100%').copyOption(CopyOptions.InApp)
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
    Text('高级 DNS').fontFamily(BODY).fontWeight(FontWeight.Bold).fontColor($r('app.color.dns_text'))
    Select(DNS_FIELDS).menuStyle().selected(this.dnsIndex).value(DNS_FIELDS[this.dnsIndex].value)
      .width('100%').height(48).borderRadius(0).backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
      .accessibilityText('高级 DNS 设置项，' + DNS_FIELDS[this.dnsIndex].value)
      .enabled(this.dnsReady && this.advancedText === (this.advancedSaved ?? ''))
      .onSelect((index: number) => this.readAdvanced(index))
    Text() {
      Span(DNS_FIELDS[this.dnsIndex].key).fontFamily(CODE)
      Span(this.advancedSaved === undefined ? ' / 跟随配置' :
        (this.advancedSaved === '' ? ' / 本机已设置，内容为空或已隐藏' : ' / 本机自定义')).fontFamily(BODY)
    }.fontSize(14).fontColor($r('app.color.secondary')).wordBreak(WordBreak.BREAK_ALL)
    if (DNS_FIELDS[this.dnsIndex].hint) {
      TextArea({ text: this.advancedText, placeholder: DNS_FIELDS[this.dnsIndex].hint })
        .fontFamily(CODE).placeholderFont({ family: BODY }).width('100%').height(100).borderRadius(0).backgroundColor($r('app.color.surface'))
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
          this.advancedChoice('Fake-IP', 'fake-ip')
          this.advancedChoice('Redir-Host', 'redir-host')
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
  dnsReadback() {
    Detail({ value: '当前 DNS：' + (this.captureSession() ? (this.view?.currentDns ?? '未确认') :
      this.observedPhase === '未连接' && !this.vpnAction ? '未连接' : '未确认') })
    if (this.dnsReady) {
      Detail({ value: dnsSummary(this.captureSession() ? this.view?.currentDns : undefined, this.dns, this.savedPreview) })
    } else {
      Detail({ value: '已保存的 DNS 设置未确认。' })
    }
  }

  @Builder
  dnsPanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: '本机 DNS', label: 'LOCAL DNS', category: 'DNS' })
      this.dnsReadback()
      Detail({ value: '增强 DNS 只决定解析方式。Fake-IP 返回虚拟地址，Redir-Host 返回解析地址。设置保存在本机，适用于所有配置。' })
      if (this.dnsLocked || this.view || this.vpnAction) {
        Detail({ value: 'VPN 运行中或状态未确认，断开后才能修改 DNS。' })
      }
      if (this.dnsReady) {
        this.advancedDns()
        Divider().color($r('app.color.outline'))
      }
      Text('节点 IPv6').fontFamily(BODY).fontColor($r('app.color.nodes_text'))
      Row({ space: 6 }) {
        this.nodeMode('跟随配置', 'follow')
        this.nodeMode('开', 'on')
        this.nodeMode('关', 'off')
      }.width('100%')
      Text('DNS AAAA 解析').fontFamily(BODY).fontColor($r('app.color.dns_text'))
      Row({ space: 6 }) {
        this.dnsMode('跟随配置', 'follow')
        this.dnsMode('开', 'on')
        this.dnsMode('关', 'off')
      }.width('100%')
      Text('自定义上游（每行一个）').fontFamily(BODY).fontColor($r('app.color.dns_text'))
      TextArea({ text: this.dnsDraft, placeholder: 'https://1.1.1.1/dns-query' })
        .fontFamily(CODE).placeholderFont({ family: BODY }).width('100%').height(100).borderRadius(0).backgroundColor($r('app.color.surface'))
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
      Text() {
        Span(field.key).fontFamily(CODE)
        Span(this.overrideSaved === undefined ? ' / 跟随配置' : ' / 本机覆写').fontFamily(BODY)
      }.fontSize(14).fontColor($r('app.color.secondary'))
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
          .fontFamily(CODE).placeholderFont({ family: BODY }).width('100%').height(100).borderRadius(0).backgroundColor($r('app.color.surface'))
          .fontColor($r('app.color.ink')).placeholderColor($r('app.color.secondary'))
          .border({ width: 1, color: $r('app.color.outline') }).accessibilityText(field.value + '，' + field.hint)
          .enabled(this.dnsEditable()).onChange((text: string) => { this.overrideText = text; this.overrideMessage = ''; })
      } else {
        TextInput({ text: this.overrideText, placeholder: field.hint }).fieldStyle().fontFamily(DISPLAY)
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
      Select(LEVEL_OPTIONS).menuStyle().value(this.overrideSaved === undefined ? '选择日志级别' : logLevelLabel(this.overrideSaved))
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
      SectionTitle({ title: '嗅探与本机覆写', label: 'SNIFFING & OVERRIDES', category: 'SETTINGS' })
      Detail({ value: '当前域名嗅探：' + (!this.captureSession() ?
        (this.observedPhase === '未连接' && !this.vpnAction ? '未连接' : '未确认') :
        this.view?.sniffEnabled === undefined ? '未确认' : this.view?.sniffEnabled ? '开' : '关') })
      if (this.dnsReady) {
        Detail({ value: sniffSummary(this.captureSession() ? this.view?.sniffEnabled : undefined, this.dns, this.savedPreview) })
        Select(OVERRIDE_OPTIONS).menuStyle().selected(this.overrideIndex).value(OVERRIDES[this.overrideIndex].value)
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
    const task = this.certificateTask;
    this.certificateTask = undefined;
    if (task) {
      // Completion can win the race with dismissal. reset also discards its reply.
      try { taskpool.cancel(task); } catch (error) { return; }
    }
  }

  private async certificateRequest(request: string, opened: number): Promise<string> {
    const task = new taskpool.Task(certificateWorker, this.context.filesDir, request, opened);
    this.certificateTask = task;
    try {
      return await taskpool.execute(task) as string;
    } finally {
      if (this.certificateTask === task) this.certificateTask = undefined;
    }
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
        this.certificates.confirm(review, (request: string, opened: number) => this.certificateRequest(request, opened),
          (view: CertificateView) => { this.certificate = view; });
      } }
    });
  }

  @Builder
  certificatePanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: '本机证书', label: 'LOCAL CERTIFICATE', category: 'MITM' })
      Detail({ value: '仅在本机管理，不安装、不启用。撤销不会移除系统信任。' })
      Text(this.certificate.message).fontFamily(BODY).fontSize(14).fontColor($r('app.color.ink'))
      if (this.certificate.fingerprint) {
        Detail({ value: 'SHA-256' })
        Text(this.certificate.fingerprint).fontFamily(CODE).fontSize(14).width('100%')
          .wordBreak(WordBreak.BREAK_ALL).fontColor($r('app.color.ink'))
      }
      EfAction({ label: '刷新证书状态', actionEnabled: !this.certificate.busy, onPress: () => {
        this.certificates.refresh((request: string, opened: number) => this.certificateRequest(request, opened),
          (view: CertificateView) => { this.certificate = view; });
      } })
      if (this.certificate.action) {
        EfAction({ label: this.certificate.action + '本机证书', onPress: () => this.reviewCertificate() })
      }
    }.alignItems(HorizontalAlign.Start).panel()
  }

  @Builder
  vpnReadback() {
    Detail({ value: this.vpnReading() })
    if (this.guardReading() === GUARD_BLOCKED) {
      this.homeNotice('阻断', GUARD_NOTICE, $r('app.color.ink'))
    } else {
      Detail({ value: '内核故障阻断：' + this.guardReading() })
    }
    Detail({ value: '增强模式和严格路由不提供系统级断网保护。应用退出或 VPN 断开后，系统可能直连。' })
  }

  @Builder
  settingsPanel() {
    Column({ space: 12 }) {
      SectionTitle({ title: '外观与版本', label: 'APPEARANCE', category: 'SETTINGS' })
      Row() {
        this.themeOption('浅色', 'light')
        this.themeOption('深色', 'dark')
        this.themeOption('跟随系统', 'system')
      }.width('100%').border({ width: 1, color: $r('app.color.ink') })
      Row() {
        Text('版本').fontFamily(BODY).fontSize(14).fontColor($r('app.color.ink')).layoutWeight(1)
        Text(this.version).fontSize(14).fontFamily(DISPLAY).fontColor($r('app.color.ink'))
      }.width('100%').padding(12).backgroundColor($r('app.color.tint'))
    }.width('100%').alignItems(HorizontalAlign.Start)
  }

  @Builder
  guardPanel() {
    SectionTitle({ title: '内核故障阻断', label: 'KILL SWITCH', category: 'SETTINGS' })
    if (this.guardReading() === GUARD_BLOCKED) {
      this.homeNotice('阻断', GUARD_NOTICE, $r('app.color.ink'))
    } else {
      Detail({ value: '本次连接：' + this.guardReading() })
    }
    Detail({ value: GUARD_SCOPE })
    if (this.captureSession() && this.view?.controlsAvailable && guardAction(this.view?.guard)) {
      EfAction({ label: guardAction(this.view?.guard), actionEnabled: this.controlReady(),
        onPress: () => this.reviewNetwork(guardOperation(this.view?.guard)) })
    } else if (this.view) {
      Detail({ value: '本次连接暂不可操作，请检查 VPN 状态。' })
    }
    if (this.guardMessage) { Detail({ value: this.guardMessage }) }
  }

  @Builder
  networkPanel() {
    Column({ space: 12 }) {
      Detail({ value: '系统 VPN 负责接管流量。增强 DNS、嗅探和本机证书可分别设置，不会自动发起接管。' })
      SectionTitle({ title: '接管方式', label: 'TAKEOVER', category: 'SETTINGS' })
      Row() {
        Text('系统 VPN').fontFamily(BODY).fontColor($r('app.color.ink')).layoutWeight(1)
        Text('增强模式（TUN）').fontFamily(BODY).fontColor($r('app.color.ink')).fontWeight(FontWeight.Bold)
      }.width('100%').padding(12).backgroundColor($r('app.color.tint'))
      Text() {
        Span('虚拟网卡地址　').fontFamily(BODY)
        Span(`${TUN_V4} / ${TUN_V6}`).fontFamily(CODE)
      }.fontSize(14).fontColor($r('app.color.secondary'))
      Detail({ value: '接管整台设备（本应用除外）。鸿蒙不提供系统代理或仅本地端口模式。' })
      Detail({ value: this.vpnReading() })
      EfAction({ label: this.switchLabel() + ' / 系统 VPN', actionEnabled: this.switchEnabled(),
        onPress: () => this.reviewVpn() })
      if (this.vpnError) { Detail({ value: this.vpnError }) }
      if (!this.disconnecting() && (!this.imported || this.sampleOnly)) {
        Detail({ value: '接管需先导入有效配置。' })
      }
      Divider().color($r('app.color.outline'))
      this.guardPanel()
      Divider().color($r('app.color.outline'))
      SectionTitle({ title: 'DNS 设置', label: 'DNS SETTINGS', category: 'DNS' })
      this.dnsReadback()
      EfAction({ label: 'DNS 状态与配置', onPress: () => {
        this.showTools = false;
        if (this.dnsReady) this.readAdvanced(0);
        this.openPolicy('dns');
      } })
      this.overridePanel()
      this.certificatePanel()
    }.width('100%').alignItems(HorizontalAlign.Start)
  }

  @Builder
  tests() {
    Column({ space: 16 }) {
      if (this.view?.guard === 'blocked') {
        Detail({ value: '内核已阻断，主动测试不可用。排除故障后请到「网络增强」解除阻断。' })
      } else {
        MeasurementPanel({ session: this.view?.controlsAvailable ? this.captureSession() : '', hiddenEpoch: this.hiddenEpoch,
          nodes: (): Member[] => this.view ? matchingNodes(this.view, '', false, '', false) : [],
          current: (refresh: boolean): string => {
            if (!this.showTools || this.toolPage !== '测试') return '';
            if (refresh) this.refresh();
            if (!this.view?.controlsAvailable || this.view.guard === 'blocked') return '';
            return this.captureSession();
          } })
      }
      Column({ space: 10 }) {
        SectionTitle({ title: '路径与规则命中', label: 'ROUTE TRACE', category: 'TRACE' })
        Detail({ value: !this.view ? '连接 VPN 后可查实际连接。未连接时可使用下方离线模拟。' : !this.view.paths ?
          '当前系统或内核未提供逐跳探测权限或能力。可查看连接建立时的规则与出站链，不等同于逐跳路径。' :
          '在节点详情中查看已采样的网络路径。加密隧道内的中间跳不可见。' })
        EfAction({ label: '节点路径与出口', onPress: () => { this.showTools = false; this.openPolicy('nodes'); } })
        EfAction({ label: '查看规则命中统计', onPress: () => { this.showTools = false; this.openPolicy('rules'); } })
        EfAction({ label: '查看实际连接与命中链', onPress: () => { this.showTools = false; this.drillRule(-1); } })
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 12 }) {
        SectionTitle({ title: '离线 TCP 路由模拟', label: 'OFFLINE TCP ROUTE SIMULATION', category: 'TRACE' })
        Detail({ value: this.imported ? '使用配置默认成员模拟，不含临时和已保存的选择。' : '请先在「配置」导入文件。' })
        TextInput({ placeholder: '域名或 IP 地址', text: this.host }).fieldStyle().fontFamily(CODE)
          .accessibilityText('域名或 IP 地址').onChange((value: string) => {
            this.host = value;
            this.decision = '';
          })
        EfAction({ label: '模拟路由', actionEnabled: this.imported && this.host.trim().length > 0,
          primary: true, onPress: () => this.trace() })
        if (this.decision) {
          Text(this.decision).fontFamily(CODE).fontSize(14).fontColor($r('app.color.ink')).width('100%').privacySensitive(true)
        }
      }.alignItems(HorizontalAlign.Start).panel()
      this.probePanel()
      EfAction({ label: '查看策略组与实测延迟', onPress: () => { this.showTools = false; this.openPolicy('groups'); } })
      this.dnsLookup()
      DnsLabPanel({ sample: false, hiddenEpoch: this.hiddenEpoch })
    }.width('100%')
  }

  @Builder
  tools() {
    if (this.toolPage === '抓包') {
      Column({ space: 16 }) {
        TunCapturePanel({ session: this.captureSession(), hiddenEpoch: this.hiddenEpoch, current: (): string => {
          if (!this.showTools || this.toolPage !== '抓包') return '';
          this.refresh();
          return this.captureSession();
        } })
        DnsLabPanel({ sample: true, hiddenEpoch: this.hiddenEpoch })
      }.width('100%')
    } else if (this.toolPage === '测试') {
      this.tests()
    } else if (this.toolPage === '诊断') {
      Column({ space: 8 }) {
        SectionTitle({ title: '诊断', label: 'DIAGNOSTICS', category: 'DIAGNOSTICS' })
        this.vpnReadback()
        Text(this.observation).fontFamily(CODE).fontSize(14).fontColor($r('app.color.secondary'))
        Detail({ value: '扩展记录可能早于本次启动。' })
        EfAction({ label: '刷新记录', onPress: () => this.refresh() })
      }.alignItems(HorizontalAlign.Start).panel()
    } else if (this.toolPage === '网络增强') {
      this.networkPanel()
    } else {
      this.settingsPanel()
    }
  }

  @Builder
  settingsSheet() {
    Column({ space: 12 }) {
      Row({ space: 6 }) {
        Text(this.toolPage).fontFamily(BODY).fontSize(18).fontWeight(FontWeight.Bold).fontColor($r('app.color.diagnostics_text')).layoutWeight(1)
        Button('×', { type: ButtonType.Circle }).height(48).width(48).fontFamily(BODY).fontSize(24)
          .fontColor($r('app.color.ink')).backgroundColor($r('app.color.surface')).accessibilityText('关闭')
          .onClick(() => { this.showTools = false; })
      }.width('100%').padding({ bottom: 8 }).border({ width: { bottom: 1 }, color: $r('app.color.edge') })
      Scroll(this.settingsScroller) {
        Column() {
          this.tools()
        }.width('100%')
      }.layoutWeight(1).width('100%').align(Alignment.Top)
      EfAction({ label: '完成', primary: true, onPress: () => { this.showTools = false; } })
    }.width('100%').height('100%').padding(16).backgroundColor($r('app.color.launch_bg'))
      .onKeyEvent((event: KeyEvent): boolean => {
        if (event.type !== KeyType.Down || event.keyCode !== KeyCode.KEYCODE_ESCAPE) return false;
        this.showTools = false;
        return true;
      })
  }

  build() {
    Column() {
      if (this.active === 0) { this.commandBar() } else { this.pageTop() }
      Tabs({ barPosition: BarPosition.End, index: this.active }) {
        TabContent() {
          Stack({ alignContent: Alignment.Top }) { this.console() }
            .width('100%').height('100%')
            .onAreaChange((_old: Area, area: Area) => {
              this.wideHome = Number(area.width) >= 900;
            })
        }.tabBar(this.tab(0, '首页', 'HOME'))
        TabContent() {
          Stack({ alignContent: Alignment.Top }) { this.strategy() }
            .width('100%').height('100%').onAreaChange((_old: Area, area: Area) => {
              this.widePolicy = Number(area.width) >= 900;
            })
            .bindSheet($$this.showNode, this.nodeSheet(), {
              height: SheetSize.LARGE, dragBar: true, backgroundColor: $r('app.color.launch_bg'),
              onDisappear: () => { this.showNode = false; this.selectedNode = ''; }
            })
        }.tabBar(this.tab(1, '策略', 'POLICY'))
        TabContent() {
          Scroll(this.requestScroller) { this.connections() }.align(Alignment.Top)
        }.tabBar(this.tab(2, '请求', 'REQUESTS'))
        if (this.profileTab === 4) {
          TabContent() {
            Scroll() { this.enhancementPage() }.align(Alignment.Top)
          }.tabBar(this.tab(3, '增强', 'ENHANCE'))
        }
        TabContent() {
          if (this.converting === 'nodes') {
            Scroll() {
              NodeConverter({ hiddenEpoch: this.hiddenEpoch, close: () => this.closeConverter() })
            }.align(Alignment.Top)
          } else if (this.converting) {
            Scroll() { this.reviewedExport() }.align(Alignment.Top)
          } else if (this.editing) {
            if (this.draftHidden) {
              Column({ space: 12 }) {
                SectionTitle({ title: '草稿已隐藏', label: 'CLASH YAML', category: 'PROFILE' })
                Detail({ value: '切到后台后已取消确认。草稿仍在本机，继续编辑后需重新校验。' })
                EfAction({ label: '继续编辑', onPress: () => { this.draftHidden = false; } })
                EfAction({ label: '放弃编辑', onPress: () => { this.resolveEdit(false); } })
              }.padding(16).width('100%').constraintSize({ maxWidth: 720 })
            } else {
              this.sourceEditor()
            }
          } else if (this.showModules && this.active === this.profileTab) {
            Scroll() { this.modulePage() }.align(Alignment.Top)
          } else if (this.showDocuments) {
            Scroll() { this.documentPage() }.align(Alignment.Top)
          } else if (this.showSync) {
            Scroll() { this.syncPage() }.align(Alignment.Top)
          } else {
            Scroll(this.profileScroller) { this.profilePage() }.align(Alignment.Top)
          }
        }.tabBar(this.tab(this.profileTab, '配置', 'PROFILE'))
      }.layoutWeight(1).barMode(BarMode.Fixed).barHeight(44 + px2vp(fp2px(16))).animationDuration(0)
        .barBackgroundColor($r('app.color.surface')).divider({ strokeWidth: 1, color: $r('app.color.edge') })
        .onChange((index: number) => {
          this.active = index;
          if (index !== this.profileTab) {
            if (this.converting) this.closeConverter(false);
            this.subscriptionInput = '';
            this.subsFirst = false;
          } else if (!this.editing) {
            this.profileScroller.scrollEdge(Edge.Top);
          }
          if (index !== 2) this.clearRequests();
          else if (this.ruleFilter >= 0) this.requestScroller.scrollEdge(Edge.Top);
          this.showTools = false;
          this.resetCertificate();
          this.showSync = false;
          this.documentPicker = undefined;
          this.showDocuments = false;
          this.showModules = false;
          this.clearModuleInput();
          this.clearCredentials();
          if (index !== this.profileTab) { this.refresh(); }
          if (index === 3 && this.profileTab === 4 && this.localModules() && !this.busy) this.loadModules();
          if (index === 1) {
            this.loadPreferences();
            if (this.scrollToRouting) {
              this.policyScroller.scrollEdge(Edge.Top);
              if (this.widePolicy) this.memberScroller.scrollEdge(Edge.Top);
            }
          }
          this.scrollToRouting = false;
        })
        .bindSheet($$this.showTraffic, this.trafficSheet(), {
          height: SheetSize.LARGE, showClose: false, dragBar: true, backgroundColor: $r('app.color.launch_bg'),
          onDisappear: () => { this.showTraffic = false; this.trafficDetails = null; this.pickedBar = null; }
        })
    }.width('100%').height('100%').backgroundColor($r('app.color.launch_bg'))
      .bindSheet($$this.showTools, this.settingsSheet(), {
        height: SheetSize.LARGE, showClose: false, dragBar: true, backgroundColor: $r('app.color.launch_bg'),
        onDisappear: () => { this.cancelNetwork(); this.resetCertificate(); this.showTools = false; }
      })
  }
}
