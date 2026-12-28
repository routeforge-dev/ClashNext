// HarmonyOS owns the form frame, placement, focus and VPN consent. The only
// messages from this view are a readback and a route to the app's policy tab.
const storage: LocalStorage = new LocalStorage();
// API 12 ArkTS forms only support HarmonyOS Sans. They do not share the page's font registry.

@Entry(storage)
@Component
struct ConnectionCard {
  @LocalStorageProp('phase') phase: string = '未采样';
  @LocalStorageProp('policy') policy: string = '未采样';
  @LocalStorageProp('up') up: string = '未采样';
  @LocalStorageProp('down') down: string = '未采样';
  @LocalStorageProp('groupCount') groupCount: string = '未采样';
  @LocalStorageProp('activeCount') activeCount: string = '未采样';
  @LocalStorageProp('ruleCount') ruleCount: string = '未采样';
  @LocalStorageProp('nodeCount') nodeCount: string = '未采样';
  @LocalStorageProp('stamp') stamp: string = '点此刷新';
  @LocalStorageProp('sampled') sampled: number = 0;
  @LocalStorageProp('checked') checked: number = 0;
  @LocalStorageProp('validUntil') validUntil: number = 0;
  @LocalStorageProp('wide') wide: boolean = false;
  @State expired: number = 0;
  @State requested: number = 0;
  @State priorCheck: number = 0;
  @State timedOut: boolean = false;
  private timer: TextTimerController = new TextTimerController();

  private status(): string {
    if (this.validUntil && (this.expired === this.validUntil || Date.now() > this.validUntil || Date.now() < this.checked)) {
      return '采样已过期';
    }
    return this.phase;
  }

  private awaitingRead(): boolean {
    return this.requested > 0 && (this.checked === this.priorCheck || this.checked < this.requested);
  }

  private refreshLabel(): string {
    if (this.awaitingRead()) return this.timedOut ? '重试' : '取消';
    if (this.phase === '读取失败' || this.status() === '采样已过期') return '重试';
    return this.requested && this.sampled ? '已刷新' : '刷新';
  }

  private tick(): void {
    const now = Date.now();
    if (this.validUntil && (now > this.validUntil || now < this.checked)) this.expired = this.validUntil;
    if (!this.requested) return;
    if (!this.awaitingRead()) {
      if (now - this.requested >= 2000 || now < this.requested) this.requested = 0;
    } else if (now - this.requested >= 7000 || now < this.requested) {
      this.timedOut = true;
    }
  }

  @Builder
  statusBar() {
    Row({ space: 4 }) {
      Column() {
        Text(this.status()).fontWeight(FontWeight.Bold).minFontSize('11vp').maxFontSize(17)
          .fontColor($r('app.color.command_text')).maxLines(1).width('100%').layoutWeight(3)
          .accessibilityText('增强模式（系统 VPN），' + this.status())
        Text(this.awaitingRead() && !this.timedOut ? '刷新中' :
          this.sampled && this.status() !== '采样已过期' ? this.stamp : '// CLASHNEXT')
          .letterSpacing(0.5).minFontSize('9vp').maxFontSize(11)
          .fontColor($r('app.color.command_down')).maxLines(1).width('100%').layoutWeight(2)
      }.layoutWeight(1).height('100%').padding({ top: 3, bottom: 4 })
      Button({ type: ButtonType.Normal }) {
        Text(this.refreshLabel()).minFontSize('11vp').maxFontSize(13).maxLines(1).textAlign(TextAlign.Center)
          .fontColor($r('app.color.command_text')).fontWeight(FontWeight.Bold).width('100%')
      }.width(48).height(48).padding(0).borderRadius(0).backgroundColor($r('app.color.command_button'))
        .border({ width: 1, color: '#C7FFFFFF' })
        .accessibilityText(this.refreshLabel() === '取消' ? '取消等待刷新' : '刷新连接状态，' + this.refreshLabel())
        .onClick(() => {
          // Cancel only this wait. A later publisher update is still authoritative.
          if (this.awaitingRead() && !this.timedOut) {
            this.requested = 0;
            return;
          }
          this.timedOut = false;
          this.priorCheck = this.checked;
          this.requested = Date.now();
          postCardAction(this, { action: 'message', params: { op: 'refresh' } });
        })
    }.width('100%').height(48).padding({ left: 8, right: 8 }).backgroundColor($r('app.color.graphite'))
  }

  @Builder
  rate(arrow: string, label: string, value: () => string, color: Resource) {
    Stack({ alignContent: Alignment.End }) {
      Image($r('app.media.card_hatch')).width('28%').height('100%').objectFit(ImageFit.Fill).accessibilityLevel('no')
      Row({ space: 2 }) {
        Text(arrow).fontSize('12vp').fontWeight(FontWeight.Bold).fontColor(color)
        Text(value()).layoutWeight(1).minFontSize('9vp').maxFontSize(12).maxLines(1)
          .fontWeight(FontWeight.Bold).fontColor(value() === '未采样' ? $r('app.color.command_text') : color)
          .textOverflow({ overflow: TextOverflow.Ellipsis }).textAlign(TextAlign.Center)
      }.width('100%').height('100%').padding({ left: 4, right: 3 })
    }.height('100%').layoutWeight(1).backgroundColor($r('app.color.graphite')).borderRadius(32).clip(true)
      .border({ width: 1, color: '#C7FFFFFF' }).accessibilityGroup(true).accessibilityText(label + ' ' + value())
  }

  @Builder
  detail() {
    if ((this.timedOut && this.awaitingRead()) || this.status() === '读取失败' ||
      this.status() === '连接失败' || this.status() === '断开失败') {
      Row({ space: 4 }) {
        Text('出错').fontWeight(FontWeight.Bold).fontSize('10vp').padding(2).fontColor($r('app.color.command'))
          .backgroundColor($r('app.color.accent')).border({ width: 1, color: '#121212' })
        Text(this.timedOut && this.awaitingRead() ? '刷新超时，请重试' : this.status() === '读取失败' ? '请重试或打开应用' :
          this.status() === '断开失败' ? '请检查系统 VPN' : '请在首页查看原因并重试')
          .fontColor($r('app.color.ink')).minFontSize('10vp').maxFontSize(13).layoutWeight(1).maxLines(2)
      }.width('100%').layoutWeight(1).backgroundColor($r('app.color.surface'))
    } else if (this.status() === '已连接') {
      Text() {
        Span('运行策略 ').fontColor($r('app.color.policies_text')).fontWeight(FontWeight.Bold)
        Span(this.policy).fontColor($r('app.color.ink'))
      }.minFontSize('10vp').maxFontSize(13).width('100%').layoutWeight(1).maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .accessibilityText('运行策略 ' + this.policy)
      Row({ space: 3 }) {
        this.rate('↑', '上传', () => this.up, $r('app.color.command_up'))
        this.rate('↓', '下载', () => this.down, $r('app.color.command_down'))
      }.width('100%').layoutWeight(1)
    } else {
      Text(this.status() === '正在连接' ? '等待系统 VPN 确认' : this.status() === '正在断开' ? '等待系统 VPN 释放' :
        this.status() === '未连接' ? '请在首页连接系统 VPN' : '请刷新确认状态')
        .minFontSize('10vp').maxFontSize(13).fontColor($r('app.color.secondary')).width('100%').layoutWeight(1).maxLines(2)
    }
  }

  @Builder
  policyButton() {
    Button({ type: ButtonType.Capsule }) {
      Stack({ alignContent: Alignment.End }) {
        Image($r('app.media.card_contour')).width(132).height(44).objectFit(ImageFit.Fill).accessibilityLevel('no')
        Row({ space: 4 }) {
          Row().layoutWeight(1).height(1).backgroundColor($r('app.color.command')).opacity(0.32)
          Text('打开路由策略').minFontSize('11vp').maxFontSize(14).fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.command')).maxLines(1).textAlign(TextAlign.Center).constraintSize({ maxWidth: '78%' })
          Stack() {
            Row().width(7).height(7).borderRadius(4).backgroundColor($r('app.color.command'))
          }.width(15).height(15).borderRadius(8).border({ width: 1.7, color: $r('app.color.command') })
        }.width('100%').padding({ left: 10, right: 9 })
      }.width('100%')
    }.width('100%').height(48).padding(0).backgroundColor($r('app.color.accent'))
      .border({ width: 1.5, color: '#121212' }).shadow({ radius: 0.1, color: '#E6121212', offsetX: 2, offsetY: 2 })
      .accessibilityText('打开路由策略')
      .onClick(() => {
        postCardAction(this, {
          action: 'router', abilityName: 'EntryAbility', params: { targetTab: 'policy' }
        });
      })
  }

  private reading(value: string): string {
    return this.status() === '已连接' && !(this.timedOut && this.awaitingRead()) ? value : '未采样';
  }

  @Builder
  metric(label: string, value: () => string, ink: Resource, stripe: Resource) {
    Column() {
      Text(label).width('100%').layoutWeight(2).maxLines(1).minFontSize('9vp').maxFontSize(12)
        .fontWeight(FontWeight.Bold).fontColor(ink)
      Text(value()).width('100%').layoutWeight(3).maxLines(1).minFontSize('10vp').maxFontSize(value() === '未采样' ? 13 : 20)
        .fontWeight(FontWeight.Bold).fontColor(value() === '未采样' ? $r('app.color.secondary') : $r('app.color.ink'))
        .textOverflow({ overflow: TextOverflow.Ellipsis })
    }.layoutWeight(1).height('100%').backgroundColor($r('app.color.surface')).padding(5)
      .border({ width: { bottom: 3 }, color: stripe })
      .accessibilityGroup(true).accessibilityText(label + '，' + value())
  }

  build() {
    Row() {
      Column() {
        this.statusBar()
        Column({ space: 3 }) {
          this.detail()
          this.policyButton()
        }.width('100%').layoutWeight(1).padding({ left: 7, right: 7, bottom: 6 })
      }.height('100%').layoutWeight(1)
      if (this.wide) {
        Column({ space: 6 }) {
          Row({ space: 6 }) {
            this.metric('策略组', () => this.reading(this.groupCount), $r('app.color.policies_text'), $r('app.color.proxy_series'))
            this.metric('活动请求', () => this.reading(this.activeCount), $r('app.color.requests_text'), $r('app.color.request_series'))
          }.width('100%').layoutWeight(1)
          Row({ space: 6 }) {
            this.metric('规则', () => this.reading(this.ruleCount), $r('app.color.rules_text'), $r('app.color.direct_series'))
            this.metric('节点', () => this.reading(this.nodeCount), $r('app.color.nodes_text'), $r('app.color.node_series'))
          }.width('100%').layoutWeight(1)
        }.height('100%').layoutWeight(1).padding({ top: 6, right: 7, bottom: 6 })
      }
      // A dynamic form may outlive its publisher. Use the card-supported timer, not JS timers.
      if ((this.validUntil > 0 && this.expired !== this.validUntil) ||
        (this.requested > 0 && (!this.timedOut || !this.awaitingRead()))) {
        TextTimer({ controller: this.timer }).format('ss').width(0).height(0).accessibilityLevel('no')
          .onAppear(() => { this.tick(); this.timer.start(); })
          .onTimer(() => this.tick())
      }
    }.width('100%').height('100%').backgroundColor($r('app.color.launch_bg'))
  }
}
