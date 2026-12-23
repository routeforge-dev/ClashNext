// The card only refreshes a readback or opens the app. VPN consent stays with the system.
const storage: LocalStorage = new LocalStorage();

@Entry(storage)
@Component
struct ConnectionCard {
  @LocalStorageProp('phase') phase: string = '未采样';
  @LocalStorageProp('policy') policy: string = '未采样';
  @LocalStorageProp('up') up: string = '未采样';
  @LocalStorageProp('down') down: string = '未采样';
  @LocalStorageProp('stamp') stamp: string = '点此刷新';
  @LocalStorageProp('checked') checked: number = 0;
  @LocalStorageProp('validUntil') validUntil: number = 0;
  @State expired: number = 0;
  @State requested: number = 0;
  @State timedOut: boolean = false;
  private timer: TextTimerController = new TextTimerController();

  private status(): string {
    if (this.validUntil && (this.expired === this.validUntil || Date.now() > this.validUntil || Date.now() < this.checked)) {
      return '采样已过期';
    }
    return this.phase;
  }

  private refreshLabel(): string {
    if (!this.requested) return '刷新';
    if (this.checked >= this.requested) {
      if (this.phase === '读取失败') return '重试';
      return this.validUntil ? '已刷新' : '刷新';
    }
    return this.timedOut ? '重试' : '刷新中';
  }

  private tick(): void {
    const now = Date.now();
    if (this.validUntil && (now > this.validUntil || now < this.checked)) this.expired = this.validUntil;
    if (!this.requested) return;
    if (this.checked >= this.requested) {
      if (now - this.requested >= 2000) this.requested = 0;
    } else if (now - this.requested >= 7000 || now < this.requested) {
      this.timedOut = true;
    }
  }

  build() {
    Column() {
      Row({ space: 4 }) {
        Column() {
          Text(this.status()).fontWeight(FontWeight.Bold).minFontSize('11vp').maxFontSize(17)
            .fontColor($r('app.color.ink')).maxLines(1).width('100%').layoutWeight(3)
          Text(this.validUntil && this.status() !== '采样已过期' ? this.stamp : '// CLASHNEXT')
            .minFontSize('9vp').maxFontSize(11).fontColor($r('app.color.secondary'))
            .maxLines(1).width('100%').layoutWeight(2)
        }.layoutWeight(1).height('100%')
        Text(this.refreshLabel()).minFontSize('11vp').maxFontSize(13).maxLines(1).textAlign(TextAlign.Center)
          .fontColor($r('app.color.ink')).backgroundColor($r('app.color.tint')).width(48).height(48)
          .accessibilityText('刷新连接状态，' + this.refreshLabel())
          .onClick(() => {
            if (this.requested > this.checked && !this.timedOut) return;
            this.timedOut = false;
            this.requested = Date.now();
            postCardAction(this, { action: 'message', params: { op: 'refresh' } });
          })
      }.width('100%').height(48)
      if (this.timedOut && this.requested > this.checked) {
        Text('刷新超时，请重试').fontColor($r('app.color.ink')).minFontSize('11vp').maxFontSize(13)
          .width('100%').layoutWeight(1).maxLines(2)
      } else if (this.status() === '已连接') {
        Text('运行策略 ' + this.policy).minFontSize('10vp').maxFontSize(12).fontColor($r('app.color.secondary'))
          .width('100%').layoutWeight(1).maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
        Row() {
          Text('↑ ' + this.up).layoutWeight(1).minFontSize('9vp').maxFontSize(12).maxLines(1)
            .fontColor($r('app.color.ink')).textOverflow({ overflow: TextOverflow.Ellipsis })
            .accessibilityText('上传 ' + this.up)
          Text('↓ ' + this.down).layoutWeight(1).minFontSize('9vp').maxFontSize(12).maxLines(1)
            .fontColor($r('app.color.ink')).textOverflow({ overflow: TextOverflow.Ellipsis })
            .accessibilityText('下载 ' + this.down)
        }.width('100%').layoutWeight(1)
      } else {
        Text(this.status() === '读取失败' ? '请重试或打开应用' :
          this.status() === '断开失败' ? '请检查系统 VPN' : this.status() === '连接失败' ? '请在首页查看原因' :
          this.status() === '采样已过期' || this.status() === '未采样' ? '请刷新确认状态' : '运行策略 / 未采样')
          .minFontSize('10vp').maxFontSize(13).fontColor($r('app.color.secondary')).width('100%').layoutWeight(1).maxLines(2)
      }
      // A dynamic form may outlive its publisher. Use the card-supported timer, not JS timers.
      if ((this.validUntil > 0 && this.expired !== this.validUntil) ||
        (this.requested > 0 && (!this.timedOut || this.checked >= this.requested))) {
        TextTimer({ controller: this.timer }).format('ss').width(0).height(0).accessibilityLevel('no')
          .onAppear(() => { this.tick(); this.timer.start(); })
          .onTimer(() => this.tick())
      }
      Button({ type: ButtonType.Normal }) {
        Text('打开路由策略').minFontSize('11vp').maxFontSize(14).fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.command')).maxLines(1).textAlign(TextAlign.Center).width('100%')
      }.width('100%').height(48).padding({ left: 6, right: 6 }).backgroundColor($r('app.color.accent'))
        .border({ width: 1.5, color: $r('app.color.command') }).borderRadius(0)
        .accessibilityText('打开路由策略')
        .onClick(() => {
          postCardAction(this, {
            action: 'router', abilityName: 'EntryAbility', params: { targetTab: 'policy' }
          });
        })
    }.width('100%').height('100%').padding({ left: 8, right: 8, top: 4, bottom: 6 })
      .backgroundColor($r('app.color.launch_bg'))
  }
}
