// Service card: real VPN phase, routing summary and rates. It never starts the VPN itself;
// the button opens the app, where the user confirms.
const storage: LocalStorage = new LocalStorage();

@Entry(storage)
@Component
struct ConnectionCard {
  @LocalStorageProp('phase') phase: string = '未采样';
  @LocalStorageProp('policy') policy: string = '未采样';
  @LocalStorageProp('up') up: string = '未采样';
  @LocalStorageProp('down') down: string = '未采样';
  @LocalStorageProp('stamp') stamp: string = '点此刷新';

  build() {
    Column() {
      Row() {
        Text('// CLASHNEXT').fontWeight(FontWeight.Bold).fontSize(13).fontColor($r('app.color.ink'))
        Blank()
        Text(this.stamp).fontSize(10).fontColor($r('app.color.secondary')).maxLines(1)
          .onClick(() => {
            postCardAction(this, { action: 'message', params: { op: 'refresh' } });
          })
      }.width('100%')
      Text(this.phase).fontWeight(FontWeight.Bold).fontSize(16)
        .fontColor($r('app.color.ink')).maxLines(1).width('100%')
      Text('策略 ' + this.policy).fontSize(12).fontColor($r('app.color.secondary')).width('100%')
        .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
      Row() {
        Text('↑ ' + this.up).layoutWeight(1).fontSize(11).fontColor($r('app.color.ink')).maxLines(1)
        Text('↓ ' + this.down).layoutWeight(1).fontSize(11).fontColor($r('app.color.ink')).maxLines(1)
      }.width('100%')
      Button('打开应用').width('100%').height(36).fontSize(13)
        .fontColor($r('app.color.command')).backgroundColor($r('app.color.accent'))
        .border({ width: 1.5, color: $r('app.color.command') }).borderRadius(0)
        .onClick(() => {
          postCardAction(this, {
            action: 'router', abilityName: 'EntryAbility', params: { targetTab: 'connections' }
          });
        })
    }
    .width('100%').height('100%').padding(10).justifyContent(FlexAlign.SpaceBetween)
    .backgroundColor($r('app.color.launch_bg'))
  }
}
