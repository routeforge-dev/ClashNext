import UIAbility from '@ohos.app.ability.UIAbility';
import Want from '@ohos.app.ability.Want';
import window from '@ohos.window';

export default class EntryAbility extends UIAbility {
  onCreate(want: Want): void {
    this.routeCard(want);
  }

  onNewWant(want: Want): void {
    this.routeCard(want);
  }

  private routeCard(want: Want): void {
    if (want.parameters?.['targetTab'] === 'policy') AppStorage.setOrCreate('openRouting', true);
  }

  onWindowStageCreate(stage: window.WindowStage): void {
    stage.loadContent('pages/Index');
  }
}
