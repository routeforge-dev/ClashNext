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
    stage.on('windowStageEvent', (event: window.WindowStageEventType) => {
      // Split-screen focus can leave the page visible while the app is inactive.
      if (event === window.WindowStageEventType.INACTIVE) AppStorage.setOrCreate('backupBlur', Date.now());
    });
    stage.loadContent('pages/Index');
  }
}
