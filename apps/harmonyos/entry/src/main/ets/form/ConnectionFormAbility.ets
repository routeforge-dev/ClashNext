import { FormExtensionAbility, formBindingData, formInfo } from '@kit.FormKit';
import Want from '@ohos.app.ability.Want';
import { subscribe, unsubscribe, readCard, updateOne } from './CardStore';

interface CardMessage {
  op?: string;
}

export default class ConnectionFormAbility extends FormExtensionAbility {
  onAddForm(want: Want): formBindingData.FormBindingData {
    const id = want.parameters?.[formInfo.FormParam.IDENTITY_KEY];
    if (typeof id === 'string') {
      subscribe(this.context.filesDir, id);
    }
    return readCard(this.context.cacheDir);
  }

  onCastToNormalForm(formId: string): void {
    this.onUpdateForm(formId);
  }

  onUpdateForm(formId: string): void {
    subscribe(this.context.filesDir, formId);
    updateOne(this.context.cacheDir, formId);
  }

  onFormEvent(formId: string, message: string): void {
    try {
      const event = JSON.parse(message) as CardMessage;
      if (event.op === 'refresh') {
        updateOne(this.context.cacheDir, formId);
      }
    } catch (_) {
      // Unknown messages are ignored; the card cannot perform connection actions.
    }
  }

  onRemoveForm(formId: string): void {
    unsubscribe(this.context.filesDir, formId);
  }
}
