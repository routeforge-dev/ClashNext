import { FormExtensionAbility, formBindingData, formInfo } from '@kit.FormKit';
import Want from '@ohos.app.ability.Want';
import { subscribe, unsubscribe, readCard, updateOne } from './CardStore';

interface CardMessage {
  op?: string;
  request?: string;
}

export default class ConnectionFormAbility extends FormExtensionAbility {
  onAddForm(want: Want): formBindingData.FormBindingData {
    const id = want.parameters?.[formInfo.FormParam.IDENTITY_KEY];
    if (typeof id === 'string') {
      subscribe(this.context.filesDir, id);
    }
    // A form cannot use onAreaChange. Only the initial binding sets this
    // instance's layout; later shared status updates leave it intact.
    const dimension = want.parameters?.[formInfo.FormParam.DIMENSION_KEY];
    return readCard(this.context.cacheDir, Number(dimension) === formInfo.FormDimension.Dimension_2_4);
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
        subscribe(this.context.filesDir, formId);
        updateOne(this.context.cacheDir, formId, event.request);
      }
    } catch (_) {
      // Unknown messages are ignored; the card cannot perform connection actions.
    }
  }

  onRemoveForm(formId: string): void {
    unsubscribe(this.context.filesDir, formId);
  }
}
