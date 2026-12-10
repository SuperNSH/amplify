import { EventBus } from "./bus";
import type { AmplifyOutputs } from "./config";
import { AmplifyError, CORE_CODES } from "./error";

export class AmplifyApp {
  readonly outputs: AmplifyOutputs;
  readonly events = new EventBus();

  /** An app outside the global slot: for tests and for hosts that hold several. */
  constructor(outputs: AmplifyOutputs) {
    this.outputs = outputs;
  }
}

let current: AmplifyApp | null = null;

/** Replaces the configured app, as `Amplify.configure` does. */
export function configure(outputs: AmplifyOutputs): AmplifyApp {
  current = new AmplifyApp(outputs);
  return current;
}

export function getApp(): AmplifyApp {
  if (current === null) {
    throw new AmplifyError(CORE_CODES.noApp, "no app is configured; call configure first");
  }
  return current;
}

export function resetApp(): void {
  current = null;
}
