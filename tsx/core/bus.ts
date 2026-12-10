export interface HubEvent {
  channel: string;
  event: string;
  payload: unknown;
}

export type ListenerId = number;

export class EventBus {
  private readonly listeners: { id: number; channel: string; listener: (event: HubEvent) => void }[] = [];
  private nextId = 1;

  listen(channel: string, listener: (event: HubEvent) => void): ListenerId {
    const id = this.nextId++;
    this.listeners.push({ id, channel, listener });
    return id;
  }

  remove(id: ListenerId): void {
    const at = this.listeners.findIndex((entry) => entry.id === id);
    if (at >= 0) this.listeners.splice(at, 1);
  }

  dispatch(channel: string, event: string, payload: unknown): void {
    const snapshot = this.listeners.filter((entry) => entry.channel === channel);
    const hubEvent: HubEvent = { channel, event, payload };
    for (const entry of snapshot) {
      // A throwing listener must not stop the sender or the listeners after it.
      try {
        entry.listener(hubEvent);
      } catch (error) {
        queueMicrotask(() => {
          throw error;
        });
      }
    }
  }
}
