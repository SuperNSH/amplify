// A stand-in for the global WebSocket that records how it was built and used.
export class FakeSocket {
  static instances: FakeSocket[] = [];
  readonly args: unknown[];
  readonly sent: string[] = [];
  closedWith: { code: number; reason: string } | null = null;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: { code: number }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;

  constructor(...args: unknown[]) {
    this.args = args;
    FakeSocket.instances.push(this);
  }

  send(text: string): void {
    this.sent.push(text);
  }

  close(code: number, reason: string): void {
    this.closedWith = { code, reason };
  }

  frames(): Record<string, unknown>[] {
    return this.sent.map((text) => JSON.parse(text));
  }

  open(): void {
    this.onopen?.({});
  }

  message(frame: unknown): void {
    this.onmessage?.({ data: typeof frame === "string" ? frame : JSON.stringify(frame) });
  }

  drop(code: number): void {
    this.onclose?.({ code });
  }
}

export function installFakeSocket(): void {
  FakeSocket.instances = [];
  (globalThis as { WebSocket: unknown }).WebSocket = FakeSocket;
}

export function lastSocket(): FakeSocket {
  const socket = FakeSocket.instances[FakeSocket.instances.length - 1];
  if (!socket) throw new Error("no socket was opened");
  return socket;
}
