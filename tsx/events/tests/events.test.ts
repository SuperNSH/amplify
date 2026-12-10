import "./node-crypto";
import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, test } from "bun:test";
import { fromConfig, fromValue } from "../../core/config";
import type { AmplifyError } from "../../core/error";
import {
  ACK_TIMEOUT_MS,
  type Action,
  type Authorization,
  EVENTS_CODES,
  EventsClient,
  EventsConnection,
  type EventsEvent,
  type EventsSubscription,
  OPERATION_TIMEOUT_MS,
  buildPublishRequest,
  connectRequest,
  eventsConfigFromOutputs,
  eventsEndpoint,
  headerObject,
  httpHeaders,
  parsePublishResponse,
  validateChannel,
  validateId,
} from "../index";
import { FakeSocket, installFakeSocket, lastSocket } from "./fake-socket";

const FIXTURE = readFileSync(new URL("../../../fixtures/amplify_outputs.json", import.meta.url), "utf8");
const HTTP = "https://abc.appsync-api.us-east-1.amazonaws.com/event";
const HOST = "abc.appsync-api.us-east-1.amazonaws.com";
const REALTIME = "wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/event/realtime";
const KEY: Authorization = { mode: "API_KEY", apiKey: "da2-key" };
const IAM: Authorization = {
  mode: "AWS_IAM",
  region: "us-east-1",
  credentials: {
    accessKeyId: "AKIDEXAMPLE",
    secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    sessionToken: "session-token-example",
    expirationUnixMs: null,
  },
};
// Shared with the Rust crate's tests: both packages must build byte-identical handshakes.
const API_KEY_SUBPROTOCOL =
  "header-eyJob3N0IjoiYWJjLmFwcHN5bmMtYXBpLnVzLWVhc3QtMS5hbWF6b25hd3MuY29tIiwieC1hcGkta2V5IjoiZGEyLWtleSJ9";

const headerMap = (...args: Parameters<typeof httpHeaders>) => Object.fromEntries(httpHeaders(...args));
const IAM_CONNECT_SUBPROTOCOL =
  "header-eyJBdXRob3JpemF0aW9uIjoiQVdTNC1ITUFDLVNIQTI1NiBDcmVkZW50aWFsPUFLSURFWEFNUExFLzIwMjMxMTE0L3VzLWVhc3QtMS9hcHBzeW5jL2F3czRfcmVxdWVzdCwgU2lnbmVkSGVhZGVycz1hY2NlcHQ7Y29udGVudC1lbmNvZGluZztjb250ZW50LXR5cGU7aG9zdDt4LWFtei1kYXRlO3gtYW16LXNlY3VyaXR5LXRva2VuLCBTaWduYXR1cmU9YjIwMWNiNDYxYmE0MTJkMTJhZWI4MDBhNGE2MDdlMmZlMTRhNjI0YzQzMzMxMTA4MWM0ZTdmOTUyNTg1Yjg4YyIsIlgtQW16LVNlY3VyaXR5LVRva2VuIjoic2Vzc2lvbi10b2tlbi1leGFtcGxlIiwiYWNjZXB0IjoiYXBwbGljYXRpb24vanNvbiwgdGV4dC9qYXZhc2NyaXB0IiwiY29udGVudC1lbmNvZGluZyI6ImFtei0xLjAiLCJjb250ZW50LXR5cGUiOiJhcHBsaWNhdGlvbi9qc29uOyBjaGFyc2V0PVVURi04IiwiaG9zdCI6ImFiYy5hcHBzeW5jLWFwaS51cy1lYXN0LTEuYW1hem9uYXdzLmNvbSIsIngtYW16LWRhdGUiOiIyMDIzMTExNFQyMjEzMjBaIn0";

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return (error as AmplifyError).code;
  }
  throw new Error("expected a throw");
}

const sent = (actions: Action[]) =>
  actions.flatMap((action) => (action.kind === "send" ? [JSON.parse(action.text)] : []));
const events = (actions: Action[]): EventsEvent[] =>
  actions.flatMap((action) => (action.kind === "emit" ? [action.event] : []));
const closes = (actions: Action[]) => actions.filter((action) => action.kind === "close").length;

function connection(): EventsConnection {
  return new EventsConnection(eventsEndpoint(HTTP), 0);
}

function ready(conn: EventsConnection, timeoutMs: number): void {
  conn.opened();
  conn.received(JSON.stringify({ type: "connection_ack", connectionTimeoutMs: timeoutMs }), 0);
}

describe("auth and endpoint", () => {
  test("http headers per mode, never Host or Content-Length", () => {
    expect(headerMap(KEY, HTTP, "{}", 0)["x-api-key"]).toBe("da2-key");
    expect(headerMap({ mode: "AWS_LAMBDA", token: "tok" }, HTTP, "{}", 0).authorization).toBe("tok");
    const signed = headerMap(IAM, HTTP, "{}", 1_700_000_000_000);
    expect(signed.authorization).toContain("/us-east-1/appsync/aws4_request");
    expect(signed["x-amz-security-token"]).toBe("session-token-example");
    for (const headers of [signed, headerMap(KEY, HTTP, "{}", 0)]) {
      const names = Object.keys(headers).map((name) => name.toLowerCase());
      expect(names).not.toContain("host");
      expect(names).not.toContain("content-length");
    }
    expect(codeOf(() => httpHeaders({ mode: "OPENID_CONNECT", token: "" }, HTTP, "{}", 0))).toBe(
      EVENTS_CODES.missingCredentials,
    );
  });

  test("endpoints map to the realtime host and path", () => {
    expect(eventsEndpoint(HTTP)).toEqual({ httpUrl: HTTP, realtimeUrl: REALTIME, host: HOST });
    expect(eventsEndpoint("https://events.example.test/event/").realtimeUrl).toBe(
      "wss://events.example.test/event/realtime",
    );
    expect(codeOf(() => eventsEndpoint("wss://x/event"))).toBe(EVENTS_CODES.invalidEndpoint);
  });

  test("China partition hosts map to the realtime host", () => {
    expect(eventsEndpoint("https://abc.appsync-api.cn-north-1.amazonaws.com.cn/event").realtimeUrl).toBe(
      "wss://abc.appsync-realtime-api.cn-north-1.amazonaws.com.cn/event/realtime",
    );
  });

  test("the handshake carries auth only in the subprotocol", () => {
    expect(connectRequest(eventsEndpoint(HTTP), KEY, 0)).toEqual({
      url: REALTIME,
      protocols: ["aws-appsync-event-ws", API_KEY_SUBPROTOCOL],
    });
    const iam = connectRequest(eventsEndpoint(HTTP), IAM, 1_700_000_000_000);
    const encoded = iam.protocols[1].slice("header-".length);
    expect(encoded).not.toMatch(/[=+/]/);
    expect(JSON.parse(atob(encoded.replace(/-/g, "+").replace(/_/g, "/")))).toEqual(
      headerObject(IAM, HOST, HTTP, "{}", 1_700_000_000_000),
    );
    expect(iam.protocols[1]).toBe(IAM_CONNECT_SUBPROTOCOL);
  });
});

describe("validation", () => {
  test("ids follow ^[a-zA-Z0-9-_+]{1,128}$", () => {
    for (const good of ["a", "A-b_c+9", "x".repeat(128), crypto.randomUUID()]) validateId(good);
    for (const bad of ["", "x".repeat(129), "a b", "a/b", "a.b", "é"]) {
      expect(codeOf(() => validateId(bad))).toBe(EVENTS_CODES.invalidId);
    }
  });

  test("channels are namespaced paths; only subscriptions take a trailing wildcard", () => {
    for (const good of [
      "/default",
      "/default/chat",
      "/default/a/b/c/d",
      "/my-ns/room-1",
      "default/channel",
      "/default/",
      "default",
      "/a-b/c/",
      `/d/${"x".repeat(50)}`,
    ]) {
      validateChannel(good, false);
    }
    for (const bad of [
      "/",
      "",
      "//x",
      "/default//",
      "/a-",
      "/-a",
      "/default/room-",
      "/default/a/b/c/d/e",
      "/default/a b",
      "/default/a_b",
      `/d/${"x".repeat(51)}`,
    ]) {
      expect(codeOf(() => validateChannel(bad, true))).toBe(EVENTS_CODES.invalidChannel);
    }
    validateChannel("/default/*", true);
    validateChannel("/default/room/*", true);
    validateChannel("default/*", true);
    for (const [channel, wildcard] of [["/default/*", false], ["/*", true], ["/default/*/room", true]] as const) {
      expect(codeOf(() => validateChannel(channel, wildcard))).toBe(EVENTS_CODES.invalidChannel);
    }
  });
});

describe("HTTP publish", () => {
  test("the body holds each event as a JSON string and IAM signs it", () => {
    const post = buildPublishRequest(eventsEndpoint(HTTP), "/default/chat", [{ text: "hi" }, 7], IAM, 1_700_000_000_000);
    expect(post.url).toBe(HTTP);
    expect(post.body).toBe('{"channel":"/default/chat","events":["{\\"text\\":\\"hi\\"}","7"]}');
    expect(post.headers).toEqual(httpHeaders(IAM, HTTP, post.body, 1_700_000_000_000));
  });

  test("publishes take one to five events on a concrete channel", () => {
    const endpoint = eventsEndpoint(HTTP);
    expect(codeOf(() => buildPublishRequest(endpoint, "/default/chat", [1, 2, 3, 4, 5, 6], KEY, 0))).toBe(EVENTS_CODES.invalidBatch);
    expect(codeOf(() => buildPublishRequest(endpoint, "/default/chat", [], KEY, 0))).toBe(EVENTS_CODES.invalidBatch);
    expect(codeOf(() => buildPublishRequest(endpoint, "/default/*", [1], KEY, 0))).toBe(EVENTS_CODES.invalidChannel);
    buildPublishRequest(endpoint, "/default/chat", [1, 2, 3, 4, 5], KEY, 0);
  });

  test("responses report each event, and failures carry codes", () => {
    expect(
      parsePublishResponse(
        200,
        '{"successful":[{"identifier":"a","index":0}],"failed":[{"identifier":"b","index":1,"code":400,"message":"too big"}]}',
      ),
    ).toEqual({
      successful: [{ identifier: "a", index: 0 }],
      failed: [{ identifier: "b", index: 1, code: "400", message: "too big" }],
    });
    try {
      parsePublishResponse(401, '{"errors":[{"errorType":"UnauthorizedException","message":"no"}]}');
      throw new Error("expected a throw");
    } catch (error) {
      expect((error as AmplifyError).code).toBe(EVENTS_CODES.unauthorized);
      expect((error as AmplifyError).message).toContain("HTTP 401: UnauthorizedException: no");
    }
    expect(codeOf(() => parsePublishResponse(500, ""))).toBe(EVENTS_CODES.httpError);
    expect(codeOf(() => parsePublishResponse(200, "nope"))).toBe("core/parse-error");
  });

  test("config reads custom.events", () => {
    const events = fromConfig(FIXTURE).events;
    if (!events) throw new Error("fixture has no custom.events section");
    const config = eventsConfigFromOutputs(events);
    expect(config).toEqual({
      url: "https://example00000000000000000.appsync-api.us-east-1.amazonaws.com/event",
      region: "us-east-1",
      apiKey: "da2-exampleexampleexample000",
      defaultAuthMode: "API_KEY",
    });
    expect(new EventsClient(config).endpoint.realtimeUrl).toBe(
      "wss://example00000000000000000.appsync-realtime-api.us-east-1.amazonaws.com/event/realtime",
    );
  });

  test("IAM events outputs carry no api key", () => {
    const events = fromValue({
      version: "1",
      custom: { events: { url: HTTP, aws_region: "us-east-1", default_authorization_type: "AWS_IAM" } },
    }).events;
    if (!events) throw new Error("value has no custom.events section");
    expect(eventsConfigFromOutputs(events)).toEqual({
      url: HTTP,
      region: "us-east-1",
      apiKey: null,
      defaultAuthMode: "AWS_IAM",
    });
  });
});

describe("aws-appsync-event-ws state machine", () => {
  test("opening sends connection_init and the ack timeout is top-level", () => {
    const conn = connection();
    expect(sent(conn.opened())).toEqual([{ type: "connection_init" }]);
    expect(events(conn.received('{"type":"connection_ack","connectionTimeoutMs":120000}', 5))).toEqual([
      { type: "connected", connectionTimeoutMs: 120_000 },
    ]);
    expect(conn.nextDeadline()).toBe(120_005);
    const nested = connection();
    nested.opened();
    expect(events(nested.received('{"type":"connection_ack","payload":{"connectionTimeoutMs":1}}', 0))).toEqual([
      { type: "connected", connectionTimeoutMs: 300_000 },
    ]);
  });

  test("subscribe frames carry channel and authorization", () => {
    const conn = connection();
    conn.opened();
    expect(conn.subscribe("s1", "/default/*", KEY, 0)).toEqual([]);
    expect(sent(conn.received('{"type":"connection_ack","connectionTimeoutMs":300000}', 1))).toEqual([
      { type: "subscribe", id: "s1", channel: "/default/*", authorization: { host: HOST, "x-api-key": "da2-key" } },
    ]);
  });

  test("IAM subscribe and publish sign their bodies", () => {
    const conn = connection();
    ready(conn, 300_000);
    const [sub] = sent(conn.subscribe("s1", "/default/chat", IAM, 1_700_000_000_000));
    expect(sub.authorization).toEqual(headerObject(IAM, HOST, HTTP, '{"channel":"/default/chat"}', 1_700_000_000_000));
    const [publish] = sent(conn.publish("p1", "/default/chat", [{ a: 1 }], IAM, 1_700_000_000_000));
    expect(publish.authorization).toEqual(
      headerObject(IAM, HOST, HTTP, '{"channel":"/default/chat","events":["{\\"a\\":1}"]}', 1_700_000_000_000),
    );
  });

  test("data events are parsed from their JSON string", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("s1", "/default/*", KEY, 0);
    expect(events(conn.received('{"type":"subscribe_success","id":"s1"}', 1))).toEqual([{ type: "subscribed", id: "s1" }]);
    expect(events(conn.received(JSON.stringify({ type: "data", id: "s1", event: '{"text":"hi"}' }), 2))).toEqual([
      { type: "data", id: "s1", event: { text: "hi" } },
    ]);
    expect(events(conn.received(JSON.stringify({ type: "data", id: "s1", event: "not json" }), 3))).toEqual([
      { type: "data", id: "s1", event: "not json" },
    ]);
    expect(conn.received('{"type":"data","id":"other","event":"1"}', 4)).toEqual([]);
  });

  test("publish frames send each event as a string and resolve once", () => {
    const conn = connection();
    ready(conn, 300_000);
    const [frame] = sent(conn.publish("p1", "/default/chat", [{ a: 1 }, "b"], KEY, 0));
    expect(frame).toMatchObject({ type: "publish", channel: "/default/chat", events: ['{"a":1}', '"b"'] });
    expect(events(conn.received('{"type":"publish_success","id":"p1","successful":[{"identifier":"x","index":0}],"failed":[]}', 1))).toEqual([
      { type: "published", id: "p1", result: { successful: [{ identifier: "x", index: 0 }], failed: [] } },
    ]);
    expect(conn.received('{"type":"publish_success","id":"p1"}', 2)).toEqual([]);
    expect(codeOf(() => conn.publish("p2", "/default/chat", [1, 2, 3, 4, 5, 6], KEY, 0))).toBe(EVENTS_CODES.invalidBatch);
  });

  test("ids are validated and unique per connection", () => {
    const conn = connection();
    expect(codeOf(() => conn.subscribe("bad id", "/default/*", KEY, 0))).toBe(EVENTS_CODES.invalidId);
    conn.subscribe("a-b_c+1", "/default/*", KEY, 0);
    expect(codeOf(() => conn.publish("a-b_c+1", "/default/x", [1], KEY, 0))).toBe(EVENTS_CODES.invalidId);
  });

  test("operation errors fail only that operation", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("s1", "/default/*", KEY, 0);
    conn.publish("p1", "/default/x", [1], KEY, 0);
    conn.subscribe("s2", "/default/*", KEY, 0);
    expect(events(conn.received('{"type":"subscribe_error","id":"s1","errors":[{"errorType":"UnauthorizedException","message":"no"}]}', 1))).toMatchObject([
      { type: "failed", id: "s1", error: { code: EVENTS_CODES.unauthorized } },
    ]);
    expect(events(conn.received('{"type":"publish_error","id":"p1","errors":[{"errorType":"BadRequest","message":"m"}]}', 1))).toMatchObject([
      { type: "failed", id: "p1", error: { code: EVENTS_CODES.publishFailed } },
    ]);
    expect(events(conn.received('{"type":"error","id":"s2","errors":[{"errorType":"X","message":"y"}]}', 1))).toMatchObject([
      { type: "failed", id: "s2", error: { code: EVENTS_CODES.subscribeFailed } },
    ]);
    expect(conn.isClosed()).toBe(false);
  });

  test("unsubscribing sends unsubscribe and cancels once", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("s1", "/default/*", KEY, 0);
    const actions = conn.unsubscribe("s1");
    expect(sent(actions)).toEqual([{ id: "s1", type: "unsubscribe" }]);
    expect(events(actions)).toEqual([{ type: "cancelled", id: "s1" }]);
    expect(conn.received('{"type":"unsubscribe_success","id":"s1"}', 2)).toEqual([]);
    expect(conn.unsubscribe("s1")).toEqual([]);
  });

  test("timeouts fail the connection or the operation", () => {
    const connecting = connection();
    connecting.opened();
    connecting.subscribe("s1", "/default/*", KEY, 0);
    const timedOut = connecting.tick(ACK_TIMEOUT_MS);
    expect(closes(timedOut)).toBe(1);
    expect(events(timedOut)[0]).toMatchObject({ type: "failed", error: { code: EVENTS_CODES.timeout } });

    const quiet = connection();
    ready(quiet, 1_000);
    quiet.received('{"type":"ka"}', 600);
    expect(quiet.tick(1_599)).toEqual([]);
    expect(events(quiet.tick(1_600)).at(-1)).toMatchObject({ type: "disconnected", error: { code: EVENTS_CODES.connectionLost } });

    const slow = connection();
    ready(slow, 300_000);
    slow.subscribe("s1", "/default/*", KEY, 10);
    slow.publish("p1", "/default/x", [1], KEY, 10);
    const late = slow.tick(10 + OPERATION_TIMEOUT_MS);
    expect(sent(late)).toEqual([{ id: "s1", type: "unsubscribe" }]);
    expect(events(late).length).toBe(2);
    expect(slow.isClosed()).toBe(false);
  });

  test("connection errors and garbage close the socket", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("s1", "/default/*", KEY, 0);
    const actions = conn.received('{"type":"error","errors":[{"errorType":"UnauthorizedException","message":"no"}]}', 1);
    expect(closes(actions)).toBe(1);
    expect(events(actions)[0]).toMatchObject({ type: "failed", error: { code: EVENTS_CODES.unauthorized } });
    expect(events(connection().received("{", 1)).at(-1)).toMatchObject({ error: { code: "core/parse-error" } });
    expect(events(connection().received('{"type":"connection_error","errors":[{"errorType":"X","message":"y"}]}', 1)).at(-1)).toMatchObject({
      error: { code: EVENTS_CODES.connectionFailed },
    });
  });

  test("a connection_error that carries an id still fails the connection", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("s1", "/default/*", KEY, 0);
    const actions = conn.received('{"type":"connection_error","id":"s1","errors":[{"errorType":"UnauthorizedException","message":"no"}]}', 1);
    expect(closes(actions)).toBe(1);
    expect(events(actions)).toMatchObject([
      { type: "failed", id: "s1", error: { code: EVENTS_CODES.unauthorized } },
      { type: "disconnected", error: { code: EVENTS_CODES.unauthorized } },
    ]);
  });

  test("every operation resolves exactly once across a disconnect", () => {
    const conn = connection();
    const log: Action[] = [...conn.opened()];
    log.push(...conn.subscribe("queued", "/default/*", KEY, 0));
    log.push(...conn.publish("queued-publish", "/default/x", [1], KEY, 0));
    log.push(...conn.received('{"type":"connection_ack","connectionTimeoutMs":300000}', 1));
    log.push(...conn.subscribe("active", "/default/*", KEY, 1));
    log.push(...conn.received('{"type":"subscribe_success","id":"active"}', 2));
    log.push(...conn.publish("done", "/default/x", [1], KEY, 2));
    log.push(...conn.received('{"type":"publish_success","id":"done","successful":[],"failed":[]}', 3));
    log.push(...conn.subscribe("cancelled", "/default/*", KEY, 3), ...conn.unsubscribe("cancelled"));
    log.push(...conn.closed(1006), ...conn.closed(1006), ...conn.close(), ...conn.tick(Number.MAX_SAFE_INTEGER));
    log.push(...conn.received('{"type":"publish_success","id":"queued-publish"}', 4));
    const terminals = new Map<string, number>();
    let disconnects = 0;
    for (const event of events(log)) {
      if (event.type === "published" || event.type === "failed" || event.type === "cancelled") {
        terminals.set(event.id, (terminals.get(event.id) ?? 0) + 1);
      }
      if (event.type === "disconnected") disconnects += 1;
    }
    for (const id of ["queued", "queued-publish", "active", "done", "cancelled"]) expect(terminals.get(id)).toBe(1);
    expect(disconnects).toBe(1);
    expect(codeOf(() => conn.subscribe("again", "/default/*", KEY, 5))).toBe(EVENTS_CODES.connectionClosed);
  });

  test("closing cancels everything once", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("s1", "/default/*", KEY, 0);
    conn.publish("p1", "/default/x", [1], KEY, 0);
    const actions = conn.close();
    expect(closes(actions)).toBe(1);
    expect(events(actions)).toEqual([
      { type: "cancelled", id: "s1" },
      { type: "cancelled", id: "p1" },
      { type: "disconnected", error: null },
    ]);
    expect(conn.close()).toEqual([]);
    expect(conn.closed(1000)).toEqual([]);
  });
});

describe("EventsClient over the global WebSocket", () => {
  beforeEach(installFakeSocket);

  function client(): EventsClient {
    return new EventsClient({ url: HTTP, region: "us-east-1", apiKey: "da2-key", defaultAuthMode: "API_KEY" });
  }

  test("the socket is built from a URL and the two subprotocols only", () => {
    const events = client();
    events.subscribe("/default/*", events.apiKey() as Authorization, { next: () => {} });
    expect(lastSocket().args).toEqual([REALTIME, ["aws-appsync-event-ws", API_KEY_SUBPROTOCOL]]);
    events.close();
  });

  test("a channel streams parsed events until unsubscribed", () => {
    const events = client();
    const seen: unknown[] = [];
    const subscription = events.subscribe("/default/*", KEY, { next: (event) => seen.push(event) });
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack", connectionTimeoutMs: 300000 });
    expect(socket.frames()[1]).toMatchObject({ type: "subscribe", id: subscription.id, channel: "/default/*" });
    socket.message({ type: "subscribe_success", id: subscription.id });
    socket.message({ type: "data", id: subscription.id, event: '{"n":1}' });
    subscription.unsubscribe();
    socket.message({ type: "data", id: subscription.id, event: '{"n":2}' });
    expect(seen).toEqual([{ n: 1 }]);
    expect(socket.frames().at(-1)).toEqual({ id: subscription.id, type: "unsubscribe" });
    expect(socket.closedWith).toEqual({ code: 1000, reason: "closed" });
  });

  test("a realtime publish resolves with the per-event result", async () => {
    const events = client();
    const result = events.publishRealtime("/default/chat", [{ a: 1 }], KEY);
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    const frame = socket.frames()[1] as { id: string; events: string[] };
    expect(frame.events).toEqual(['{"a":1}']);
    socket.message({ type: "publish_success", id: frame.id, successful: [{ identifier: "i", index: 0 }], failed: [] });
    expect(await result).toEqual({ successful: [{ identifier: "i", index: 0 }], failed: [] });
  });

  test("a dropped socket settles every subscription and publish once", async () => {
    const events = client();
    const errors: string[] = [];
    events.subscribe("/default/*", KEY, { next: () => {}, error: (error) => errors.push(error.code) });
    const publish = events.publishRealtime("/default/chat", [1], KEY);
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    socket.drop(1006);
    socket.drop(1006);
    expect(errors).toEqual([EVENTS_CODES.connectionLost]);
    await expect(publish).rejects.toMatchObject({ code: EVENTS_CODES.connectionLost });
  });

  test("ready runs once, when the server acknowledges the subscription", () => {
    const events = client();
    const log: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: (event) => log.push(`next ${JSON.stringify(event)}`),
      ready: () => log.push("ready"),
    });
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    expect(log).toEqual([]);
    socket.message({ type: "subscribe_success", id: subscription.id });
    socket.message({ type: "subscribe_success", id: subscription.id });
    socket.message({ type: "data", id: subscription.id, event: '{"n":1}' });
    expect(log).toEqual(["ready", 'next {"n":1}']);
    events.close();
  });

  test("ready is skipped for a subscription that failed before its acknowledgement", () => {
    const events = client();
    const log: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      ready: () => log.push("ready"),
      error: (error) => log.push(`error ${error.code}`),
    });
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    socket.message({ type: "subscribe_error", id: subscription.id, errors: [{ errorType: "X", message: "no" }] });
    socket.message({ type: "subscribe_success", id: subscription.id });
    expect(log).toEqual([`error ${EVENTS_CODES.subscribeFailed}`]);
    events.close();
  });

  test("an error handler can subscribe again after the socket drops", () => {
    const events = client();
    const seen: unknown[] = [];
    let retried = false;
    events.subscribe("/default/*", KEY, {
      next: () => {},
      error: () => {
        if (retried) return;
        retried = true;
        events.subscribe("/default/*", KEY, { next: (event) => seen.push(event) });
      },
    });
    const first = lastSocket();
    first.open();
    first.message({ type: "connection_ack" });
    first.drop(1006);
    expect(FakeSocket.instances.length).toBe(2);
    const second = lastSocket();
    second.open();
    second.message({ type: "connection_ack" });
    const id = (second.frames()[1] as { id: string }).id;
    second.message({ type: "subscribe_success", id });
    second.message({ type: "data", id, event: '{"n":1}' });
    first.drop(1006);
    expect(seen).toEqual([{ n: 1 }]);
    events.close();
  });

  test("an error handler that unsubscribes another channel silences that one's error", () => {
    const events = client();
    const errors: string[] = [];
    let other: EventsSubscription | undefined;
    events.subscribe("/default/a", KEY, {
      next: () => {},
      error: (error) => {
        errors.push(`a ${error.code}`);
        other?.unsubscribe();
      },
    });
    other = events.subscribe("/default/b", KEY, {
      next: () => {},
      error: (error) => errors.push(`b ${error.code}`),
    });
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    socket.drop(1006);
    expect(errors).toEqual([`a ${EVENTS_CODES.connectionLost}`]);
    events.close();
  });

  test("an error handler can publish on the replacement socket", async () => {
    const events = client();
    const publishes: Promise<unknown>[] = [];
    events.subscribe("/default/*", KEY, {
      next: () => {},
      error: () => publishes.push(events.publishRealtime("/default/chat", [1], KEY)),
    });
    const first = lastSocket();
    first.open();
    first.message({ type: "connection_ack" });
    first.drop(1006);
    const second = lastSocket();
    second.open();
    second.message({ type: "connection_ack" });
    const id = (second.frames()[1] as { id: string }).id;
    second.message({ type: "publish_success", id, successful: [{ identifier: "i", index: 0 }], failed: [] });
    expect(await publishes[0]).toEqual({ successful: [{ identifier: "i", index: 0 }], failed: [] });
    events.close();
  });

  test("closing rejects pending publishes and silences subscriptions", async () => {
    const events = client();
    const errors: string[] = [];
    events.subscribe("/default/*", KEY, { next: () => {}, error: (error) => errors.push(error.code) });
    const publish = events.publishRealtime("/default/chat", [1], KEY);
    events.close();
    await expect(publish).rejects.toMatchObject({ code: EVENTS_CODES.connectionClosed });
    expect(errors).toEqual([]);
  });

  test("events JSON cannot encode reject before any socket opens", async () => {
    const events = client();
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    for (const bad of [undefined, () => 1, 10n, cyclic]) {
      await expect(events.publish("/default/chat", [bad], KEY)).rejects.toMatchObject({
        code: EVENTS_CODES.invalidBatch,
      });
      await expect(events.publishRealtime("/default/chat", [bad], KEY)).rejects.toMatchObject({
        code: EVENTS_CODES.invalidBatch,
      });
    }
    expect(() => lastSocket()).toThrow();
  });

  test("invalid input rejects before any socket opens", async () => {
    const events = client();
    await expect(events.publishRealtime("/default/chat", [1, 2, 3, 4, 5, 6], KEY)).rejects.toMatchObject({
      code: EVENTS_CODES.invalidBatch,
    });
    expect(codeOf(() => events.subscribe("/-edge-dash", KEY, { next: () => {} }))).toBe(EVENTS_CODES.invalidChannel);
    expect(() => lastSocket()).toThrow();
  });
});
