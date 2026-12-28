import "./node-crypto";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { fromConfig, fromValue } from "../../core/config";
import { AmplifyError, CORE_CODES } from "../../core/error";
import {
  ACK_TIMEOUT_MS,
  type Action,
  type Authorization,
  EVENTS_CODES,
  EventsClient,
  EventsConnection,
  type EventsClientOptions,
  type EventsEvent,
  type EventsSubscription,
  OPERATION_TIMEOUT_MS,
  RECONNECT_DEFAULTS,
  backoffMs,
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

describe("reconnecting", () => {
  beforeEach(installFakeSocket);
  const opened: EventsClient[] = [];
  afterEach(() => {
    for (const events of opened.splice(0)) events.close();
  });

  const policy = { baseDelayMs: 1, maxDelayMs: 5 };
  const ACK = { type: "connection_ack", connectionTimeoutMs: 300_000 };
  const quiet = () => new Promise((resolve) => setTimeout(resolve, 30));

  async function until(condition: () => boolean): Promise<void> {
    const deadline = Date.now() + 1_000;
    while (!condition()) {
      if (Date.now() > deadline) throw new Error("condition not met within 1 s");
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
  }

  function clientWith(options: EventsClientOptions): EventsClient {
    const events = new EventsClient(
      { url: HTTP, region: "us-east-1", apiKey: "da2-key", defaultAuthMode: "API_KEY" },
      options,
    );
    opened.push(events);
    return events;
  }

  function acknowledge(socket: FakeSocket, id: string): void {
    socket.open();
    socket.message(ACK);
    socket.message({ type: "subscribe_success", id });
  }

  test("a dropped socket reconnects and subscribes again with the same id", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    const seen: unknown[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: (event) => seen.push(event),
      ready: () => log.push("ready"),
      reconnecting: () => log.push("reconnecting"),
      error: (error) => log.push(`error ${error.code}`),
    });
    const first = lastSocket();
    acknowledge(first, subscription.id);
    first.drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    const second = lastSocket();
    second.open();
    second.message(ACK);
    expect(second.frames()[1]).toMatchObject({ type: "subscribe", id: subscription.id, channel: "/default/*" });
    second.message({ type: "subscribe_success", id: subscription.id });
    second.message({ type: "data", id: subscription.id, event: '{"n":1}' });
    expect(log).toEqual(["ready", "reconnecting", "ready"]);
    expect(seen).toEqual([{ n: 1 }]);
  });

  test("a subscription dropped before its acknowledgement fails at once", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    events.subscribe("/default/*", KEY, {
      next: () => {},
      reconnecting: () => log.push("reconnecting"),
      error: (error) => log.push(error.code),
    });
    const socket = lastSocket();
    socket.open();
    socket.drop(1006);
    await quiet();
    expect(log).toEqual([EVENTS_CODES.connectionLost]);
    expect(FakeSocket.instances.length).toBe(1);
  });

  test("when every attempt fails, error runs once with the loss", async () => {
    const events = clientWith({ reconnect: { ...policy, attempts: 2 } });
    const log: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      reconnecting: (error) => log.push(`reconnecting ${error.code}`),
      error: (error) => log.push(`error ${error.code}`),
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    lastSocket().open();
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 3);
    lastSocket().open();
    lastSocket().drop(1006);
    await quiet();
    expect(FakeSocket.instances.length).toBe(3);
    expect(log).toEqual([
      `reconnecting ${EVENTS_CODES.connectionLost}`,
      `reconnecting ${EVENTS_CODES.connectionLost}`,
      `error ${EVENTS_CODES.connectionLost}`,
    ]);
  });

  test("an error handler can subscribe again once retries run out, and that subscription reconnects too", async () => {
    const events = clientWith({ reconnect: { ...policy, attempts: 1 } });
    const seen: unknown[] = [];
    const resubscribed: EventsSubscription[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      error: () => {
        resubscribed.push(events.subscribe("/default/*", KEY, { next: (event) => seen.push(event) }));
      },
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    lastSocket().open();
    lastSocket().drop(1006);
    expect(FakeSocket.instances.length).toBe(3);
    const [again] = resubscribed;
    if (!again) throw new Error("the error handler did not subscribe");
    const third = lastSocket();
    acknowledge(third, again.id);
    third.message({ type: "data", id: again.id, event: '{"n":1}' });
    expect(seen).toEqual([{ n: 1 }]);
    third.drop(1006);
    await until(() => FakeSocket.instances.length === 4);
    lastSocket().open();
    lastSocket().message(ACK);
    expect(lastSocket().frames()[1]).toMatchObject({ type: "subscribe", id: again.id });
  });

  test("unsubscribe while waiting opens no socket and calls no handler", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      ready: () => log.push("ready"),
      reconnecting: () => log.push("reconnecting"),
      error: () => log.push("error"),
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    subscription.unsubscribe();
    await quiet();
    expect(FakeSocket.instances.length).toBe(1);
    expect(log).toEqual(["ready", "reconnecting"]);
  });

  test("close while waiting opens no socket and calls no handler", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      ready: () => log.push("ready"),
      reconnecting: () => log.push("reconnecting"),
      error: () => log.push("error"),
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    events.close();
    await quiet();
    expect(FakeSocket.instances.length).toBe(1);
    expect(log).toEqual(["ready", "reconnecting"]);
  });

  test("unsubscribing inside reconnecting cancels the attempt", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    let subscription: EventsSubscription | undefined;
    subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      ready: () => log.push("ready"),
      reconnecting: () => {
        log.push("reconnecting");
        subscription?.unsubscribe();
      },
      error: () => log.push("error"),
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await quiet();
    expect(FakeSocket.instances.length).toBe(1);
    expect(log).toEqual(["ready", "reconnecting"]);
  });

  test("refreshAuth supplies the key for the reconnect's handshake and subscribe frame", async () => {
    const fresh: Authorization = { mode: "API_KEY", apiKey: "da2-fresh" };
    const events = clientWith({ reconnect: policy });
    const subscription = events.subscribe("/default/*", KEY, { next: () => {} }, { refreshAuth: async () => fresh });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    const second = lastSocket();
    expect(second.args).toEqual([REALTIME, connectRequest(eventsEndpoint(HTTP), fresh, 0).protocols]);
    second.open();
    second.message(ACK);
    expect(second.frames()[1]).toMatchObject({
      type: "subscribe",
      id: subscription.id,
      authorization: { host: HOST, "x-api-key": "da2-fresh" },
    });
  });

  test("a transient refreshAuth failure counts as one more attempt", async () => {
    let calls = 0;
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    const subscription = events.subscribe(
      "/default/*",
      KEY,
      {
        next: () => {},
        reconnecting: () => log.push("reconnecting"),
        error: (error) => log.push(error.code),
      },
      {
        refreshAuth: async () => {
          calls += 1;
          if (calls === 1) throw new AmplifyError(CORE_CODES.network, "offline");
          return KEY;
        },
      },
    );
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    expect(calls).toBe(2);
    expect(log).toEqual(["reconnecting", "reconnecting"]);
  });

  test("a refreshAuth rejection that is not transient ends the subscription", async () => {
    const events = clientWith({ reconnect: policy });
    const errors: string[] = [];
    const subscription = events.subscribe(
      "/default/*",
      KEY,
      { next: () => {}, error: (error) => errors.push(error.code) },
      {
        refreshAuth: async () => {
          throw new AmplifyError("auth/not-authorized", "signed out");
        },
      },
    );
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await quiet();
    expect(errors).toEqual(["auth/not-authorized"]);
    expect(FakeSocket.instances.length).toBe(1);
  });

  test("reconnect: false sends every loss to error at once", async () => {
    const events = clientWith({ reconnect: false });
    const log: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      reconnecting: () => log.push("reconnecting"),
      error: (error) => log.push(error.code),
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await quiet();
    expect(log).toEqual([EVENTS_CODES.connectionLost]);
    expect(FakeSocket.instances.length).toBe(1);
  });

  test("a server error frame on the new socket is final", async () => {
    const events = clientWith({ reconnect: policy });
    const errors: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      error: (error) => errors.push(error.code),
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    const second = lastSocket();
    second.open();
    second.message(ACK);
    second.message({ type: "connection_error", errors: [{ errorType: "UnauthorizedException", message: "no" }] });
    await quiet();
    expect(errors).toEqual([EVENTS_CODES.unauthorized]);
    expect(FakeSocket.instances.length).toBe(2);
  });

  test("a publish in flight when the socket drops rejects and is not sent again", async () => {
    const events = clientWith({ reconnect: policy });
    const subscription = events.subscribe("/default/*", KEY, { next: () => {} });
    acknowledge(lastSocket(), subscription.id);
    const publish = events.publishRealtime("/default/chat", [1], KEY);
    lastSocket().drop(1006);
    await expect(publish).rejects.toMatchObject({ code: EVENTS_CODES.connectionLost });
    await until(() => FakeSocket.instances.length === 2);
    const second = lastSocket();
    second.open();
    second.message(ACK);
    expect(second.frames().map((frame) => frame.type)).toEqual(["connection_init", "subscribe"]);
  });

  test("subscriptions that lost the same socket share one new socket", async () => {
    const events = clientWith({ reconnect: policy });
    const a = events.subscribe("/default/a", KEY, { next: () => {} });
    const b = events.subscribe("/default/b", KEY, { next: () => {} });
    const first = lastSocket();
    acknowledge(first, a.id);
    first.message({ type: "subscribe_success", id: b.id });
    first.drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    await quiet();
    expect(FakeSocket.instances.length).toBe(2);
    const second = lastSocket();
    second.open();
    second.message(ACK);
    expect(second.frames().map((frame) => frame.type)).toEqual(["connection_init", "subscribe", "subscribe"]);
  });

  test("backoffMs doubles from the base, caps at the maximum and jitters over the upper half", () => {
    for (const [attempt, low, high] of [
      [1, 500, 1_000],
      [2, 1_000, 2_000],
      [3, 2_000, 4_000],
      [6, 15_000, 30_000],
      [20, 15_000, 30_000],
    ] as const) {
      expect(backoffMs(attempt, RECONNECT_DEFAULTS, 0)).toBe(low);
      expect(backoffMs(attempt, RECONNECT_DEFAULTS, 1)).toBe(high);
    }
  });

  test("a subscription that stayed up less than maxDelayMs keeps counting attempts", async () => {
    const events = clientWith({ reconnect: { attempts: 1, baseDelayMs: 1, maxDelayMs: 60_000 } });
    const errors: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      error: (error) => errors.push(error.code),
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await quiet();
    expect(FakeSocket.instances.length).toBe(2);
    expect(errors).toEqual([EVENTS_CODES.connectionLost]);
  });

  test("close inside reconnecting stops the other subscriptions that lost the same socket", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    const a = events.subscribe("/default/a", KEY, {
      next: () => {},
      reconnecting: () => {
        log.push("a reconnecting");
        events.close();
      },
    });
    const b = events.subscribe("/default/b", KEY, {
      next: () => {},
      reconnecting: () => log.push("b reconnecting"),
      error: () => log.push("b error"),
    });
    const first = lastSocket();
    acknowledge(first, a.id);
    first.message({ type: "subscribe_success", id: b.id });
    first.drop(1006);
    await quiet();
    expect(log).toEqual(["a reconnecting"]);
    expect(FakeSocket.instances.length).toBe(1);
  });

  test("close inside error stops the other subscriptions that lost the same socket", async () => {
    const events = clientWith({ reconnect: false });
    const log: string[] = [];
    const a = events.subscribe("/default/a", KEY, {
      next: () => {},
      error: () => {
        log.push("a error");
        events.close();
      },
    });
    const b = events.subscribe("/default/b", KEY, {
      next: () => {},
      error: (error) => log.push(`b error ${error.code}`),
    });
    const first = lastSocket();
    acknowledge(first, a.id);
    first.message({ type: "subscribe_success", id: b.id });
    first.drop(1006);
    await quiet();
    expect(log).toEqual(["a error"]);
    expect(FakeSocket.instances.length).toBe(1);
  });

  test("subscribing and closing inside reconnecting opens no further socket for the others", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    const a = events.subscribe("/default/a", KEY, {
      next: () => {},
      reconnecting: () => {
        events.subscribe("/default/c", KEY, {
          next: () => log.push("c next"),
          reconnecting: () => log.push("c reconnecting"),
          error: () => log.push("c error"),
        });
        events.close();
      },
    });
    const b = events.subscribe("/default/b", KEY, {
      next: () => {},
      reconnecting: () => log.push("b reconnecting"),
      error: () => log.push("b error"),
    });
    const first = lastSocket();
    acknowledge(first, a.id);
    first.message({ type: "subscribe_success", id: b.id });
    first.drop(1006);
    await quiet();
    expect(log).toEqual([]);
    expect(FakeSocket.instances.length).toBe(2);
  });

  test("a subscription that stayed up for maxDelayMs gets its attempts back", async () => {
    const events = clientWith({ reconnect: { ...policy, attempts: 1 } });
    const errors: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      error: (error) => errors.push(error.code),
    });
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    acknowledge(lastSocket(), subscription.id);
    await new Promise((resolve) => setTimeout(resolve, 10));
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 3);
    expect(errors).toEqual([]);
  });

  test("a connection that goes silent past its keep-alive window reconnects", async () => {
    const events = clientWith({ reconnect: { ...policy, attempts: 1 } });
    const log: string[] = [];
    const subscription = events.subscribe("/default/*", KEY, {
      next: () => {},
      reconnecting: (error) => log.push(error.code),
    });
    const first = lastSocket();
    first.open();
    first.message({ type: "connection_ack", connectionTimeoutMs: 20 });
    first.message({ type: "subscribe_success", id: subscription.id });
    await until(() => FakeSocket.instances.length === 2);
    expect(log).toEqual([EVENTS_CODES.connectionLost]);
  });

  test("close while refreshAuth is pending opens no socket and calls no handler", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    let asked = 0;
    let finish: (auth: Authorization) => void = () => {};
    const subscription = events.subscribe(
      "/default/*",
      KEY,
      {
        next: () => {},
        ready: () => log.push("ready"),
        reconnecting: () => log.push("reconnecting"),
        error: () => log.push("error"),
      },
      {
        refreshAuth: () => {
          asked += 1;
          return new Promise<Authorization>((resolve) => {
            finish = resolve;
          });
        },
      },
    );
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => asked === 1);
    events.close();
    finish(KEY);
    await quiet();
    expect(FakeSocket.instances.length).toBe(1);
    expect(log).toEqual(["ready", "reconnecting"]);
  });

  test("unsubscribe while refreshAuth is pending opens no socket and calls no handler", async () => {
    const events = clientWith({ reconnect: policy });
    const log: string[] = [];
    let asked = 0;
    let finish: (auth: Authorization) => void = () => {};
    const subscription = events.subscribe(
      "/default/*",
      KEY,
      {
        next: () => {},
        ready: () => log.push("ready"),
        reconnecting: () => log.push("reconnecting"),
        error: () => log.push("error"),
      },
      {
        refreshAuth: () => {
          asked += 1;
          return new Promise<Authorization>((resolve) => {
            finish = resolve;
          });
        },
      },
    );
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await until(() => asked === 1);
    subscription.unsubscribe();
    finish(KEY);
    await quiet();
    expect(FakeSocket.instances.length).toBe(1);
    expect(log).toEqual(["ready", "reconnecting"]);
  });

  test("a refreshAuth that throws synchronously with a non-transient error ends the subscription once", async () => {
    const events = clientWith({ reconnect: policy });
    const errors: string[] = [];
    const subscription = events.subscribe(
      "/default/*",
      KEY,
      { next: () => {}, error: (error) => errors.push(error.code) },
      {
        refreshAuth: () => {
          throw new AmplifyError("auth/not-authorized", "signed out");
        },
      },
    );
    acknowledge(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    await quiet();
    expect(errors).toEqual(["auth/not-authorized"]);
    expect(FakeSocket.instances.length).toBe(1);
  });

  test("subscribing a second channel inside reconnecting puts both on one new socket", async () => {
    const events = clientWith({ reconnect: policy });
    let late: EventsSubscription | undefined;
    const a = events.subscribe("/default/a", KEY, {
      next: () => {},
      reconnecting: () => {
        late = events.subscribe("/default/b", KEY, { next: () => {} });
      },
    });
    acknowledge(lastSocket(), a.id);
    lastSocket().drop(1006);
    await until(() => FakeSocket.instances.length === 2);
    const second = lastSocket();
    second.open();
    second.message(ACK);
    await until(() => second.frames().filter((frame) => frame.type === "subscribe").length === 2);
    if (!late) throw new Error("the reconnecting handler did not subscribe");
    expect(second.frames().filter((frame) => frame.type === "subscribe").map((frame) => frame.id).sort()).toEqual(
      [a.id, late.id].sort(),
    );
    expect(FakeSocket.instances.length).toBe(2);
  });
});

describe("EventsClient auth, deadline and retry", () => {
  beforeEach(installFakeSocket);

  const config = { url: HTTP, region: "us-east-1", apiKey: "da2-key", defaultAuthMode: "AMAZON_COGNITO_USER_POOLS" as const };
  const reply = (status: number, text: string) => ({ status, ok: status < 300, headers: [], text });
  const provider = (tokens: string[]) => ({
    providerSession: async () => ({
      accessToken: tokens.shift() ?? null,
      idToken: null,
      credentials: null,
      identityId: null,
      groups: [],
      credentialsError: null,
    }),
  });

  test("publish takes its header from the default mode and retries a throttle", async () => {
    const seen: string[] = [];
    const replies = [reply(429, "{}"), reply(200, '{"successful":[],"failed":[]}')];
    const events = new EventsClient(config, {
      auth: provider(["jwt-1"]),
      retry: { maxAttempts: 2, baseDelayMs: 0, maxDelayMs: 0 },
      send: async (request) => {
        seen.push(request.headers.find(([name]) => name === "authorization")?.[1] ?? "");
        return replies.shift()!;
      },
    });
    expect(await events.publishWithAuth("/default/chat", [1])).toEqual({ successful: [], failed: [] });
    expect(seen).toEqual(["jwt-1", "jwt-1"]);
    await expect(events.publishWithAuth("/default/chat", [1])).rejects.toMatchObject({
      code: EVENTS_CODES.missingCredentials,
    });
  });

  test("a publish that is never answered times out", async () => {
    const events = new EventsClient(config, { requestTimeoutMs: 10, send: () => new Promise(() => {}) });
    await expect(events.publish("/default/chat", [1], KEY)).rejects.toMatchObject({ code: CORE_CODES.timeout });
  });

  test("a reconnect asks the auth provider for a fresh token", async () => {
    const events = new EventsClient(config, {
      auth: provider(["jwt-2"]),
      reconnect: { baseDelayMs: 1, maxDelayMs: 10_000 },
    });
    const subscription = events.subscribe(
      "/default/*",
      { mode: "AMAZON_COGNITO_USER_POOLS", token: "jwt-1" },
      { next: () => {} },
    );
    const first = lastSocket();
    first.open();
    first.message({ type: "connection_ack" });
    first.message({ type: "subscribe_success", id: subscription.id });
    first.drop(1006);
    await new Promise((resolve) => setTimeout(resolve, 20));
    const second = lastSocket();
    expect(second).not.toBe(first);
    second.open();
    second.message({ type: "connection_ack" });
    const frame = second.frames()[1] as { authorization: { Authorization: string } };
    expect(frame.authorization.Authorization).toBe("jwt-2");
    events.close();
  });
});
