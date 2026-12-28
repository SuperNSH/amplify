import "./node-crypto";
import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, test } from "bun:test";
import { fromConfig } from "../../core/config";
import type { AmplifyError } from "../../core/error";
import {
  ACK_TIMEOUT_MS,
  type Action,
  type Authorization,
  DATA_CODES,
  DataClient,
  type DataSubscription,
  DEFAULT_CONNECTION_TIMEOUT_MS,
  type RealtimeEvent,
  RealtimeConnection,
  START_ACK_TIMEOUT_MS,
  buildRequest,
  connectRequest,
  dataConfigFromOutputs,
  headerObject,
  httpHeaders,
  parseAuthMode,
  parseResponse,
  realtimeEndpoint,
  requestBody,
} from "../index";
import { FakeSocket, installFakeSocket, lastSocket } from "./fake-socket";

const FIXTURE = readFileSync(new URL("../../../fixtures/amplify_outputs.json", import.meta.url), "utf8");
const GRAPHQL = "https://abc.appsync-api.us-east-1.amazonaws.com/graphql";
const HOST = "abc.appsync-api.us-east-1.amazonaws.com";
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
const REQUEST = { query: "subscription S { onCreate { id } }" };
// Shared with the Rust crate's tests: both packages must build byte-identical handshakes.
const API_KEY_SUBPROTOCOL =
  "header-eyJob3N0IjoiYWJjLmFwcHN5bmMtYXBpLnVzLWVhc3QtMS5hbWF6b25hd3MuY29tIiwieC1hcGkta2V5IjoiZGEyLWtleSJ9";
const IAM_CONNECT_SUBPROTOCOL =
  "header-eyJBdXRob3JpemF0aW9uIjoiQVdTNC1ITUFDLVNIQTI1NiBDcmVkZW50aWFsPUFLSURFWEFNUExFLzIwMjMxMTE0L3VzLWVhc3QtMS9hcHBzeW5jL2F3czRfcmVxdWVzdCwgU2lnbmVkSGVhZGVycz1hY2NlcHQ7Y29udGVudC1lbmNvZGluZztjb250ZW50LXR5cGU7aG9zdDt4LWFtei1kYXRlO3gtYW16LXNlY3VyaXR5LXRva2VuLCBTaWduYXR1cmU9ZTA3ZTliNDkzZDRlYjg4NTgwMmI4ZWQ5MDFhMWUzN2E0YzBiNDEyNGU1OWU3MGFmYTM5ZWNkZGU4ZDVmY2E4OCIsIlgtQW16LVNlY3VyaXR5LVRva2VuIjoic2Vzc2lvbi10b2tlbi1leGFtcGxlIiwiYWNjZXB0IjoiYXBwbGljYXRpb24vanNvbiwgdGV4dC9qYXZhc2NyaXB0IiwiY29udGVudC1lbmNvZGluZyI6ImFtei0xLjAiLCJjb250ZW50LXR5cGUiOiJhcHBsaWNhdGlvbi9qc29uOyBjaGFyc2V0PVVURi04IiwiaG9zdCI6ImFiYy5hcHBzeW5jLWFwaS51cy1lYXN0LTEuYW1hem9uYXdzLmNvbSIsIngtYW16LWRhdGUiOiIyMDIzMTExNFQyMjEzMjBaIn0";
const JWT_QUERY_HEADER =
  "eyJBdXRob3JpemF0aW9uIjoiand0IiwiaG9zdCI6ImFiYy5hcHBzeW5jLWFwaS51cy1lYXN0LTEuYW1hem9uYXdzLmNvbSJ9";

const headerMap = (...args: Parameters<typeof httpHeaders>) => Object.fromEntries(httpHeaders(...args));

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
const events = (actions: Action[]): RealtimeEvent[] =>
  actions.flatMap((action) => (action.kind === "emit" ? [action.event] : []));
const closes = (actions: Action[]) => actions.filter((action) => action.kind === "close").length;

function connection(): RealtimeConnection {
  return new RealtimeConnection(realtimeEndpoint(GRAPHQL), 0);
}

function ready(conn: RealtimeConnection, timeoutMs: number): void {
  conn.opened();
  conn.received(JSON.stringify({ type: "connection_ack", payload: { connectionTimeoutMs: timeoutMs } }), 0);
}

describe("auth", () => {
  test("modes round-trip their Amplify names", () => {
    for (const name of ["API_KEY", "AMAZON_COGNITO_USER_POOLS", "AWS_IAM", "AWS_LAMBDA", "OPENID_CONNECT"]) {
      expect(parseAuthMode(name)).toBe(name);
    }
    expect(codeOf(() => parseAuthMode("NONE"))).toBe(DATA_CODES.invalidAuthMode);
  });

  test("api keys go in x-api-key and tokens go raw in authorization", () => {
    expect(headerMap(KEY, GRAPHQL, "{}", 0)["x-api-key"]).toBe("da2-key");
    for (const mode of ["AMAZON_COGNITO_USER_POOLS", "OPENID_CONNECT", "AWS_LAMBDA"] as const) {
      const headers = headerMap({ mode, token: "jwt" }, GRAPHQL, "{}", 0);
      expect(headers.authorization).toBe("jwt");
      expect(headers["x-api-key"]).toBeUndefined();
    }
  });

  test("IAM signs for appsync and sends the session token", () => {
    const headers = headerMap(IAM, GRAPHQL, '{"query":"q"}', 1_700_000_000_000);
    expect(headers.authorization.startsWith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")).toBe(true);
    expect(headers.authorization).toContain("/us-east-1/appsync/aws4_request");
    expect(headers["x-amz-security-token"]).toBe("session-token-example");
    expect(headers["x-amz-date"]).toBeDefined();
  });

  test("http headers never carry forbidden browser headers", () => {
    for (const auth of [KEY, { mode: "AWS_LAMBDA", token: "t" } as Authorization, IAM]) {
      const names = httpHeaders(auth, GRAPHQL, "{}", 0).map(([name]) => name.toLowerCase());
      expect(names).not.toContain("host");
      expect(names).not.toContain("content-length");
    }
  });

  test("empty credentials fail with a code that names no secret", () => {
    expect(codeOf(() => httpHeaders({ mode: "API_KEY", apiKey: "" }, GRAPHQL, "{}", 0))).toBe(
      DATA_CODES.missingCredentials,
    );
    const noSecret: Authorization = {
      mode: "AWS_IAM",
      region: "us-east-1",
      credentials: { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "", sessionToken: null, expirationUnixMs: null },
    };
    try {
      headerObject(noSecret, HOST, GRAPHQL, "{}", 0);
      throw new Error("expected a throw");
    } catch (error) {
      expect((error as AmplifyError).code).toBe(DATA_CODES.missingCredentials);
      expect((error as AmplifyError).message).not.toContain("AKIDEXAMPLE");
    }
  });

  test("header objects follow the AppSync Real-Time shapes", () => {
    expect(headerObject(KEY, HOST, GRAPHQL, "{}", 0)).toEqual({ host: HOST, "x-api-key": "da2-key" });
    expect(headerObject({ mode: "AMAZON_COGNITO_USER_POOLS", token: "jwt" }, HOST, GRAPHQL, "{}", 0)).toEqual({
      Authorization: "jwt",
      host: HOST,
    });
    const iam = headerObject(IAM, HOST, `${GRAPHQL}/connect`, "{}", 0);
    expect(iam.accept).toBe("application/json, text/javascript");
    expect(iam["content-encoding"]).toBe("amz-1.0");
    expect(iam["content-type"]).toBe("application/json; charset=UTF-8");
    expect(iam.host).toBe(HOST);
    expect(iam["X-Amz-Security-Token"]).toBe("session-token-example");
    expect(iam.Authorization).toContain("/appsync/aws4_request");
  });
});

describe("endpoint", () => {
  test("AppSync hosts map to the realtime host", () => {
    const endpoint = realtimeEndpoint(GRAPHQL);
    expect(endpoint.realtimeUrl).toBe("wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/graphql");
    expect(endpoint.host).toBe(HOST);
  });

  test("China partition hosts map to the realtime host", () => {
    expect(realtimeEndpoint("https://abc.appsync-api.cn-north-1.amazonaws.com.cn/graphql").realtimeUrl).toBe(
      "wss://abc.appsync-realtime-api.cn-north-1.amazonaws.com.cn/graphql",
    );
  });

  test("custom domains use the realtime path", () => {
    expect(realtimeEndpoint("https://api.example.test/graphql").realtimeUrl).toBe(
      "wss://api.example.test/graphql/realtime",
    );
    const local = realtimeEndpoint("http://127.0.0.1:20002/graphql");
    expect(local.realtimeUrl).toBe("ws://127.0.0.1:20002/graphql/realtime");
    expect(local.host).toBe("127.0.0.1:20002");
    for (const bad of ["wss://abc/graphql", "not a url"]) {
      expect(codeOf(() => realtimeEndpoint(bad))).toBe(DATA_CODES.invalidEndpoint);
    }
  });

  test("subprotocol auth is graphql-ws then a base64url header", () => {
    const request = connectRequest(realtimeEndpoint(GRAPHQL), KEY, "subprotocol", 0);
    expect(request).toEqual({
      url: "wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/graphql",
      protocols: ["graphql-ws", API_KEY_SUBPROTOCOL],
    });
  });

  test("query auth is standard base64 with an empty payload", () => {
    const request = connectRequest(realtimeEndpoint(GRAPHQL), { mode: "AMAZON_COGNITO_USER_POOLS", token: "jwt" }, "query", 0);
    expect(request.protocols).toEqual(["graphql-ws"]);
    expect(request.url).toBe(
      `wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/graphql?header=${JWT_QUERY_HEADER}&payload=e30=`,
    );
  });

  test("IAM handshakes sign an empty object to /graphql/connect", () => {
    const request = connectRequest(realtimeEndpoint(GRAPHQL), IAM, "subprotocol", 1_700_000_000_000);
    const encoded = request.protocols[1].slice("header-".length);
    expect(encoded).not.toMatch(/[=+/]/);
    const decoded = JSON.parse(atob(encoded.replace(/-/g, "+").replace(/_/g, "/")));
    expect(decoded).toEqual(headerObject(IAM, HOST, `${GRAPHQL}/connect`, "{}", 1_700_000_000_000));
    expect(request.protocols[1]).toBe(IAM_CONNECT_SUBPROTOCOL);
  });
});

describe("graphql over https", () => {
  test("the body carries query, variables and operation name", () => {
    expect(JSON.parse(requestBody({ query: "q", variables: { id: "1" } }))).toEqual({ query: "q", variables: { id: "1" } });
    expect(requestBody({ query: "q", operationName: "Q" })).toBe('{"operationName":"Q","query":"q","variables":{}}');
  });

  test("requests are JSON posts that IAM signs over the exact body", () => {
    const post = buildRequest(GRAPHQL, IAM, { query: "{ a }" }, 1_700_000_000_000);
    expect(post.method).toBe("POST");
    expect(post.url).toBe(GRAPHQL);
    expect(post.headers).toEqual(httpHeaders(IAM, GRAPHQL, post.body, 1_700_000_000_000));
  });

  test("data resolves with partial errors kept", () => {
    expect(parseResponse(200, '{"data":{"a":1}}')).toEqual({ data: { a: 1 }, errors: [] });
    const partial = parseResponse(200, '{"data":{"a":null},"errors":[{"message":"m","errorType":"T"}]}');
    expect(partial.errors[0].errorType).toBe("T");
  });

  test("failures carry codes", () => {
    expect(codeOf(() => parseResponse(200, '{"data":null,"errors":[{"message":"bad","errorType":"ValidationError"}]}'))).toBe(
      DATA_CODES.graphqlError,
    );
    expect(codeOf(() => parseResponse(401, ""))).toBe(DATA_CODES.unauthorized);
    expect(codeOf(() => parseResponse(200, '{"data":null,"errors":[{"errorType":"Unauthorized","message":"no"}]}'))).toBe(
      DATA_CODES.unauthorized,
    );
    expect(codeOf(() => parseResponse(500, "boom"))).toBe(DATA_CODES.httpError);
    expect(codeOf(() => parseResponse(200, "not json"))).toBe("core/parse-error");
  });

  test("config reads the data outputs", () => {
    const data = fromConfig(FIXTURE).data;
    if (!data) throw new Error("fixture has no data section");
    const config = dataConfigFromOutputs(data);
    expect(config).toEqual({
      url: "https://example00000000000000000.appsync-api.us-east-1.amazonaws.com/graphql",
      region: "us-east-1",
      apiKey: "da2-exampleexampleexample000",
      defaultAuthMode: "AMAZON_COGNITO_USER_POOLS",
    });
    expect(new DataClient(config).endpoint.realtimeUrl).toBe(
      "wss://example00000000000000000.appsync-realtime-api.us-east-1.amazonaws.com/graphql",
    );
  });
});

describe("graphql-ws state machine", () => {
  test("opening sends connection_init", () => {
    expect(sent(connection().opened())).toEqual([{ type: "connection_init" }]);
  });

  test("subscriptions wait for the ack, then start", () => {
    const conn = connection();
    conn.opened();
    expect(conn.subscribe("1", REQUEST, KEY, 0)).toEqual([]);
    const actions = conn.received('{"type":"connection_ack","payload":{"connectionTimeoutMs":300000}}', 10);
    expect(events(actions)[0]).toEqual({ type: "connected", connectionTimeoutMs: 300_000 });
    expect(sent(actions)).toEqual([
      {
        id: "1",
        type: "start",
        payload: { data: requestBody(REQUEST), extensions: { authorization: { host: HOST, "x-api-key": "da2-key" } } },
      },
    ]);
  });

  test("a missing timeout defaults to five minutes", () => {
    const conn = connection();
    conn.opened();
    expect(events(conn.received('{"type":"connection_ack"}', 0))).toEqual([
      { type: "connected", connectionTimeoutMs: DEFAULT_CONNECTION_TIMEOUT_MS },
    ]);
    expect(conn.nextDeadline()).toBe(DEFAULT_CONNECTION_TIMEOUT_MS);
  });

  test("IAM starts sign the data string against /graphql", () => {
    const conn = connection();
    ready(conn, 300_000);
    const [frame] = sent(conn.subscribe("1", REQUEST, IAM, 1_700_000_000_000));
    expect(frame.payload.extensions.authorization).toEqual(
      headerObject(IAM, HOST, GRAPHQL, requestBody(REQUEST), 1_700_000_000_000),
    );
  });

  test("a subscription runs start_ack, data, complete", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("1", REQUEST, KEY, 0);
    expect(events(conn.received('{"type":"start_ack","id":"1"}', 1))).toEqual([{ type: "started", id: "1" }]);
    expect(events(conn.received('{"type":"data","id":"1","payload":{"data":{"x":1}}}', 2))).toEqual([
      { type: "data", id: "1", payload: { data: { x: 1 } } },
    ]);
    expect(events(conn.received('{"type":"complete","id":"1"}', 3))).toEqual([{ type: "completed", id: "1" }]);
    expect(conn.received('{"type":"data","id":"1","payload":{}}', 4)).toEqual([]);
    expect(conn.hasSubscriptions()).toBe(false);
  });

  test("unsubscribing sends stop and cancels once", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("1", REQUEST, KEY, 0);
    const actions = conn.unsubscribe("1");
    expect(sent(actions)).toEqual([{ id: "1", type: "stop" }]);
    expect(events(actions)).toEqual([{ type: "cancelled", id: "1" }]);
    expect(conn.received('{"type":"complete","id":"1"}', 2)).toEqual([]);
    expect(conn.unsubscribe("1")).toEqual([]);
    const queued = connection();
    queued.subscribe("1", REQUEST, KEY, 0);
    expect(sent(queued.unsubscribe("1"))).toEqual([]);
  });

  test("subscription errors fail one subscription; connection errors fail all", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("1", REQUEST, KEY, 0);
    conn.subscribe("2", REQUEST, KEY, 0);
    const [one] = events(
      conn.received('{"type":"error","id":"1","payload":{"errors":[{"errorType":"MaxSubscriptionsReachedError","message":"max"}]}}', 1),
    );
    expect(one).toMatchObject({ type: "failed", id: "1", error: { code: DATA_CODES.subscriptionFailed } });
    const all = conn.received('{"type":"connection_error","payload":{"errors":[{"errorType":"UnauthorizedException","message":"no"}]}}', 2);
    expect(closes(all)).toBe(1);
    expect(events(all)).toMatchObject([
      { type: "failed", id: "2", error: { code: DATA_CODES.unauthorized } },
      { type: "disconnected", error: { code: DATA_CODES.unauthorized } },
    ]);
  });

  test("a connection_error that carries an id still fails every subscription", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("1", REQUEST, KEY, 0);
    const actions = conn.received('{"type":"connection_error","id":"1","payload":{"errors":[{"errorType":"UnauthorizedException","message":"no"}]}}', 1);
    expect(closes(actions)).toBe(1);
    expect(events(actions)).toMatchObject([
      { type: "failed", id: "1", error: { code: DATA_CODES.unauthorized } },
      { type: "disconnected", error: { code: DATA_CODES.unauthorized } },
    ]);
  });

  test("garbage frames are a parse error", () => {
    const conn = connection();
    ready(conn, 300_000);
    expect(events(conn.received("<html>", 1)).at(-1)).toMatchObject({ type: "disconnected", error: { code: "core/parse-error" } });
  });

  test("no ack in fifteen seconds times out", () => {
    const conn = connection();
    conn.opened();
    conn.subscribe("1", REQUEST, KEY, 0);
    expect(conn.nextDeadline()).toBe(ACK_TIMEOUT_MS);
    expect(conn.tick(ACK_TIMEOUT_MS - 1)).toEqual([]);
    const actions = conn.tick(ACK_TIMEOUT_MS);
    expect(closes(actions)).toBe(1);
    expect(events(actions)).toMatchObject([
      { type: "failed", id: "1", error: { code: DATA_CODES.timeout } },
      { type: "disconnected", error: { code: DATA_CODES.timeout } },
    ]);
  });

  test("keep-alives reset the watchdog", () => {
    const conn = connection();
    ready(conn, 1_000);
    conn.received('{"type":"ka"}', 900);
    expect(conn.nextDeadline()).toBe(1_900);
    expect(conn.tick(1_899)).toEqual([]);
    expect(events(conn.tick(1_900)).at(-1)).toMatchObject({ type: "disconnected", error: { code: DATA_CODES.connectionLost } });
  });

  test("a missing start_ack fails the subscription and stops it", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("1", REQUEST, KEY, 100);
    const actions = conn.tick(100 + START_ACK_TIMEOUT_MS);
    expect(sent(actions)).toEqual([{ id: "1", type: "stop" }]);
    expect(events(actions)).toMatchObject([{ type: "failed", error: { code: DATA_CODES.timeout } }]);
    expect(conn.isClosed()).toBe(false);
  });

  test("every subscription resolves exactly once across a disconnect", () => {
    const conn = connection();
    const log: Action[] = [...conn.opened()];
    for (const id of ["queued-then-started", "active", "completed", "cancelled", "acked"]) {
      log.push(...conn.subscribe(id, REQUEST, KEY, 0));
    }
    log.push(...conn.received('{"type":"connection_ack"}', 1));
    log.push(...conn.received('{"type":"start_ack","id":"active"}', 2));
    log.push(...conn.received('{"type":"start_ack","id":"acked"}', 2));
    log.push(...conn.received('{"type":"complete","id":"completed"}', 3));
    log.push(...conn.unsubscribe("cancelled"));
    log.push(...conn.subscribe("late", REQUEST, KEY, 4));
    log.push(...conn.closed(1006), ...conn.closed(1006), ...conn.close(), ...conn.tick(Number.MAX_SAFE_INTEGER));
    log.push(...conn.received('{"type":"complete","id":"active"}', 5), ...conn.unsubscribe("active"));
    const terminals = new Map<string, number>();
    let disconnects = 0;
    for (const event of events(log)) {
      if (event.type === "completed" || event.type === "failed" || event.type === "cancelled") {
        terminals.set(event.id, (terminals.get(event.id) ?? 0) + 1);
      }
      if (event.type === "disconnected") disconnects += 1;
    }
    for (const id of ["queued-then-started", "active", "completed", "cancelled", "acked", "late"]) {
      expect(terminals.get(id)).toBe(1);
    }
    expect(disconnects).toBe(1);
    expect(conn.nextDeadline()).toBeNull();
    expect(codeOf(() => conn.subscribe("again", REQUEST, KEY, 6))).toBe(DATA_CODES.connectionClosed);
  });

  test("closing cancels every subscription once", () => {
    const conn = connection();
    ready(conn, 300_000);
    conn.subscribe("1", REQUEST, KEY, 0);
    const actions = conn.close();
    expect(closes(actions)).toBe(1);
    expect(events(actions)).toEqual([
      { type: "cancelled", id: "1" },
      { type: "disconnected", error: null },
    ]);
    expect(conn.closed(1000)).toEqual([]);
  });

  test("ids must be unique and non-empty", () => {
    const conn = connection();
    conn.subscribe("1", REQUEST, KEY, 0);
    expect(codeOf(() => conn.subscribe("1", REQUEST, KEY, 0))).toBe("core/invalid-argument");
    expect(codeOf(() => conn.subscribe("", REQUEST, KEY, 0))).toBe("core/invalid-argument");
  });

  test("only legacy graphql-ws frame types are sent", () => {
    const conn = connection();
    const log = [...conn.opened(), ...conn.subscribe("1", REQUEST, KEY, 0)];
    log.push(...conn.received('{"type":"connection_ack"}', 1), ...conn.unsubscribe("1"));
    expect(sent(log).map((frame) => frame.type)).toEqual(["connection_init", "start", "stop"]);
  });
});

describe("DataClient over the global WebSocket", () => {
  beforeEach(installFakeSocket);

  function client(transport?: "subprotocol" | "query"): DataClient {
    return new DataClient(
      { url: GRAPHQL, region: "us-east-1", apiKey: "da2-key", defaultAuthMode: "API_KEY" },
      transport ? { transport } : {},
    );
  }

  function recorder() {
    const log: string[] = [];
    return {
      log,
      handlers: {
        next: (payload: unknown) => log.push(`next ${JSON.stringify(payload)}`),
        error: (error: AmplifyError) => log.push(`error ${error.code}`),
        complete: () => log.push("complete"),
      },
    };
  }

  test("the socket is built from a URL and protocols only", () => {
    const data = client();
    data.subscribe(REQUEST, KEY, recorder().handlers);
    expect(lastSocket().args).toEqual([
      "wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/graphql",
      ["graphql-ws", API_KEY_SUBPROTOCOL],
    ]);
    data.close();
    const query = client("query");
    query.subscribe(REQUEST, { mode: "AMAZON_COGNITO_USER_POOLS", token: "jwt" }, recorder().handlers);
    expect(lastSocket().args).toEqual([
      `wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/graphql?header=${JWT_QUERY_HEADER}&payload=e30=`,
      ["graphql-ws"],
    ]);
    query.close();
  });

  test("a subscription streams data and completes once", () => {
    const data = client();
    const { log, handlers } = recorder();
    const subscription = data.subscribe(REQUEST, KEY, handlers);
    const socket = lastSocket();
    socket.open();
    expect(socket.frames()).toEqual([{ type: "connection_init" }]);
    socket.message({ type: "connection_ack", payload: { connectionTimeoutMs: 300000 } });
    expect(socket.frames()[1]).toMatchObject({ id: subscription.id, type: "start" });
    socket.message({ type: "start_ack", id: subscription.id });
    socket.message({ type: "data", id: subscription.id, payload: { data: { n: 1 } } });
    socket.message({ type: "complete", id: subscription.id });
    socket.message({ type: "complete", id: subscription.id });
    expect(log).toEqual(['next {"data":{"n":1}}', "complete"]);
    expect(socket.closedWith).toEqual({ code: 1000, reason: "closed" });
  });

  test("subscriptions share a socket, and the last unsubscribe closes it", () => {
    const data = client();
    const first = data.subscribe(REQUEST, KEY, recorder().handlers);
    const second = data.subscribe(REQUEST, KEY, recorder().handlers);
    expect(first.id).not.toBe(second.id);
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    first.unsubscribe();
    expect(socket.closedWith).toBeNull();
    second.unsubscribe();
    expect(socket.frames().filter((frame) => frame.type === "stop").length).toBe(2);
    expect(socket.closedWith).not.toBeNull();
  });

  test("an error handler that unsubscribes another subscription silences that one's error", () => {
    const data = client();
    const a: string[] = [];
    let other: DataSubscription | undefined;
    data.subscribe(REQUEST, KEY, {
      next: () => {},
      error: (error) => {
        a.push(`error ${error.code}`);
        other?.unsubscribe();
      },
    });
    const b = recorder();
    other = data.subscribe(REQUEST, KEY, b.handlers);
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    socket.drop(1006);
    expect(a).toEqual([`error ${DATA_CODES.connectionLost}`]);
    expect(b.log).toEqual([]);
    data.close();
  });

  test("a dropped socket errors each live subscription exactly once", () => {
    const data = client();
    const a = recorder();
    const b = recorder();
    data.subscribe(REQUEST, KEY, a.handlers);
    data.subscribe(REQUEST, KEY, b.handlers);
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    socket.drop(1006);
    socket.drop(1006);
    data.close();
    expect(a.log).toEqual([`error ${DATA_CODES.connectionLost}`]);
    expect(b.log).toEqual([`error ${DATA_CODES.connectionLost}`]);
    data.subscribe(REQUEST, KEY, recorder().handlers);
    expect(lastSocket()).not.toBe(socket);
    data.close();
  });

  test("ready runs once, when the server acknowledges the subscription", () => {
    const data = client();
    const log: string[] = [];
    const subscription = data.subscribe(REQUEST, KEY, {
      next: (payload) => log.push(`next ${JSON.stringify(payload)}`),
      ready: () => log.push("ready"),
    });
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    expect(log).toEqual([]);
    socket.message({ type: "start_ack", id: subscription.id });
    socket.message({ type: "start_ack", id: subscription.id });
    socket.message({ type: "data", id: subscription.id, payload: { data: { n: 1 } } });
    expect(log).toEqual(["ready", 'next {"data":{"n":1}}']);
    data.close();
  });

  test("ready is skipped for a subscription that failed before its acknowledgement", () => {
    const data = client();
    const log: string[] = [];
    const subscription = data.subscribe(REQUEST, KEY, {
      next: () => {},
      ready: () => log.push("ready"),
      error: (error) => log.push(`error ${error.code}`),
    });
    const socket = lastSocket();
    socket.open();
    socket.message({ type: "connection_ack" });
    socket.message({
      type: "error",
      id: subscription.id,
      payload: { errors: [{ errorType: "MaxSubscriptionsReachedError", message: "max" }] },
    });
    socket.message({ type: "start_ack", id: subscription.id });
    expect(log).toEqual([`error ${DATA_CODES.subscriptionFailed}`]);
    data.close();
  });

  test("an error handler can subscribe again after the socket drops", () => {
    const data = client();
    const again = recorder();
    let retried = false;
    data.subscribe(REQUEST, KEY, {
      next: () => {},
      error: () => {
        if (retried) return;
        retried = true;
        data.subscribe(REQUEST, KEY, again.handlers);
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
    second.message({ type: "start_ack", id });
    second.message({ type: "data", id, payload: { data: { n: 1 } } });
    first.drop(1006);
    expect(again.log).toEqual(['next {"data":{"n":1}}']);
    data.close();
  });

  test("closing the client cancels without calling handlers", () => {
    const data = client();
    const { log, handlers } = recorder();
    data.subscribe(REQUEST, KEY, handlers);
    data.close();
    lastSocket().drop(1000);
    expect(log).toEqual([]);
  });

  test("a refused socket throws once and never reaches the handlers", () => {
    (globalThis as { WebSocket: unknown }).WebSocket = class {
      constructor() {
        throw Object.assign(new Error("not granted"), { code: "ERR_ACCESS_DENIED" });
      }
    };
    const data = client();
    const { log, handlers } = recorder();
    expect(codeOf(() => data.subscribe(REQUEST, KEY, handlers))).toBe("core/access-denied");
    expect(log).toEqual([]);
  });

  test("invalid credentials throw before any socket opens", () => {
    const data = client();
    expect(codeOf(() => data.subscribe(REQUEST, { mode: "API_KEY", apiKey: "" }, recorder().handlers))).toBe(
      DATA_CODES.missingCredentials,
    );
    expect(() => lastSocket()).toThrow();
  });
});

describe("DataClient requests and reconnects", () => {
  beforeEach(installFakeSocket);

  const config = { url: GRAPHQL, region: "us-east-1", apiKey: "da2-key", defaultAuthMode: "API_KEY" as const };
  const wait = () => new Promise((resolve) => setTimeout(resolve, 20));
  const reply = (status: number, text: string) => ({ status, ok: status < 300, headers: [], text });

  function provider(tokens: string[]) {
    return {
      providerSession: async () => ({
        accessToken: tokens.shift() ?? null,
        idToken: null,
        credentials: null,
        identityId: null,
        groups: [],
        credentialsError: null,
      }),
    };
  }

  function ack(socket: FakeSocket, id: string): void {
    socket.open();
    socket.message({ type: "connection_ack" });
    socket.message({ type: "start_ack", id });
  }

  test("an established subscription reconnects with a fresh token", async () => {
    const data = new DataClient(config, {
      auth: provider(["jwt-2"]),
      reconnect: { baseDelayMs: 1, maxDelayMs: 10_000 },
    });
    const log: string[] = [];
    const subscription = data.subscribe(
      REQUEST,
      { mode: "AMAZON_COGNITO_USER_POOLS", token: "jwt-1" },
      {
        next: (payload) => log.push(`next ${JSON.stringify(payload)}`),
        ready: () => log.push("ready"),
        reconnecting: (error) => log.push(`reconnecting ${error.code}`),
        error: (error) => log.push(`error ${error.code}`),
      },
    );
    const first = lastSocket();
    ack(first, subscription.id);
    first.drop(1006);
    await wait();
    const second = lastSocket();
    expect(second).not.toBe(first);
    ack(second, subscription.id);
    const start = second.frames()[1] as { payload: { extensions: { authorization: { Authorization: string } } } };
    expect(start.payload.extensions.authorization.Authorization).toBe("jwt-2");
    second.message({ type: "data", id: subscription.id, payload: { data: 1 } });
    expect(log).toEqual(["ready", `reconnecting ${DATA_CODES.connectionLost}`, "ready", 'next {"data":1}']);
    data.close();
  });

  test("unsubscribing while a reconnect waits cancels it", async () => {
    const data = new DataClient(config, { reconnect: { baseDelayMs: 1, maxDelayMs: 10_000 } });
    const subscription = data.subscribe(REQUEST, KEY, { next: () => {} });
    ack(lastSocket(), subscription.id);
    lastSocket().drop(1006);
    subscription.unsubscribe();
    await wait();
    expect(FakeSocket.instances.length).toBe(1);
  });

  test("a request that is never answered times out", async () => {
    let signal: AbortSignal | undefined;
    const data = new DataClient(config, {
      requestTimeoutMs: 10,
      send: (request) => {
        signal = request.signal;
        return new Promise(() => {});
      },
    });
    await expect(data.graphql(REQUEST, KEY)).rejects.toMatchObject({ code: "core/timeout" });
    expect(signal?.aborted).toBe(true);
  });

  test("a query is retried after a server error and a mutation is not", async () => {
    let calls = 0;
    const data = new DataClient(config, {
      retry: { maxAttempts: 2, baseDelayMs: 0, maxDelayMs: 0 },
      send: async () => (++calls === 1 ? reply(500, "{}") : reply(200, '{"data":{"n":1}}')),
    });
    expect((await data.graphql(REQUEST, KEY)).data).toEqual({ n: 1 });
    calls = 0;
    await expect(data.graphql({ query: "mutation { x }" }, KEY)).rejects.toMatchObject({ code: DATA_CODES.httpError });
    expect(calls).toBe(1);
  });

  test("the header comes from the default mode and each call can override it", async () => {
    const seen: string[] = [];
    const data = new DataClient(
      { ...config, defaultAuthMode: "AMAZON_COGNITO_USER_POOLS" },
      {
        auth: provider(["jwt-1"]),
        send: async (request) => {
          seen.push(request.headers.find(([name]) => name === "authorization" || name === "x-api-key")?.join(" ") ?? "");
          return reply(200, '{"data":{}}');
        },
      },
    );
    await data.graphqlWithAuth(REQUEST);
    await data.graphqlWithAuth(REQUEST, "API_KEY");
    expect(seen).toEqual(["authorization jwt-1", "x-api-key da2-key"]);
    await expect(data.graphqlWithAuth(REQUEST)).rejects.toMatchObject({ code: DATA_CODES.missingCredentials });
    await expect(data.authorization("OPENID_CONNECT")).rejects.toMatchObject({ code: DATA_CODES.invalidAuthMode });
  });
});

