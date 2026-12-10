import {
  AmplifyError,
  configure,
  CORE_CODES,
  fromValue,
  nowUnixMs,
  toAmplifyError,
  withTimeout,
  type AmplifyApp,
  type AwsCredentials,
} from "nsh-amplify/core";
import { Auth, AUTH_CODES, type AuthSession, MemoryStore } from "nsh-amplify/auth";
import {
  type Authorization as DataAuthorization,
  DATA_CODES,
  DataClient,
  dataConfigFromOutputs,
  type DataSubscription,
  type GraphQLResponse,
} from "nsh-amplify/data";
import { EVENTS_CODES, EventsClient, eventsConfigFromOutputs, type PublishResult } from "nsh-amplify/events";
import { AmplifyStorage, NOT_FOUND, UNAUTHORIZED, UNKNOWN } from "nsh-amplify/storage";

export interface Check {
  name: string;
  /** Resolves with a short detail; rejects with the failure. */
  run(): Promise<string>;
}

// Every awaited call is bounded, so a check fails instead of hanging.
const WAIT_MS = 30_000;
// A 6 MiB multipart upload takes several round trips; one call may need more than WAIT_MS.
const MULTIPART_WAIT_MS = 180_000;
const MULTIPART_BYTES = 6 * 1024 * 1024;
const CHANNEL = "/default/smoke";

const CREATE_NOTE = "mutation Create($input: CreateSmokeNoteInput!) { createSmokeNote(input: $input) { id text } }";
const GET_NOTE = "query Get($id: ID!) { getSmokeNote(id: $id) { id text } }";
const DELETE_NOTE = "mutation Delete($input: DeleteSmokeNoteInput!) { deleteSmokeNote(input: $input) { id } }";
const ON_CREATE_NOTE = "subscription OnCreate { onCreateSmokeNote { id text } }";

let sequence = 0;

/** Unique enough for one run: the clock plus a counter for calls in the same millisecond. */
function unique(prefix: string): string {
  sequence += 1;
  return `${prefix}-${nowUnixMs()}-${sequence}`;
}

function bounded<T>(work: Promise<T>, ms = WAIT_MS): Promise<T> {
  return withTimeout(work, ms);
}

/** Runs cleanup on success and on failure; a failed cleanup fails the check only when the body passed. */
async function withCleanup<T>(body: () => Promise<T>, cleanup: () => Promise<unknown>): Promise<T> {
  let result: T;
  try {
    result = await body();
  } catch (thrown) {
    await cleanup().catch(() => undefined);
    throw thrown;
  }
  await cleanup();
  return result;
}

function required<T>(section: T | null, name: string): T {
  if (section === null) {
    throw new AmplifyError(CORE_CODES.invalidArgument, `amplify_outputs has no ${name} section`);
  }
  return section;
}

/** One property of a JSON object, when it is an object; null otherwise. */
function field(container: unknown, name: string): Record<string, unknown> | null {
  if (container === null || typeof container !== "object") return null;
  const value = (container as Record<string, unknown>)[name];
  return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : null;
}

function idOf(note: Record<string, unknown> | null): string {
  if (note === null || typeof note.id !== "string") {
    throw new AmplifyError(DATA_CODES.graphqlError, "the mutation answered without an id");
  }
  return note.id;
}

/** Guest credentials and identity from a fresh Auth; the identity is the one kept for guests. */
async function guestSession(auth: Auth): Promise<{ session: AuthSession; credentials: AwsCredentials; identityId: string }> {
  const session = await bounded(auth.fetchAuthSession());
  if (session.credentials === null || session.identityId === null) {
    throw new AmplifyError(AUTH_CODES.invalidResponse, "the guest session has no credentials or identity id");
  }
  return { session, credentials: session.credentials, identityId: session.identityId };
}

async function callGraphQL(
  client: DataClient,
  auth: DataAuthorization,
  query: string,
  variables: Record<string, unknown>,
  name: string,
): Promise<Record<string, unknown> | null> {
  const response: GraphQLResponse = await bounded(client.graphql({ query, variables }, auth));
  const first = response.errors[0];
  if (first !== undefined) throw new AmplifyError(DATA_CODES.graphqlError, first.message);
  return field(response.data, name);
}

function requireDelivered(result: PublishResult): void {
  const first = result.failed[0];
  if (first !== undefined) {
    throw new AmplifyError(EVENTS_CODES.publishFailed, first.message || "an event was refused", first.code ?? undefined);
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, at) => byte === b[at]);
}

function smokeUser(outputs: unknown): { username: string; password: string } {
  const section = field(field(outputs, "custom"), "smoke_user");
  const username = section?.username;
  const password = section?.password;
  if (typeof username !== "string" || typeof password !== "string") {
    throw new AmplifyError(CORE_CODES.invalidArgument, "amplify_outputs has no custom.smoke_user section");
  }
  return { username, password };
}

function isolatedAuth(app: AmplifyApp): Auth {
  return new Auth(app, { store: new MemoryStore() });
}

export function smokeChecks(outputs: unknown): Check[] {
  const app: AmplifyApp = configure(fromValue(outputs));

  return [
    {
      name: "Guest credentials",
      async run() {
        const { session, identityId } = await guestSession(new Auth(app));
        if (session.tokens !== null) {
          throw new AmplifyError(AUTH_CODES.invalidResponse, "a guest session holds user tokens");
        }
        return `guest identity in ${identityId.split(":")[0]}; no user tokens`;
      },
    },
    {
      name: "Password sign-in",
      async run() {
        const { username, password } = smokeUser(outputs);
        const auth = isolatedAuth(app);
        return withCleanup(
          async () => {
            const user = await bounded(auth.signIn(username, password));
            const session = await bounded(auth.fetchAuthSession());
            if (session.tokens === null || session.credentials === null || session.identityId === null) {
              throw new AmplifyError(AUTH_CODES.invalidResponse, "the signed-in session lacks tokens, credentials or an identity id");
            }
            if (session.userSub !== user.userId || auth.currentUser()?.userId !== user.userId) {
              throw new AmplifyError(AUTH_CODES.invalidResponse, "the session belongs to a user other than the one that signed in");
            }
            await bounded(auth.signOut());
            const after = await bounded(auth.fetchAuthSession());
            if (auth.currentUser() !== null || after.tokens !== null) {
              throw new AmplifyError(AUTH_CODES.invalidResponse, "a signed-out device still holds the user's tokens");
            }
            return "signed in, got credentials, signed out";
          },
          () => bounded(auth.signOut()),
        );
      },
    },
    {
      name: "Forced token refresh",
      async run() {
        const { username, password } = smokeUser(outputs);
        const auth = isolatedAuth(app);
        return withCleanup(
          async () => {
            const user = await bounded(auth.signIn(username, password));
            const before = await bounded(auth.fetchAuthSession());
            const first = await bounded(auth.fetchAuthSession(true));
            const second = await bounded(auth.fetchAuthSession(true));
            const sessions = [before, first, second];
            if (sessions.some((session) => session.tokens === null)) {
              throw new AmplifyError(AUTH_CODES.invalidResponse, "a refreshed session holds no tokens");
            }
            const accessTokens = new Set(sessions.map((session) => session.tokens?.accessToken));
            if (accessTokens.size !== sessions.length) {
              throw new AmplifyError(AUTH_CODES.invalidResponse, "a forced refresh returned the same access token");
            }
            if (sessions.some((session) => session.userSub !== user.userId || session.credentials === null)) {
              throw new AmplifyError(AUTH_CODES.invalidResponse, "a refreshed session changed user or lost its credentials");
            }
            return "refreshed twice, with new tokens each time";
          },
          () => bounded(auth.signOut()),
        );
      },
    },
    {
      name: "GraphQL query and mutation",
      async run() {
        const data = required(app.outputs.data, "data");
        const client = new DataClient(dataConfigFromOutputs(data));
        const { credentials } = await guestSession(new Auth(app));
        const auth: DataAuthorization = { mode: "AWS_IAM", credentials, region: client.config.region };
        const text = unique("query");
        const id = idOf(await callGraphQL(client, auth, CREATE_NOTE, { input: { text } }, "createSmokeNote"));
        return withCleanup(
          async () => {
            const note = await callGraphQL(client, auth, GET_NOTE, { id }, "getSmokeNote");
            if (note?.text !== text) {
              throw new AmplifyError(DATA_CODES.graphqlError, "the note read back differs from the one created");
            }
            return "created, read back and deleted one SmokeNote";
          },
          () => callGraphQL(client, auth, DELETE_NOTE, { input: { id } }, "deleteSmokeNote"),
        );
      },
    },
    {
      name: "GraphQL subscription",
      async run() {
        const client = new DataClient(dataConfigFromOutputs(required(app.outputs.data, "data")));
        const { credentials } = await guestSession(new Auth(app));
        const auth: DataAuthorization = { mode: "AWS_IAM", credentials, region: client.config.region };
        const text = unique("subscription");
        let creating: Promise<string> | null = null;
        let resolveDelivered!: () => void;
        let rejectDelivered!: (error: AmplifyError) => void;
        const delivered = new Promise<void>((resolve, reject) => {
          resolveDelivered = resolve;
          rejectDelivered = reject;
        });
        // Creating in `ready` keeps the note from being published before the subscription exists.
        const subscription: DataSubscription = client.subscribe({ query: ON_CREATE_NOTE }, auth, {
          ready() {
            creating = callGraphQL(client, auth, CREATE_NOTE, { input: { text } }, "createSmokeNote").then(idOf);
            creating.catch(rejectDelivered);
          },
          next(payload) {
            if (field(field(payload, "data"), "onCreateSmokeNote")?.text === text) resolveDelivered();
          },
          error: rejectDelivered,
          complete() {
            rejectDelivered(new AmplifyError(DATA_CODES.subscriptionFailed, "the subscription completed early"));
          },
        });
        return withCleanup(
          async () => {
            try {
              await bounded(delivered);
            } finally {
              subscription.unsubscribe();
            }
            return "note delivered to the subscription; unsubscribed";
          },
          async () => {
            if (creating === null) return;
            const id = await creating;
            await callGraphQL(client, auth, DELETE_NOTE, { input: { id } }, "deleteSmokeNote");
          },
        );
      },
    },
    {
      name: "Events publish and subscribe",
      async run() {
        const events = new EventsClient(eventsConfigFromOutputs(required(app.outputs.events, "events")), { reconnect: false });
        const auth = events.apiKey();
        if (auth === null) {
          throw new AmplifyError(EVENTS_CODES.missingCredentials, "amplify_outputs has no events API key");
        }
        const httpMarker = unique("http");
        const realtimeMarker = unique("realtime");
        const arrived = new Set<string>();
        const waiting = new Map<string, () => void>();
        const arrival = (marker: string): Promise<void> =>
          arrived.has(marker) ? Promise.resolve() : new Promise((resolve) => waiting.set(marker, resolve));

        const publishBoth = async (): Promise<void> => {
          const httpArrival = arrival(httpMarker);
          requireDelivered(await bounded(events.publish(CHANNEL, [{ marker: httpMarker }], auth)));
          await bounded(httpArrival);
          const realtimeArrival = arrival(realtimeMarker);
          requireDelivered(await bounded(events.publishRealtime(CHANNEL, [{ marker: realtimeMarker }], auth)));
          await bounded(realtimeArrival);
        };

        let resolveRun!: () => void;
        let rejectRun!: (error: AmplifyError) => void;
        const finished = new Promise<void>((resolve, reject) => {
          resolveRun = resolve;
          rejectRun = reject;
        });
        const subscription = events.subscribe(CHANNEL, auth, {
          ready() {
            publishBoth().then(resolveRun, rejectRun);
          },
          next(event) {
            const marker = (event as { marker?: unknown } | null)?.marker;
            if (typeof marker !== "string") return;
            arrived.add(marker);
            waiting.get(marker)?.();
            waiting.delete(marker);
          },
          error: rejectRun,
        });
        try {
          await bounded(finished);
        } finally {
          subscription.unsubscribe();
        }
        return "HTTP and realtime publishes both delivered to the subscriber";
      },
    },
    {
      name: "Storage",
      async run() {
        const auth = new Auth(app);
        const storage = AmplifyStorage.fromOutputs(app.outputs).withSession(async () => {
          const { credentials, identityId } = await guestSession(auth);
          return { credentials, identityId, authenticated: false, groups: [] };
        });
        const key = `public/${unique("smoke")}.txt`;
        const bigKey = `public/${unique("smoke-big")}.bin`;
        const bytes = new TextEncoder().encode(`amplify smoke ${key}`);
        const big = new Uint8Array(MULTIPART_BYTES);
        for (let at = 0; at < big.length; at++) big[at] = at % 251;
        const leftovers: string[] = [];
        try {
          await bounded(storage.uploadData(key, bytes, { contentType: "text/plain" }));
          leftovers.push(key);

          const listed = await bounded(storage.list("public/", { listAll: true }));
          if (!listed.items.some((item) => item.path === key)) {
            throw new AmplifyError(UNKNOWN, "the listing of public/ does not hold the uploaded key");
          }

          const downloaded = await bounded(storage.downloadData(key));
          if (!sameBytes(downloaded.body, bytes)) {
            throw new AmplifyError(UNKNOWN, "the downloaded bytes differ from the uploaded ones");
          }

          const url = await bounded(storage.getUrl(key));
          const response = await bounded(fetch(url.url));
          const body = new Uint8Array(await bounded(response.arrayBuffer()));
          if (response.status !== 200 || !sameBytes(body, bytes)) {
            throw new AmplifyError(UNKNOWN, `the presigned URL answered ${response.status}, not the object`);
          }

          let transferred = 0;
          await bounded(
            storage.uploadData(bigKey, big, {
              contentType: "application/octet-stream",
              onProgress: (progress) => {
                transferred = progress.transferredBytes;
              },
            }),
            MULTIPART_WAIT_MS,
          );
          leftovers.push(bigKey);
          if (transferred !== big.length) {
            throw new AmplifyError(UNKNOWN, "the multipart upload's progress did not reach its total");
          }

          for (const removed of [key, bigKey]) {
            await bounded(storage.remove(removed));
            leftovers.splice(leftovers.indexOf(removed), 1);
          }

          const gone = await bounded(
            storage.getProperties(key).then(
              () => null,
              (thrown) => toAmplifyError(thrown),
            ),
          );
          if (gone === null) throw new AmplifyError(UNKNOWN, "a removed object still has properties");
          if (gone.code !== NOT_FOUND && gone.code !== UNAUTHORIZED) throw gone;
          return "put, list, get, presigned GET, 6 MiB multipart, then removed";
        } finally {
          for (const leftover of leftovers) await bounded(storage.remove(leftover)).catch(() => undefined);
        }
      },
    },
  ];
}
