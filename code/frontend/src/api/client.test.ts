import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError, SESSION_RENEW_FRACTION } from "./client";

type Handler = (url: string, init: RequestInit) => Response | Promise<Response>;

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function session(token = "csrf-1", expiresInSec = 3600) {
  return {
    csrf_token: token,
    auth_enabled: true,
    expires_at: Math.floor(Date.now() / 1000) + expiresInSec,
    absolute_expires_at: Math.floor(Date.now() / 1000) + 8 * 3600,
  };
}

let calls: Array<{ url: string; init: RequestInit }> = [];

function installFetch(handler: Handler) {
  calls = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
      const url = String(input);
      calls.push({ url, init });
      return handler(url, init);
    }),
  );
}

const sessionPosts = () =>
  calls.filter((c) => c.url.endsWith("/auth/session") && c.init.method === "POST");

function bodyOf(call: { init: RequestInit }): unknown {
  return JSON.parse(String(call.init.body));
}

describe("ApiClient session bootstrap (contract C2)", () => {
  let client: ApiClient;

  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    client = new ApiClient();
  });

  afterEach(() => {
    client.dispose();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("POSTs the #launch= ticket and strips the fragment from the URL", async () => {
    window.history.replaceState(null, "", "/?tab=x#launch=TICKET123");
    installFetch(() => json(200, session()));

    await client.bootstrapSession();

    expect(sessionPosts()).toHaveLength(1);
    expect(bodyOf(sessionPosts()[0] as { init: RequestInit })).toEqual({
      launch_ticket: "TICKET123",
    });
    expect(sessionPosts()[0]?.init.credentials).toBe("same-origin");
    expect(window.location.hash).toBe("");
    expect(window.location.search).toBe("?tab=x");
    expect(client.getSessionStatus()).toBe("active");
  });

  it("renews from the cookie with launch_ticket null when there is no ticket", async () => {
    installFetch(() => json(200, session()));
    await client.bootstrapSession();
    expect(bodyOf(sessionPosts()[0] as { init: RequestInit })).toEqual({ launch_ticket: null });
    // Never uses the old minting GET.
    expect(calls.some((c) => c.url.endsWith("/auth/session") && c.init.method === "GET")).toBe(
      false,
    );
  });

  it("tries one cookie-only POST when the ticket is rejected", async () => {
    window.history.replaceState(null, "", "/#launch=STALE");
    installFetch((_url, init) => {
      const body = JSON.parse(String(init.body)) as { launch_ticket: string | null };
      return body.launch_ticket ? json(401, { detail: "invalid ticket" }) : json(200, session());
    });
    await client.bootstrapSession();
    expect(sessionPosts().map(bodyOf)).toEqual([
      { launch_ticket: "STALE" },
      { launch_ticket: null },
    ]);
    expect(client.getSessionStatus()).toBe("active");
  });

  it("switches to session-required on 401 and stops issuing session requests", async () => {
    installFetch(() => json(401, { detail: "Session required" }));
    const statuses: string[] = [];
    client.subscribeSession((s) => statuses.push(s));

    await expect(client.bootstrapSession()).rejects.toBeInstanceOf(ApiError);
    expect(client.getSessionStatus()).toBe("required");
    expect(statuses).toEqual(["required"]);

    const before = calls.length;
    await expect(client.getSummary()).rejects.toMatchObject({ status: 401 });
    await expect(client.getHealth()).rejects.toMatchObject({ status: 401 });
    expect(calls.length).toBe(before); // no retry loop
  });

  it("schedules proactive renewal at ~80% of the remaining lifetime", async () => {
    vi.useFakeTimers();
    installFetch(() => json(200, session("t", 1000)));
    await client.bootstrapSession();
    expect(sessionPosts()).toHaveLength(1);

    await vi.advanceTimersByTimeAsync(1000 * 1000 * SESSION_RENEW_FRACTION - 2000);
    expect(sessionPosts()).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(4000);
    expect(sessionPosts()).toHaveLength(2);
    expect(bodyOf(sessionPosts()[1] as { init: RequestInit })).toEqual({ launch_ticket: null });
  });
});

describe("ApiClient request retry and single-flight refresh", () => {
  let client: ApiClient;

  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    client = new ApiClient();
  });

  afterEach(() => {
    client.dispose();
    vi.unstubAllGlobals();
  });

  it("shares one refresh across concurrent 401s and retries each request once", async () => {
    let tokenGen = 0;
    let releaseRefresh: (() => void) | null = null;
    installFetch(async (url, init) => {
      if (url.endsWith("/auth/session")) {
        tokenGen += 1;
        if (tokenGen === 2) {
          await new Promise<void>((resolve) => {
            releaseRefresh = resolve;
          });
        }
        return json(200, session(`tok-${tokenGen}`));
      }
      const token = new Headers(init.headers).get("X-CSRF-Token");
      if (token === "tok-1") return json(401, { detail: "expired" });
      return json(200, { ok: url });
    });

    await client.bootstrapSession();
    const pending = Promise.all([
      client.getSummary(),
      client.getHealth(),
      client.getCapabilities(),
    ]);
    // Let all three requests receive their 401 and join the in-flight refresh.
    await vi.waitFor(() => expect(releaseRefresh).not.toBeNull());
    await new Promise((r) => setTimeout(r, 10));
    (releaseRefresh as unknown as () => void)();
    const results = await pending;

    expect(sessionPosts()).toHaveLength(2); // bootstrap + exactly one refresh
    expect(results).toHaveLength(3);
    const apiCalls = calls.filter((c) => !c.url.endsWith("/auth/session"));
    expect(apiCalls).toHaveLength(6); // 3 originals + 3 single retries
  });

  it("retries a CSRF-rejected (403) request after one refresh", async () => {
    let n = 0;
    installFetch((url, init) => {
      if (url.endsWith("/auth/session")) {
        n += 1;
        return json(200, session(`t${n}`));
      }
      const token = new Headers(init.headers).get("X-CSRF-Token");
      return token === "t1" ? json(403, { detail: "CSRF token invalid" }) : json(200, []);
    });
    await expect(client.listWhitelist()).resolves.toEqual([]);
    expect(sessionPosts()).toHaveLength(2);
  });

  it("does not retry more than once when the retry is also rejected", async () => {
    installFetch((url) =>
      url.endsWith("/auth/session") ? json(200, session()) : json(401, { detail: "nope" }),
    );
    await expect(client.getSummary()).rejects.toMatchObject({ status: 401 });
    expect(calls.filter((c) => c.url.endsWith("/summary"))).toHaveLength(2);
    expect(client.getSessionStatus()).toBe("required");
  });

  it("rejects failed calls with ApiError instead of resolving to an empty result", async () => {
    installFetch((url) =>
      url.endsWith("/auth/session")
        ? json(200, session())
        : json(500, { detail: "database is locked" }),
    );
    const result = client.listEventsPaginated({ limit: 50, offset: 0 });
    await expect(result).rejects.toBeInstanceOf(ApiError);
    await expect(result).rejects.toThrow("database is locked");
  });

  it("dedupes concurrent identical GET requests", async () => {
    installFetch((url) =>
      url.endsWith("/auth/session") ? json(200, session()) : json(200, { status: "ok" }),
    );
    await client.bootstrapSession();
    const [a, b] = await Promise.all([client.getHealth(), client.getHealth()]);
    expect(a).toEqual(b);
    expect(calls.filter((c) => c.url.endsWith("/health"))).toHaveLength(1);
  });

  it("surfaces structured error details from the backend", async () => {
    installFetch((url) =>
      url.endsWith("/auth/session")
        ? json(200, session())
        : json(409, { detail: { message: "target_dir required: volume not mounted" } }),
    );
    await expect(client.restoreQuarantine("abc")).rejects.toThrow(/target_dir required/);
  });
});
