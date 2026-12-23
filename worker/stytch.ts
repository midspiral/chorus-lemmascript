// Stytch Consumer Email OTP integration via plain `fetch` (zero SDK).

export interface StytchConfig {
  STYTCH_PROJECT_ID?: string;
  STYTCH_SECRET?: string;
  STYTCH_ENV?: string;
  STYTCH_API_URL?: string;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export function configurationIssue(env: StytchConfig): string | null {
  const project = env.STYTCH_PROJECT_ID?.trim() ?? "";
  const secret = env.STYTCH_SECRET?.trim() ?? "";
  if (!project || !secret) return "missing_credentials";

  const apiUrl = env.STYTCH_API_URL?.trim();
  const mode = env.STYTCH_ENV?.trim() || (apiUrl?.includes("api.stytch.com") ? "live" : "test");
  if (mode !== "test" && mode !== "live") return "invalid_environment";
  if (project.startsWith("project-test-") && mode !== "test") return "test_project_with_live_environment";
  if (project.startsWith("project-live-") && mode !== "live") return "live_project_with_test_environment";
  return null;
}

export function stytchConfigured(env: StytchConfig): boolean {
  return configurationIssue(env) === null;
}

export function stytchBaseUrl(env: StytchConfig): string {
  const custom = env.STYTCH_API_URL?.trim();
  if (custom) return custom.replace(/\/+$/, "");
  return env.STYTCH_ENV?.trim() === "live"
    ? "https://api.stytch.com/v1"
    : "https://test.stytch.com/v1";
}

async function stytchPost(
  env: StytchConfig,
  path: string,
  body: object,
  fetchFn: FetchLike = fetch,
): Promise<Response> {
  const auth = btoa(`${env.STYTCH_PROJECT_ID?.trim()}:${env.STYTCH_SECRET?.trim()}`);
  return fetchFn(stytchBaseUrl(env) + path, {
    method: "POST",
    headers: {
      Authorization: `Basic ${auth}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15_000),
  });
}

export async function sendEmailOtp(
  env: StytchConfig,
  email: string,
  fetchFn: FetchLike = fetch,
): Promise<{ methodId: string }> {
  const result = await stytchPost(
    env,
    "/otps/email/login_or_create",
    { email, expiration_minutes: 10 },
    fetchFn,
  );
  if (!result.ok) {
    throw new Error("Could not send verification code.");
  }
  const data = (await result.json()) as { email_id?: unknown; method_id?: unknown };
  const methodId =
    typeof data.email_id === "string" && data.email_id
      ? data.email_id
      : typeof data.method_id === "string" && data.method_id
        ? data.method_id
        : "";
  if (!methodId) {
    throw new Error("Verification provider returned an incomplete response.");
  }
  return { methodId };
}

export async function authenticateEmailOtp(
  env: StytchConfig,
  methodId: string,
  code: string,
  expectedEmail: string,
  fetchFn: FetchLike = fetch,
): Promise<{ email: string } | null> {
  const result = await stytchPost(
    env,
    "/otps/authenticate",
    { method_id: methodId, code },
    fetchFn,
  );
  if (!result.ok) return null;
  const data = (await result.json()) as {
    user?: { emails?: Array<{ email?: string; verified?: boolean }> };
  };
  const target = expectedEmail.trim().toLowerCase();
  const matched = data.user?.emails?.find(
    (e) =>
      e.verified === true &&
      typeof e.email === "string" &&
      e.email.trim().toLowerCase() === target,
  );
  return matched?.email ? { email: matched.email.trim().toLowerCase() } : null;
}
