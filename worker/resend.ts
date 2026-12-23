// Resend Email API integration via plain `fetch` (zero SDK).

export interface ResendConfig {
  RESEND_API_KEY?: string;
  EMAIL_FROM?: string;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export function resendConfigured(env: ResendConfig): boolean {
  return Boolean(env.RESEND_API_KEY?.trim() && env.EMAIL_FROM?.trim());
}

export async function sendResendOtp(
  env: ResendConfig,
  toEmail: string,
  code: string,
  fetchFn: FetchLike = fetch,
): Promise<void> {
  const apiKey = env.RESEND_API_KEY?.trim() ?? "";
  const from = env.EMAIL_FROM?.trim() ?? "";
  if (!apiKey || !from) {
    throw new Error("Email delivery is not configured on this server.");
  }

  const res = await fetchFn("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from,
      to: [toEmail],
      subject: `Your Chorus sign-in code: ${code}`,
      text: `Your 6-digit Chorus verification code is:\n\n${code}\n\nThis code expires in 10 minutes. If you did not request it, you can ignore this email.`,
    }),
    signal: AbortSignal.timeout(15_000),
  });

  if (!res.ok) {
    throw new Error("Could not send verification code.");
  }
}
