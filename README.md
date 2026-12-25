# Chorus (`chorus-lemmascript`)

Local-first, real-time collaborative notes showcasing [`fugue-lemmascript`](https://github.com/midspiral/fugue-lemmascript) (`SyncClient` + `SyncRoom`) on **Cloudflare Workers + SQLite Durable Objects + Hibernatable WebSockets**.

Try the live app: [chorus.lemmascript.app](https://chorus.lemmascript.app)

See [DESIGN.md](DESIGN.md) for the architecture and verification boundary.

## Run Locally

```sh
npm install
cp .dev.vars.example .dev.vars   # keyless local Email OTP on 127.0.0.1
npm run dev
```

## Deploy to Cloudflare

```sh
wrangler secret put AUTH_SECRET
wrangler secret put RESEND_API_KEY   # or STYTCH_PROJECT_ID + STYTCH_SECRET
wrangler secret put EMAIL_FROM
npm run deploy
```

## Verify & Test

```sh
npm run build         # TypeScript check + Cloudflare Worker & SPA bundle
npm test              # Real Worker + SQLite Durable Object + WebSocket tests (Miniflare)
npm run test:browser  # Real headless Chromium Playwright tests against live Miniflare DOs
npm run quint:check   # Quint typecheck + 4 scenarios + 1,000-trace witness simulation
npm run test:mbt      # Replay Quint traces directly against real Miniflare NoteRoom DO + SyncClient
npm run verify:all    # Run all tests, browser tests, Quint checks, and live-DO MBT
```
