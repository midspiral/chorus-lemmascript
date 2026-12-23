# Chorus (`chorus-lemmascript`)

Local-first, real-time collaborative notes showcasing [`fugue-lemmascript`](https://github.com/midspiral/fugue-lemmascript) on **Cloudflare Workers + SQLite Durable Objects + Hibernatable WebSockets**.

Try the live app: [chorus-lemmascript.namin.workers.dev](https://chorus-lemmascript.namin.workers.dev)

See [DESIGN.md](DESIGN.md) for the architecture and verification boundary.

## Run Locally

```sh
npm install
cp .dev.vars.example .dev.vars   # keyless local Email OTP on 127.0.0.1
npm run dev
```

Open two browser windows (or a normal + incognito window) at `http://127.0.0.1:5176`, sign in as two different emails using the local 6-digit dev code, create a note, and share it by email. Click the cloud icon in the header to test offline editing and Dotted Version Vector delta merge on reconnect.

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
npm run quint:check   # Quint typecheck + 3 scenarios + 1,000-trace witness simulation
npm run test:mbt      # Replay Quint traces directly against real Miniflare NoteRoom DO + FugueDocs
npm run verify:all    # Run all tests, Quint checks, and live-DO MBT
```
