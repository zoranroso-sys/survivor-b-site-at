# Survivor B website

Game site for *Survivor B* by Mirebound Interactive. Cloudflare Worker with static assets and a D1 database,
grown from the Perfect Hosts site, with per-person accounts instead of shared passwords.

## What is in here

| Path | What it does |
|---|---|
| `src/worker.js` | Routing, email-link sign-in, sessions, roles, admin API, cookieless stats, newsletter, MCP server |
| `src/stats.js` | Statistics queries, shared by the console and the MCP server |
| `public/index.html` | The public site |
| `public/admin.html` | The console at `/admin` (only served to signed-in people) |
| `migrations/0001_init.sql` | D1 schema: roles, permissions, users, login links, sessions, audit log, content, settings, stats, MCP tokens |

## Accounts and roles

- Everyone has their own account. Sign-in is a one-time email link (20 minutes). Invites are links valid for 7 days.
- Roles: **Admin, Editor, Marketing, Press, Reviewer**. Permissions live in the `permissions` table and are checked
  on every API route, not only in the console.
- Changing someone's role or removing them ends their sessions at once; removing also revokes their MCP tokens.
- The owner account (Zoran Roso, Admin) can't be changed or removed from the console.
- Every sign-in, invite, role change, setting change, publish and token is written to `audit_log`.

## Statistics

Cookieless. No IP addresses are stored. A visitor is a daily hash of (secret, day, IP, user agent); the hashes are
deleted by the nightly cron after two days, so nobody can be followed across days. Counted per day: page,
referrer host, country, utm_campaign, device, plus named events (wishlist clicks, trailer plays, newsletter
signups, press kit downloads).

## MCP server

`POST /mcp`, Streamable HTTP with JSON responses, read-only. Create a token in the console under *MCP access*
(shown once, stored as a hash). Tools: `get_overview`, `get_timeseries`, `top_pages`, `top_referrers`,
`top_countries`, `campaign_report`, `devices`, `newsletter_growth`.

```json
{ "mcpServers": { "survivor-b-stats": { "type": "http", "url": "https://<site>/mcp",
  "headers": { "Authorization": "Bearer sbm_..." } } } }
```

## Deploy

1. Cloudflare dashboard (Mirebound account) → Workers & Pages → Create → Import a repository → this repo.
   Build command: none. Deploy command: `npx wrangler deploy`.
2. Settings → Variables and secrets: `SESSION_SECRET`, `STATS_SECRET`, `BOOTSTRAP_TOKEN`, and later
   `RESEND_API_KEY`, `MAILERLITE_TOKEN`, `MAILERLITE_GROUP_ID`.
3. First sign-in: open `/login/bootstrap?token=<BOOTSTRAP_TOKEN>` and press the button. Delete the
   `BOOTSTRAP_TOKEN` secret once email sign-in works.
4. The D1 database `survivor-b` already exists with the schema applied and the owner seeded.

## Local development

```
npm install
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npx wrangler d1 execute survivor-b --local --command "INSERT INTO users (id,email,name,role_id,is_owner,status,created_at) VALUES ('u_owner','you@example.test','You','admin',1,'active',0)"
npm run dev     # then POST /login/bootstrap?token=dev-bootstrap
```
