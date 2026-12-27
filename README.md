# Karkra Family Heritage

A responsive family archive with a horizontal, interactive graph, expandable branches, global search, ancestry breadcrumbs and a list view. React / Vite frontend, Cloudflare Worker API, D1 database.

**Public source code only. Never commit private family records, original scans, passwords or invitation tokens.**

## Deploy
- Node.js 22+, `npm ci`, `npm test`, `npm run build`.
- Wrangler config binds the intended D1 database. Authenticate Wrangler with `npx wrangler login` if deploying locally.
- Apply migrations to the configured database: `npm run db:remote`.
- Set a unique random owner bootstrap secret (do not commit it): `npx wrangler secret put ADMIN_BOOTSTRAP_KEY`.
- Deploy: `npm run deploy`. Cloudflare Workers Builds can run `npm run build` and `npx wrangler deploy` from this repository.
- Open the workers.dev URL and create the owner account with the bootstrap secret and a unique passphrase. Remove the bootstrap secret immediately after setup.
- Test unauthenticated /api/tree and /api/archives return 401; create a throwaway invitation and confirm one-time acceptance and revocation. Do not import private records before these checks.
- In Administration > Access & imports, import the private JSON transcription once and upload source PDFs. Records remain draft until reviewed. Then attach karkra.in as a custom domain after verifying it belongs to the intended Cloudflare account.
- Create individual invitation links, manually send them to the named invitee's email, and revoke as needed. Invitations expire after 7 days and can only be used once.

## Security scope
No public registration or shared family code. Invite tokens and session tokens are generated randomly and stored as hashes. Authenticated users sign in with email and personal passphrase. Owner setup requires a secret; admin sessions expire after 8 hours, family sessions after 30 days; revoking an accepted invitation disables that user's account and sessions. All family and admin APIs enforce server-side authorization. Mutations reject cross-origin requests. Contribution attribution is from the signed-in account. Changes are held for administrator review with an append-only audit history.

Email ownership is not independently verified; invitation delivery is manual, and possession of a link plus matching email is the acceptance factor. Automated email delivery, OTP verification, password recovery, MFA, R2 storage for large media and expanded multi-parent relationships are not yet implemented. Enable Cloudflare account MFA and backups and review authentication before importing real personal data. No real data should ever be bundled with static assets.
