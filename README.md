# 42GUARD

Standalone website and domain security dashboard. This project is separate from 42HACK and from the older `senku42labs/42GUARD-` repository.

## Stack
- React + Vite frontend
- Express API served by the same Node.js web service
- Neon PostgreSQL via Drizzle ORM
- bcrypt password hashing and signed HTTP-only session cookies

## Render deployment settings
Use a **Free** Node web service:
- Build command: `npm install && npm run build`
- Start command: `npm start`
- Health check path: `/api/health`

Required environment variables:
- `NODE_ENV=production`
- `DATABASE_URL` — connection string for the existing Neon PostgreSQL database
- `JWT_SECRET` — random secret of at least 32 characters
- `ALLOW_REGISTRATION=false` after the first owner account is created

Do not commit secrets or an `.env` file. Do not provision a paid Render database; the application is designed to use Neon.

## First account
The first registration becomes the owner. Visit `/register` after deployment to create it. Keep registration closed afterwards.

## Included features
- Owner registration/sign-in, sessions, and login lockout
- Website scanner for HTTPS, TLS, security headers, redirects, and grading
- SSRF protection for private, loopback, and link-local scan targets
- Threat records and audit history
- Suspicious URL heuristics and domain checks (SPF, DMARC, MX, NS)
- Optional Google Safe Browsing, VirusTotal, and Have I Been Pwned integrations
- Dashboard, scan history, exports, and owner administration

## Not included in this code
ClamAV, file-upload malware scanning, IP reputation, scheduled SSL monitoring, and alert emails.

## Health check
`GET /api/health` checks database connectivity and should return HTTP 200 with `"status":"ok"` and `"database":"ok"`.

The application source files still need to be committed to this repository before Render can build it.