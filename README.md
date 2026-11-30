# 42GUARD

Standalone website and domain security dashboard. Separate from 42HACK.

## Render
Create a Free Node web service:
- Build: `npm install && npm run build`
- Start: `npm start`
- Health check: `/api/health`

Set `NODE_ENV=production`, `DATABASE_URL` (existing Neon connection string), `JWT_SECRET` (random, at least 32 characters), and `ALLOW_REGISTRATION=false` after creating the first owner account. Never commit `.env` or secrets. Do not create a paid Render database.

The first registration becomes the owner. Visit `/register` after deployment, create the owner account, then keep registration closed.

## Included
React/Vite frontend; Express API; Neon PostgreSQL; owner registration and sessions; website scanner; SSRF protections; threat records; SPF/DMARC/MX/NS checks; optional Google Safe Browsing, VirusTotal and HIBP; dashboard, exports and administration.

Not included: ClamAV, upload malware scanning, IP reputation, scheduled SSL monitoring or alert emails.
