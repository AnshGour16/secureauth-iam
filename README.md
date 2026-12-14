# SecureAuth — Full-Stack Authentication & RBAC Platform

A full-stack authentication and identity management project built with **Node.js, Express, MongoDB Atlas (Mongoose), JWT, bcrypt, and Nodemailer**. It includes a multi-page vanilla JavaScript frontend, role-based access control, an administrator console, hashed OTP-based password recovery, email verification, admin invitations, an append-only audit trail, user-facing device management, and Swagger/OpenAPI documentation.

[![CI](https://github.com/AnshGour16/secureauth-iam/actions/workflows/ci.yml/badge.svg)](https://github.com/AnshGour16/secureauth-iam/actions/workflows/ci.yml)

The live deployment is a **portfolio demo**. Demo accounts are intentionally public and read-only; do not treat the demo database as a place for real personal data.

---

## Live demo

- **Landing page:** https://authentication-system-gules.vercel.app/
- **API console:** https://authentication-system-gules.vercel.app/docs
- **Swagger/OpenAPI reference:** https://authentication-system-gules.vercel.app/api-docs
- **Demo admin:** `admin@demo.com` / `AdminPass123!` (read-only)
- **Demo user:** `user@demo.com` / `UserPass123!` (read-only)

Demo accounts cannot change passwords, edit profiles, or perform admin mutations. Register your own account to exercise the write flows.

---

## Features

### Authentication
- Registration with server-side password policy (8+ characters, upper, lower, number, symbol).
- bcrypt hashing with cost factor 12.
- JWT access tokens (15m) with a `tokenVersion` claim.
- Rotating refresh sessions: opaque 7-day tokens hashed at rest, delivered in an httpOnly `SameSite=Strict` cookie scoped to `/api/auth`.
- Reuse detection with a short grace window for concurrent tabs; password resets, password changes, role changes, and suspensions revoke refresh sessions.
- The access token is held in memory only; the refresh cookie restores the session after navigation.
- Account lockout after 5 consecutive failed logins (15 minutes).
- Login history with IP address, device, timestamp, and success/failure status.
- OTP-based password recovery with a 10-minute expiry, single-use codes, and a 5-attempt limit.
- OTPs are stored only as HMAC-SHA256 digests in a dedicated `OtpToken` collection with a TTL index; the user document never holds a code.
- Email verification links (24-hour expiry, SHA-256 hashed at rest) with resend support. Enforcement defaults to on in production and is controlled by `EMAIL_VERIFICATION_REQUIRED`.
- User-facing device management: list active refresh sessions, identify the current browser, revoke one device, or sign out every other device.
- Distributed, MongoDB-backed rate limiting shared across serverless instances.
- Generic password-recovery and verification responses to prevent account enumeration.
- Server-side rejection of HTML delimiters in names and email addresses.

### Authorization
- Public registration always creates a `user`; the API ignores any `role` supplied by the client.
- Additional admins are provisioned through single-use email invitations (7-day expiry, revocable). The first administrator still comes from the trusted seed/CLI path.
- Every protected request re-loads the user from MongoDB. Role, active status, and `tokenVersion` are read from the database, not trusted from the JWT.
- Demotions, suspensions, deletions, password changes, and password resets invalidate existing tokens immediately.
- Read-only demo accounts are enforced by middleware.

### Frontend pages
- `/` — landing page and live feature overview.
- `/login` — sign-in with demo credential autofill and lockout feedback.
- `/register` — account creation with a live password-strength meter. No role selector: all public sign-ups are standard users.
- `/forgot-password` — three-step OTP reset wizard.
- `/verify-email` — consumes verification links and requests new ones.
- `/accept-invite` — validates an admin invitation and creates the invited account.
- `/dashboard` — profile settings, password change, active-device revocation, JWT inspector, protected-endpoint tester, and login history.
- `/admin` — KPI cards, searchable user directory, role/status controls, deletion, invitation management, and the immutable audit trail.
- `/docs` — interactive API console that can execute requests against the live backend.
- `/api-docs` — self-hosted Swagger UI generated from `/api/docs.json`.

### Security headers and API behavior
- Helmet with a strict Content-Security-Policy (`script-src 'self'`, no inline scripts), frame denial, referrer policy, and MIME sniffing protection.
- Security headers for static pages via `vercel.json` (including HSTS on Vercel).
- CORS allowlist via `CORS_ORIGINS`; same-origin by default.
- JSON 404 responses for unknown `/api/*` routes.
- 20 KB JSON/urlencoded payload cap.
- Input type checks that reject NoSQL operator injection.
- Escaped output for every value rendered into HTML.
- Swagger UI assets are served locally from `/vendor/swagger-ui`, so the strict `script-src 'self'` policy does not need a CDN exception.
- Health endpoint that never exposes the database host or connection string.

---

## Tech stack

| Layer | Technology |
| :--- | :--- |
| Backend | Node.js, Express 5 |
| Database | MongoDB Atlas or local MongoDB via Mongoose |
| Auth & RBAC | `jsonwebtoken`, `bcrypt`, custom middleware |
| Email | Nodemailer (SMTP) |
| Frontend | HTML5, CSS, vanilla JavaScript, Bootstrap Icons |
| Tests | Jest, Supertest |
| Deployment | Vercel serverless (`api/index.js`, `vercel.json`) |

---

## Project structure

```text
Authentication-Project/
├── .github/workflows/ci.yml      # Unit + integration tests against MongoDB 7
├── api/
│   └── index.js                  # Vercel serverless entry point
├── backend/
│   ├── config/db.js              # MongoDB connection
│   ├── controllers/
│   │   ├── authController.js     # Register, login, verification, OTP, sessions
│   │   └── adminController.js    # Stats, users, invitations, audit queries
│   ├── middleware/
│   │   ├── authMiddleware.js     # JWT + database-backed authorization
│   │   ├── roleMiddleware.js     # RBAC role checks
│   │   ├── demoMiddleware.js     # Read-only demo guard
│   │   └── rateLimiter.js        # MongoDB-backed distributed rate limiting
│   ├── models/
│   │   ├── User.js               # User schema and serialization rules
│   │   ├── RefreshToken.js       # Hashed refresh sessions with TTL index
│   │   ├── OtpToken.js           # Hashed password-reset codes
│   │   ├── EmailVerificationToken.js
│   │   ├── Invitation.js         # Single-use admin invitations
│   │   ├── AuditLog.js           # Append-only audit collection
│   │   └── RateLimitCounter.js   # Distributed limiter counters
│   ├── routes/
│   │   ├── authRoutes.js
│   │   └── adminRoutes.js
│   ├── scripts/
│   │   └── purge-non-demo.js     # Guarded cleanup of non-demo accounts
│   ├── tests/
│   │   ├── unit/
│   │   └── integration/          # Gated; requires a disposable database
│   ├── utils/
│   │   ├── auditLog.js           # Append-only event writer
│   │   ├── emailVerification.js  # Hashed verification links
│   │   ├── escapeHtml.js
│   │   ├── invitation.js         # Invitation tokens and URLs
│   │   ├── mongoRateLimitStore.js
│   │   ├── otp.js                # HMAC-hashed OTP issue/verify
│   │   ├── passwordPolicy.js
│   │   ├── refreshToken.js       # Cookie options and rotation helpers
│   │   ├── sendEmail.js
│   │   └── token.js
│   ├── openapi.js                # OpenAPI 3.0 specification
│   ├── seed.js                   # Demo account provisioning
│   ├── server.js                 # Express app and static routing
│   └── .env.example
├── public/                       # Single source of truth for the frontend
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── forgot-password.html
│   ├── verify-email.html
│   ├── accept-invite.html
│   ├── dashboard.html
│   ├── admin.html
│   ├── docs.html
│   ├── swagger.html
│   ├── robots.txt
│   ├── sitemap.xml
│   ├── style.css
│   ├── vendor/swagger-ui/        # Self-hosted Swagger UI assets (CSP-safe)
│   └── js/
├── package.json
├── vercel.json
└── README.md
```

---

## Setup

### 1. Prerequisites
- Node.js 20.19+ (22 LTS recommended)
- MongoDB Atlas account or a local MongoDB server

### 2. Install

```bash
git clone https://github.com/AnshGour16/secureauth-iam.git
cd secureauth-iam
npm install
cd backend
npm install
```

### 3. Configure environment

Copy `backend/.env.example` to `backend/.env` and fill in at least:

```env
NODE_ENV=development
MONGO_URI=mongodb+srv://<username>:<password>@<cluster>/authentication_db
JWT_SECRET=<long-random-secret>
EMAIL_USER=<smtp-user>
EMAIL_PASS=<smtp-app-password>
```

Generate a JWT secret with:

```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

Optional settings:

| Variable | Purpose |
| :--- | :--- |
| `APP_URL` | Public origin used in verification and invitation email links; falls back to the request host |
| `CORS_ORIGINS` | Comma-separated extra allowed origins; same-origin by default |
| `DEMO_READ_ONLY` | `true` (default) blocks mutations for demo accounts |
| `EMAIL_FROM_NAME` | Display name recipients see; defaults to `SecureAuth` |
| `EMAIL_FROM` | Sender address; defaults to `EMAIL_USER`. Use a verified sender when switching providers |
| `EMAIL_REPLY_TO` | Optional Reply-To address; defaults to the sender address |
| `EMAIL_MAX_ATTEMPTS` / `EMAIL_RETRY_DELAY_MS` | Transient SMTP retry policy; defaults to 2 attempts with a 600 ms base delay |
| `EMAIL_VERIFICATION_REQUIRED` | Enforce email verification at login. Defaults to `true` in production and `false` in development |
| `JWT_EXPIRES_IN` | Access-token lifetime, default `15m` |
| `JWT_SECRET_PREVIOUS` | Previous signing secret accepted during zero-downtime rotation |
| `OTP_HASH_SECRET` | Pepper for HMAC-hashed reset codes; falls back to `JWT_SECRET` |
| `REFRESH_TOKEN_DAYS` | Refresh-session lifetime in days, default `7` (max `30`) |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_SECURE` | Override Gmail SMTP, for example to use Brevo, Resend, SendGrid, or Postmark |
| `SEED_ADMIN_EMAIL` / `SEED_ADMIN_PASSWORD` | Override demo admin credentials |
| `SEED_USER_EMAIL` / `SEED_USER_PASSWORD` | Override demo user credentials |

Rate-limit counters are stored in MongoDB, so no Redis or Upstash credentials are required.

### 4. Seed demo accounts

```bash
npm run seed
```

The seed script creates or updates:

- the two read-only demo login accounts, and
- eight fake directory users (`@example.com`) with synthetic login history, one suspended account, and one locked account, so the admin table and audit log are populated.

Every seeded account is flagged `isDemo`, so the public demo admin sees only demo data. The script never deletes other users and never creates a real administrator. Run it against a development or demo database, not a production dataset containing real personal data.

### 5. Clean a demo database

A deployment that was used before demo isolation can still contain non-demo accounts. Remove them before sharing the link:

```bash
cd backend
npm run purge:non-demo
```

That is a dry run: it prints totals and masked sample emails and changes nothing. When the output is correct, apply it:

```bash
# macOS / Linux
PURGE_CONFIRM=DELETE_NON_DEMO_USERS npm run purge:non-demo -- --apply

# PowerShell
$env:PURGE_CONFIRM='DELETE_NON_DEMO_USERS'; npm run purge:non-demo -- --apply
```

The script refuses to touch accounts flagged `isDemo: true`, requires both `--apply` and the confirmation value, and never runs without `MONGO_URI`. **Back up the database first.** Afterwards, run `npm run seed` to restore the synthetic directory.

### 6. Run

```bash
npm run dev
```

Pages:

- `http://localhost:5000/`
- `http://localhost:5000/login`
- `http://localhost:5000/register`
- `http://localhost:5000/forgot-password`
- `http://localhost:5000/dashboard`
- `http://localhost:5000/admin`
- `http://localhost:5000/docs`

---

## Tests

Run the unit suite (no database required):

```bash
cd backend
npx jest tests/unit
```

Integration tests are skipped by default and refuse to run unless both variables point at a **disposable** database:

```bash
RUN_INTEGRATION_TESTS=true MONGO_URI_TEST=mongodb://127.0.0.1:27017/secureauth_test npx jest tests/integration
```

The integration suite never reads `MONGO_URI`, so it cannot accidentally touch the production Atlas cluster.

CI runs both suites on every pull request and on `main` via `.github/workflows/ci.yml`, with a disposable MongoDB 7 service container. That means the HTTP-level flows (registration, login, OTP reset, email verification, invitations, device revocation, token rotation, demo isolation) are exercised against a real database, not just mocks.

Coverage focuses on:

- registration ignoring client-supplied roles
- password policy enforcement
- bcrypt cost
- JWT `tokenVersion` and database-backed roles
- demoted/suspended users losing access
- demo read-only enforcement
- refresh-cookie rotation, replayed-token rejection, logout revocation
- hashed OTP storage, expiry, and attempt limits
- email verification gating and single-use links
- invitation creation, acceptance, reuse rejection, and revocation
- device/session listing and revocation
- append-only audit-log enforcement
- distributed rate-limit store behavior
- HTML escaping
- JSON 404s and security headers

---

## API reference

### Public (`/api/auth`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/register` | Create a standard user account (starts unverified when enforcement is on) |
| `POST` | `/login` | Authenticate; returns an access token and sets the refresh cookie |
| `POST` | `/refresh` | Rotate the refresh cookie and mint a new access token |
| `POST` | `/logout` | Revoke the refresh session and clear the cookie |
| `POST` | `/forgot-password` | Request a 6-digit OTP (generic response) |
| `POST` | `/verify-otp` | Verify an OTP |
| `POST` | `/reset-password` | Reset the password with a valid OTP |
| `POST` | `/verify-email` | Consume an email-verification link |
| `POST` | `/resend-verification` | Request a new verification link (generic response) |
| `GET` | `/invitation?token=` | Inspect an invitation |
| `POST` | `/accept-invite` | Accept an invitation and create the invited account |

### Authenticated (`/api/auth`, Bearer token)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/profile` | Current profile metadata |
| `PUT` | `/profile` | Update display name |
| `POST` | `/change-password` | Change password and receive a fresh token |
| `GET` | `/sessions` | Active refresh sessions and recent login history |
| `DELETE` | `/sessions/:id` | Revoke one device session |
| `POST` | `/sessions/revoke-others` | Sign out every other device |

Both `/login` and `/refresh` set the `refreshToken` cookie. The dashboard keeps the returned access token in memory and silently refreshes it on a 401.

### Admin (`/api/admin`, role `admin`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/stats` | KPI counts, including unverified users and pending invitations |
| `GET` | `/users` | User directory (`?search=`) |
| `PATCH` | `/users/:id/role` | Promote/demote a user |
| `PATCH` | `/users/:id/status` | Activate/suspend a user |
| `DELETE` | `/users/:id` | Delete a user |
| `GET` | `/audit-logs` | Immutable audit events (`?event=&status=&limit=`) |
| `GET` | `/invitations` | List invitations (`?status=`) |
| `POST` | `/invitations` | Email a single-use invitation |
| `DELETE` | `/invitations/:id` | Revoke a pending invitation |

Demo accounts receive `403 demoReadOnly` on role, status, delete, invitation, profile-update, change-password, and session-revocation routes.

A full machine-readable OpenAPI 3.0 specification is served at `/api/docs.json` and rendered by the self-hosted Swagger UI at `/api-docs`.

---

## Security decisions and trade-offs

- **Access tokens in memory, refresh tokens in httpOnly cookies.** The 15-minute access token is never persisted, so XSS cannot read a long-lived credential from `localStorage`. The 7-day refresh token is an opaque random value stored only as a SHA-256 hash and scoped to `/api/auth` with `HttpOnly`, `SameSite=Strict`, and `Secure` in production. Rotation plus reuse detection limits the value of a stolen cookie. The remaining trade-off is CSRF protection relies on `SameSite=Strict` plus same-origin CORS; a dedicated CSRF token would be the next step if the cookie scope ever widens.
- **Database-backed authorization.** Each protected request performs an indexed `findById`. This is slightly more expensive than trusting the token, but it makes demotions and suspensions effective immediately.
- **bcrypt cost 12.** Chosen to balance resistance to offline cracking with serverless CPU limits.
- **Distributed rate limiting without extra infrastructure.** `express-rate-limit` uses a MongoDB-backed store with atomic upserts, TTL-expired counters, and namespaced keys. This works across Vercel lambdas without Upstash/Redis credentials. The trade-off is that each counted request performs a database round trip; limits are deliberately generous to keep that cheap.
- **Hashed one-time secrets.** Password-reset OTPs are stored as HMAC-SHA256 digests in a dedicated TTL collection, capped at five attempts, and consumed on use. Email-verification and invitation tokens are stored as SHA-256 digests; the raw value exists only in the email link. A database read therefore cannot reveal a usable code or link.
- **Email verification is configurable.** It defaults to required in production and off in development so local flows stay quick. Whether verification is enforced is recorded per account via `emailVerified`, and demo/legacy accounts default to verified to avoid lockouts.
- **Append-only audit log.** Authentication and administrative events are written to a separate `AuditLog` collection. Model-level `updateOne`, `deleteOne`, and related mutations are blocked by middleware; retention is managed at the database level by an operator, not by the API.
- **Zero-downtime JWT rotation.** `verifyToken` accepts `JWT_SECRET_PREVIOUS` as a fallback, so the signing secret can be rotated without signing every user out. Keep the previous secret for 30 minutes (two access-token lifetimes) before removing it.
- **Demo isolation.** Demo accounts are flagged in the database and blocked by middleware. The demo database should still contain only fake data.

---

## Known limitations

All v1.1 roadmap items are implemented. Production SMTP delivery was re-verified on 2026-12-14, and zero-downtime JWT rotation was verified on 2026-12-09. What remains is operational rather than code:

- **Email deliverability depends on the configured SMTP provider.** Gmail SMTP (`smtp.gmail.com:465`) is the default; `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, and `EMAIL_FROM` switch to a transactional provider with a verified sender. If the App Password is revoked or replaced, mail fails until the Vercel environment variable is updated and the project is redeployed. Failed reset emails are recorded as `auth.password_reset_email_failed` audit events and logged with SMTP response codes; production responses remain generic to prevent account enumeration. No application can guarantee inbox placement, so check Spam, Promotions, and All Mail if a message is missing.
- **JWT rotation is an operator task.** The code supports `JWT_SECRET_PREVIOUS`; rotating the Vercel environment variables requires account access. Keep the previous secret for 30 minutes, then remove it and redeploy.
- **Audit retention is manual.** The collection is append-only by design; pruning old events is an operator task (database-level), not an API feature.
- **CSRF relies on `SameSite=Strict`.** This is sufficient for the current same-origin cookie scope. A dedicated CSRF token would be needed if cookie paths or allowed origins are widened.
- **The public demo is read-only.** Demo accounts intentionally cannot exercise email verification, invitations, or device revocation against production. Use a disposable local database for those flows.

---

## License

ISC.
