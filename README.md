# ORIVANTA — Decision Intelligence Workspace

**Clear signals. Traceable decisions. Measurable follow-through.**

Orivanta is an adaptive business decision workspace built around a simple workflow: understand an objective, inspect the available evidence, test assumptions, and turn a chosen response into trackable work.

This release rebrands and extends the WebMorph / MorphOS codebase. The application name, visual identity and user-facing language are now Orivanta; existing API routes and some internal storage identifiers remain compatible with the previous codebase.

> Brand note: Orivanta is a working product name. Complete trademark, company-name and domain clearance before public commercial launch.

## Run locally on Windows

Requirements: Node.js 20 LTS recommended (Node 18+ supported), npm. PostgreSQL is recommended for multi-user deployments; local JSON storage is for development and single-instance evaluation.

1. Extract the project and open the `Orivanta` folder in VS Code.
2. Open Terminal → New Terminal.
3. Install dependencies and create the environment file:

```powershell
npm install
Copy-Item .env.example .env
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Copy the generated value into `.env` as `SESSION_SECRET=...`. Never commit or share `.env`.

4. Verify and run:

```powershell
npm run check
npm test
npm start
```

Open `http://localhost:4173`. A sample CSV is included at `samples/orivanta-demo-transactions.csv` for testing the import flow.

## Product areas

### 0. Orivanta Watchtower (new in 1.1.0)
A persistent, account-scoped threshold monitor inside Decision Room. It evaluates failure rate (minimum sample size), failed INR value exposure and pending-record backlog. Operators can enable/disable each rule, change its threshold, evaluate on demand and acknowledge alerts. Alert state and rule settings are stored with the account. This is dataset-based monitoring on page load/manual evaluation; it is not a continuously running external monitoring service or push-notification system.

### 1. Signal Overview
A concise view of the current dataset: transaction value, success rate, failed records, customer count, daily recorded value, outcome mix and recent events.

### 2. Objective Composer
Describe the work in natural language. The intent engine selects a reviewed set of workspace modules and orders them around the objective. Optional LLM planning requires `OPENAI_API_KEY`. The interface is assembled from a component registry; it does not execute arbitrary AI-generated frontend code.

### 3. Record Explorer
Search, filter, add, update, delete, import and export transaction records. CSV import accepts a selected `.csv` file or pasted CSV text. Customer and amount are required fields; status, reason, region, channel, currency, ID and timestamp are optional. File uploads are limited to 900 KB by the UI and currency must be INR.

### 4. Customer Signals
Summarizes customer activity and transaction outcomes. Risk and lifecycle scores are explainable heuristics, not calibrated probabilities or a substitute for a trained churn model.

### 5. Business Intelligence
Provides transaction trends, operational summaries, customer lifecycle indicators and baseline forecast comparisons. Forecasting compares naive and linear baselines with rolling-origin backtesting; it is not a validated production ML forecast.

### 6. Decision Room
- Structural data quality profiling.
- Descriptive failure concentration by reason, region and channel.
- What-if scenario calculations with visible assumptions.
- Executive decision briefs.
- Persistent action plans with progress tracking.

Scenario outputs are sensitivity calculations, not predictions or guarantees. Descriptive patterns do not prove causation.

### 7. Signal Map — Orivanta's signature workflow
A traceable four-stage view that connects:

1. **Dataset** — how many records were inspected and how they passed structural checks.
2. **Outcome** — observed success and failure results.
3. **Concentration** — the largest recorded failure groups and supporting counts.
4. **Next move** — the highest-priority recommendation and follow-through status.

The map explicitly separates observations from interpretations and links the next step to the Decision Room. It is generated from the signed-in account's current dataset.

### 8. Workspace Admin
Includes customer lifecycle, rolling-origin forecast validation, integration readiness, organization membership metadata, audit history and account security controls.

### 9. Saved Canvases and Activity Stream
Save and restore composed workspace layouts and inspect recent workspace events.

## Security and account workflows

- Password hashing with Node.js `scrypt`.
- Signed HttpOnly session cookie.
- TOTP authenticator MFA; MFA secrets encrypted at rest using a key derived from `SESSION_SECRET`.
- Email verification and password reset token workflows.
- Token hashes stored rather than raw verification/reset tokens.
- Request rate limits, security headers and same-origin write protections.
- Account-scoped transaction data with request-local tenant context (AsyncLocalStorage), including concurrent-request isolation.

Email delivery requires `RESEND_API_KEY`, `EMAIL_FROM` and `APP_URL`. Set `REQUIRE_VERIFIED_EMAIL=true` to require verified email at login. MFA challenges and rate limits are currently process-local; use shared storage before horizontal scaling.

## Integrations

- Stripe payment-intent webhook ingestion with timestamp-window and HMAC signature validation.
- Shopify webhook ingestion with HMAC signature validation.
- Google Analytics 4 server-to-server reporting using a service account and the GA4 Data API.

Provider secrets are configured through environment variables and are not shown in the UI. Webhook ingestion is currently normalized only for INR records. Validate event mappings against provider sandbox payloads before production use. GA4 currently uses service-account access rather than interactive per-user OAuth.

## Storage and operations

- Local JSON storage for development and single-instance evaluation.
- PostgreSQL storage with normalized transaction, customer, organization, membership, audit and integration tables plus a JSONB compatibility snapshot.
- PostgreSQL `LISTEN/NOTIFY` event distribution between instances.
- `/api/health` and `/api/ready` operational endpoints.
- PostgreSQL TLS certificate verification enabled by default.

## Important limitations before production

This is a development-ready product foundation, not a certified production service. Before public deployment:

1. Complete organization-wide data scoping and enforce role permissions on every data-changing route.
2. Move MFA challenges and rate limiting into shared storage.
3. Add reconnecting PostgreSQL notification listeners and distributed job processing.
4. Add provider sandbox tests, browser E2E tests, load tests and independent security testing.
5. Add structured logs, alerting, backup/restore drills, secret rotation and incident response.
6. Add user-level OAuth flows where integrations require per-user consent.
7. Validate any future ML models against representative historical data and monitor drift.

## Release 1.1.0 additions

- Replaced process-global active-tenant request state with request-local AsyncLocalStorage context, and added concurrent cross-account isolation coverage.

- File-based CSV selection alongside paste-to-import, with UTF-8 BOM handling, file-size checks and visible import status.
- Orivanta Watchtower with configurable threshold rules, persisted alert history and acknowledge workflow.
- Expanded automated coverage for threshold evaluation, rule validation, alert acknowledgement and account isolation.

## Commands

```powershell
npm run check
npm test
npm start
```

## Rebrand architecture

The public product is Orivanta. Existing `/api/*` routes and legacy `wm_` cookie/storage keys are retained to reduce migration risk. Rename those internal identifiers only as part of a planned data migration with backup and rollback support.
