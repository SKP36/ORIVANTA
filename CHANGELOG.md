# Changelog

## 1.1.0 — Watchtower and import workflow
- Added Orivanta Watchtower with configurable failure-rate, failed-value and pending-backlog rules.
- Added persistent alert history, acknowledgement state and per-account rule configuration.
- Added CSV file picker alongside pasted CSV input, with BOM handling, size validation and import progress feedback.
- Added automated tests for Watchtower logic, rule validation, alert acknowledgement, CSV API import and parallel cross-account isolation.
- Replaced shared mutable active-tenant request state with request-local AsyncLocalStorage context to prevent overlapping requests from sharing tenant context.
- Updated app, API and package version to 1.1.0.

## 1.0.0 — Orivanta identity and Signal Map
- Rebranded the user-facing application as Orivanta with a new product story, wordmark, favicon, typography and warm-paper / signal-lime visual system.
- Reframed navigation around Signal Overview, Decision Room, Signal Map, Workspace Admin and Saved Canvases.
- Added Signal Map, a four-stage dataset → outcome → concentration → next-move view grounded in the current account's transaction data.
- Added explicit evidence boundaries that distinguish observations, descriptive associations and recommendations.
- Updated product documentation, email branding, authenticator issuer and health endpoint identity.
- Preserved existing API routes and legacy storage identifiers for compatibility.

## 10.0.0 — Decision Intelligence foundation
- Decision Room with structural data quality profiling and descriptive failure concentration analysis.
- What-if scenario calculations with explicit assumptions and saved scenario history.
- Executive decision brief and persistent action plans.

## 9.0.0 — Platform foundations
- Multi-intent objective planning, customer lifecycle heuristics, baseline forecast validation, MFA, email workflows, organization membership, webhooks and PostgreSQL normalized analytics.
