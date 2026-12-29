# Dynamic Website Inspection — Security Design

## Status
Proposed implementation design. Dynamic inspection is not enabled by this document.

## Goal
Extend LOCK-IT's bounded static HTML inspection with browser-rendered evidence: final URL, redirect chain, page title and visible text, form metadata, script origins, network destinations, screenshot, and browser console/runtime errors.

The browser must treat every submitted website as hostile. A browser context is useful for per-scan state isolation, but it is not a network security boundary.

## Required architecture
1. Keep URL parsing and initial SSRF validation in the FastAPI API.
2. Send only the normalized URL and a generated scan ID to a dedicated browser worker. Do not send API keys, cookies, user credentials, or application secrets.
3. Run the browser worker in a separate container or isolated runtime, as a non-root user, with Chromium's sandbox enabled and a restrictive seccomp profile.
4. Force all browser egress through a dedicated policy-enforcing proxy. The worker must have no direct outbound network route that bypasses this proxy.
5. The proxy must resolve every hostname, reject non-public destinations (loopback, private, link-local, metadata, multicast, reserved, CGNAT, IPv6 ULA and IPv4-mapped IPv6), pin the validated address for the connection, and repeat validation for every redirect and new request. DNS validation followed by an ordinary browser connection is insufficient because of DNS rebinding.
6. Deny access to internal services and cloud metadata at the network layer as well as in application validation. Do not rely on Playwright routing as the only SSRF control.
7. Expose the worker only on a private authenticated network. Never publish a Playwright debugging or server endpoint to the public internet.

## Browser policy
- Create a fresh, non-persistent browser context for every scan.
- Disable service workers so request interception cannot be bypassed through them.
- Never submit forms, click payment/login/consent buttons, enter data, grant permissions, or download files.
- Block popups, WebSockets, downloads, and non-essential protocols.
- Allow only bounded HTTP/HTTPS navigation through the policy proxy.
- Apply hard limits to navigation time, total scan time, redirects, request count, response size, CPU, memory, and concurrent scans.
- Close the context and browser resources after each scan, including on exceptions.
- Do not persist cookies, local storage, page bodies, or screenshots unless the product's privacy policy explicitly describes retention and the user has consented.

## Evidence and verdicts
Return structured observations, not an unqualified safe/unsafe claim:
- requested URL, final URL, and validated redirect chain
- HTTP status and content type
- page title and bounded visible-text excerpt
- form action origins and field types (never field values)
- script origins and bounded network destination metadata
- screenshot reference, if enabled and retained under the privacy policy
- inspection status, limitations, and collection timestamp

Dynamic observations must be labelled as observed evidence. A missing signal is not proof that a site is safe. Browser errors, blocked requests, timeouts, or unavailable worker capacity must produce an explicit incomplete/unavailable result, not a clean verdict.

## Rollout plan
### Stage 1 — Worker and network boundary
- Provision a dedicated worker runtime and egress proxy.
- Verify proxy enforcement and network-level deny rules with SSRF regression tests.
- Confirm the browser cannot reach localhost, private networks, link-local addresses, cloud metadata, or redirect to them.

### Stage 2 — Browser evidence collection
- Implement per-scan contexts, request/response telemetry, form metadata, script origins, screenshot capture, and strict resource limits.
- Add deterministic tests using controlled local fixtures and a fake policy proxy. Tests must not require visiting real malicious websites.

### Stage 3 — API integration
- Add an opt-in dynamic-inspection setting, worker authentication, typed response schema, rate limits, queue/concurrency controls, and clear unavailable states.
- Preserve static inspection as a fallback when dynamic inspection is disabled or unavailable.

### Stage 4 — Frontend
- Display observed redirects, forms, scripts, external destinations, and screenshot evidence.
- Clearly distinguish verified observations, heuristic signals, and uninspected areas.

## Acceptance criteria
- No direct browser egress bypasses the policy proxy.
- Every outbound hostname and redirect is checked and connected using a pinned public address.
- Internal, private, link-local, metadata, CGNAT, and IPv6 local destinations are unreachable from the worker.
- Service workers, downloads, form submissions, popups, and WebSockets are disabled or blocked.
- Per-scan browser state is destroyed after completion.
- Time, memory, response-size, redirect, and request-count limits are enforced.
- The API never treats an incomplete dynamic scan as a clean result.
- Existing static inspection and URL-analysis tests continue to pass.