# InfraSecure API Security Review

## Scope and outcome

Reviewed the Flask API authentication and public health behavior, CORS, request
handling, webhook authentication, error/log handling, expensive operations,
and state-changing infrastructure endpoints. The API remains intended for
loopback-only use; this review does not authorize public exposure.

The findings below were addressed in this change except for the documented
browser API-key exposure, which is an architectural limitation of a static
shared key used by a browser client.

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | `backend/app/__init__.py` | 174-228 | Expensive API operations had no per-route rate limit, permitting repeated inference, search, monitoring, and simulation requests. | 8/10 |
| 2 | 🟡 MEDIUM | `backend/app/core/config.py` | 34 | Requests had no configured maximum body size, permitting unnecessarily large payloads to consume memory. | 9/10 |
| 3 | 🟡 MEDIUM | `backend/app/api/splunk_routes.py` | 218-252 | The alert callback relied only on the API-wide key instead of having independent webhook authentication. | 8/10 |
| 4 | 🟡 MEDIUM | `backend/app/services/splunk_service.py` | 132-142, 172-187 | Search-job IDs were interpolated into Splunk REST paths without strict validation. | 8/10 |
| 5 | 🟡 MEDIUM | `frontend/js/api.js` | 13-25, 39-48 | The shared API key is retained in `sessionStorage` and is readable by same-origin JavaScript, including injected or compromised dashboard code. | 9/10 |
| 6 | 🟠 HIGH | `infrastructure/Vagrantfile`, `infrastructure/multi-machine/Vagrantfile`, `backend/app/services/managed_vm_service.py` | 11, 37, 15-46 | A writable repository mount exposed backend secrets and let a guest alter the host PowerShell provisioner launched with the API key in its environment. | 9/10 |

## Findings, fixes, and regression tests

### 1. Expensive operations were not rate limited — addressed

**Evidence:** The Flask request lifecycle did not cap repeated requests to
inference, Splunk search, evaluation, monitoring, or simulation endpoints.

**Fix:** Added per-client/per-route fixed-window limits and `429` responses with
`Retry-After`. Current limits are configured in
[`backend/app/core/config.py`](../backend/app/core/config.py) and applied in
[`backend/app/__init__.py`](../backend/app/__init__.py).

**Regression tests:** `test_expensive_routes_are_rate_limited_per_client_and_route`
and `test_rate_limit_window_expires` in `tests/test_api_auth.py`.

**Residual limitation:** Counters are process-local. They do not coordinate
across multiple worker processes or hosts; use a shared limiter if the service
ever moves beyond its current loopback, single-instance deployment.

### 2. Request bodies were unbounded — addressed

**Evidence:** The Flask application did not set a maximum request size.

**Fix:** Configured a 2 MiB limit and a stable JSON `413` response in
[`backend/app/core/config.py`](../backend/app/core/config.py) and
[`backend/app/__init__.py`](../backend/app/__init__.py).

**Regression test:** `test_oversized_request_body_returns_a_stable_json_error`
in `tests/test_api_auth.py`.

### 3. Webhook authentication was not independent — addressed

**Evidence:** A callback authenticated only through the global API-key hook,
so the callback had no separately rotatable credential.

**Fix:** The SSH alert callback now requires a distinct
`X-InfraSecure-Webhook-Token` of at least 32 characters, checks it with
`hmac.compare_digest`, and keeps its loopback-client check. The callback
returns `503` when no token is configured. See
[`backend/app/api/splunk_routes.py`](../backend/app/api/splunk_routes.py) and
[`backend/.env.example`](../backend/.env.example).

**Regression tests:** Missing/wrong-token, unconfigured-token, and non-loopback
tests in `tests/test_splunk_response_service.py`.

### 4. Splunk search IDs were not constrained — addressed

**Evidence:** Search IDs were used in REST URLs after being received from an API
route, without a strict format check.

**Fix:** Validate IDs against an anchored, length-limited allowlist before
constructing status or results URLs in
[`backend/app/services/splunk_service.py`](../backend/app/services/splunk_service.py).

**Regression test:** `test_splunk_search_ids_are_rejected_before_path_construction`
in `tests/test_api_auth.py` covers traversal, path/query delimiters, and
overlong IDs.

### 5. Browser-held API key is exposed to same-origin JavaScript — residual

**Evidence:** The dashboard stores the shared API key in tab-scoped
`sessionStorage` and sends it in `X-API-Key`. `sessionStorage` limits
persistence compared with `localStorage`, but it is not a secret store: any
same-origin script can read and use the key. An XSS or compromised dashboard
dependency could therefore exercise the broad authority of that key.

**Disposition:** This cannot be made confidential by changing browser storage
alone. Keep the dashboard and API loopback-only, protect the dashboard against
XSS, and do not treat the browser key as a boundary against same-origin script
compromise. For multi-user or remotely reachable use, replace the shared key
with a backend-held credential or short-lived, user-scoped authentication.

### 6. Guest VMs could access and alter the host project tree — addressed

**Evidence:** Both Vagrant configurations mounted the repository into each
guest with write access. The project includes `backend/.env`, and the host
dashboard launches `Invoke-InfraSecureProvision.ps1` with PowerShell's
`-ExecutionPolicy Bypass` and `INFRASECURE_API_KEY` in its process environment.
A guest able to modify the mounted script could therefore target the host
provisioner and its credential.

**Fix:** Both Vagrantfiles now disable synced folders. Guest setup is inline;
the multi-machine configuration transfers only the selected SSH public key,
and Ansible's `copy`/`template` tasks transfer their specific role assets from
the controller when used. Repository searches found no remaining guest-side
reader of `/workspace/IT-Infrastructure-Platform`, so no broad or replacement
project copy is needed. Before launching the managed provisioner, the backend
validates a combined SHA-256 of the script and its imported helper module
against the committed
`infrastructure/multi-machine/provisioner.sha256` and refuses to start on a
missing, malformed, or mismatched digest.
Existing guests must be reloaded for Vagrant to detach any previously mounted
folder; editing the configuration alone does not change a running VM.

**Regression tests:** `test_vagrant_shared_folder_security.py` parses the
synced-folder declarations in both Vagrantfiles and rejects active shares of
the repository root or known `.env` locations. The managed VM service tests
verify that a checksum mismatch prevents process launch and that modifications
to the imported helper module invalidate the combined digest.

## Controls verified

- Every registered `/api/*` method except CORS `OPTIONS` requires
  `X-API-Key`; missing and incorrect values receive `401`. Comparison uses
  `hmac.compare_digest`. In non-test mode, `SECRET_KEY` and the API key must
  contain at least 32 characters and cannot be left at their example values.
- `/health` is public and returns only health/database connection status. Its
  failure response does not return exception details.
- CORS allows only the configured localhost dashboard origins and the
  required API-key header. An unconfigured origin receives no
  `Access-Control-Allow-Origin` header.
- Request bodies are capped at 2 MiB. API 404/405 responses use stable JSON
  errors and preserve the `Allow` header. Request completion logs include a
  request ID, route, and status; application logging redacts configured
  credentials and common secret assignments.
- The Splunk callback remains loopback-only and independently authenticated.
  Existing response validation, approval behavior, and execution defaults were
  preserved.
- Controlled simulation and managed-VM destruction retain their loopback and
  target/confirmation checks. Local-only Ollama configuration and disabled by
  default automated response behavior were not weakened.
- Snapshot force-cleanup also rejects non-loopback callers. Generic recovery
  log updates cannot mark post-restore checks as verified or reset a failed
  recovery to pending.
- Splunk REST and HEC URLs require HTTPS, except for HTTP loopback URLs.
  Credentials in URLs, query strings, and fragments are rejected. TLS
  certificate verification cannot be disabled; a configured CA bundle remains
  supported.

## Additional targeted hardening findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | `backend/app/api/attack_run_routes.py` | 437-451 | The force-cleanup endpoint could trigger VM restoration without the loopback-client check required by other recovery actions. | 9/10 |
| 2 | 🟠 HIGH | `backend/app/api/recovery_routes.py` | 171-186, 369-393 | Generic recovery updates could forge `post_restore_verified` or reset a failed recovery to pending, bypassing the simulation safety gate. | 9/10 |
| 3 | 🟡 MEDIUM | `backend/app/services/splunk_service.py`, `backend/app/services/splunk_hec_service.py` | 38-88, 92-100; 30-31 | Splunk service URLs accepted remote cleartext HTTP, and a configuration flag could disable TLS certificate verification while sending credentials or HEC tokens. | 9/10 |
| 4 | 🟡 MEDIUM | `backend/app/__init__.py` | 114-139 | Short non-example Flask secrets and API keys were accepted in non-test deployments. | 8/10 |
| 5 | 🟡 MEDIUM | `frontend/js/api.js` | 19-34 | The shared API key is held in session storage and can be read by same-origin JavaScript, including compromised dashboard code. | 9/10 |

Findings 1-4 are addressed in the current hardening pass. Finding 5 remains a
documented limitation of a static browser dashboard using a shared API key;
changing it requires a different authentication architecture. Regression tests
cover non-loopback cleanup, forged recovery verification, recovery-state
transitions, TLS enforcement, Splunk URL validation, and production secret
length checks.

## Recommendations and trust boundary

- Keep the API bound to loopback and the dashboard on the configured localhost
  origins. The shared API key is available to same-origin dashboard JavaScript;
  it does not protect against a compromised dashboard script.
- Do not place an externally reachable reverse proxy in front of this API.
  Recovery checks use the direct peer address; a local proxy can make remote
  requests appear to originate from loopback unless the network boundary is
  independently enforced.
- Rate-limit counters are in-process and per-client. Use a shared limiter and
  a separately reviewed authentication model before any multi-worker or
  remotely reachable deployment.
- Configuration of a valid HTTPS Splunk hostname remains an operator trust
  decision; certificate verification is enabled, and custom CA bundles are
  supported.

## Validation

- CI-equivalent unit suite with coverage: 619 passed, 1 integration test
  deselected; 80.67% total coverage.
- Focused security regression tests: 99 passed.
- Pyflakes: passed on `backend/app`, `backend/scripts`, `tests`, and the
  project's training source files, excluding virtual environments.
- Bandit: no medium or high findings (`bandit -r backend -ll`, excluding the
  backend virtual environment).
- `pip-audit`: no known vulnerabilities after aligning local pip with the
  repository's CI-pinned version; `pip check` reported no broken requirements.
- `git diff --check`: passed.
- The PostgreSQL migration integration test was not rerun because it operates
  on the configured database. The test's fallback secrets were updated to meet
  the new startup requirement.
