# keybroker

A small Go service that gives CI jobs and other workloads **short-lived, scoped
credentials** in exchange for an OIDC identity token, so they don't need
long-lived secrets.

> **Status: reference implementation.** It was written to show the design and
> the security checks such a service needs. It is not production-hardened, has
> not had an external review, and has never been deployed. See
> [Limitations](#limitations).

---

## Problem

CI pipelines usually reach deploy targets, artifact stores and cloud APIs with
**static secrets** pasted into the CI system: API keys, service-account JSON
keys, personal access tokens. Those secrets:

- live for months or years and are rarely rotated;
- are readable by any workflow that can reference them, including a modified
  workflow on a pull-request branch;
- have no link to *which* repository, branch or environment used them;
- are a common source of leaks (logs, forks, compromised third-party actions).

Most CI platforms can now issue a signed **OIDC token** per job that says who
the job is, for example `repo:acme/payments:environment:production`. keybroker
accepts that token, checks it against a reviewed policy, and returns a token
that is valid for minutes and carries only the scopes that policy allows.
There is no stored secret left to leak, and each credential can be traced to
the job that asked for it.

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant W as Workload (CI job)
    participant I as OIDC issuer (e.g. GitHub)
    participant K as keybroker
    participant D as Downstream service
    W->>I: request ID token (aud=keybroker)
    I-->>W: signed JWT (RS256)
    W->>K: POST /v1/token {subject_token, scopes, audience}
    K->>I: GET JWKS (cached; refreshed on TTL or unknown kid)
    K->>K: verify sig, iss, aud, exp/nbf/iat, jti
    K->>K: per-subject rate limit, replay check
    K->>K: policy: claims -> allowed scopes (deny by default)
    K->>K: mint EdDSA JWT, ttl <= 15m, new jti
    K-->>W: {access_token, scope, expires_in, rule}
    K->>K: audit log (JSON, tokens redacted)
    W->>D: Authorization: Bearer access_token
    D->>K: GET /.well-known/jwks.json (cached)
    D->>D: verify iss, aud, exp, scope
```

```
                    +-----------------------------------------------+
  OIDC JWT  ------> |  keybroker                                    |
  (untrusted)       |                                               |
                    |  global limit -> strict JSON decode           |
                    |    -> oidc.Verifier  <---- JWKS cache <----------- issuer JWKS (https, pinned URL)
                    |    -> per-subject limit                       |
                    |    -> replay cache (iss,jti) until exp        |
                    |    -> policy.Evaluate (first matching rule)   |
                    |    -> mint.Signer (Ed25519)  <---- key file (Secret Manager volume)
                    |    -> backend.Exchanger (mock only, optional) |
                    |    -> audit.Logger (JSON to stdout)           |
                    +-----------------------------------------------+
                          |                          |
                    scoped JWT                /.well-known/jwks.json
```

### Code layout

| Path | What it does |
|---|---|
| `internal/oidc` | Inbound JWT verification and the JWKS cache |
| `internal/policy` | Claim-to-scope rules, deny by default, explanations |
| `internal/replay` | Bounded `(iss, jti)` cache |
| `internal/ratelimit` | Keyed token bucket (standard library only) |
| `internal/mint` | Ed25519 token minting, JWKS publication, key PEM helpers |
| `internal/audit` | JSON audit records and redaction |
| `internal/backend` | `Exchanger` interface for cloud credentials; mock implementation |
| `internal/server` | HTTP handlers, timeouts, size limits |
| `internal/config` | Strict YAML config loading and validation |
| `internal/testissuer` | In-memory OIDC issuer for tests and the demo |
| `cmd/keybroker` | `serve`, `explain`, `genkey` |
| `cmd/fakeissuer` | Demo-only issuer, loopback only |
| `terraform/` | GCP: Cloud Run, Secret Manager, service accounts, Workload Identity Federation |

## Quickstart (local, no cloud)

You need Go 1.24 or newer and `curl`. `jq` or `python3` is optional and only
used for pretty-printing.

```sh
./scripts/demo.sh
```

The script builds both binaries and starts a **demo-only** fake OIDC issuer on
`127.0.0.1:9000` and keybroker on `127.0.0.1:8080`. It then:

1. gets a GitHub-shaped OIDC token for `acme/payments`, `refs/heads/main`, `environment: production`
2. exchanges it for a `deploy:payments` token (rule `payments-deploy-prod`) and decodes it
3. sends the same token again and gets a `401` for the replay
4. asks for `deploy:payments` from a feature branch and gets a `403`, with the per-rule explanation (the demo config turns `expose_deny_reasons` on)
5. asks for read-only access from that branch, which is allowed by the second rule
6. sends a tampered token and gets a `401` (the reason, `bad_signature`, is in the audit log only)
7. prints the JWKS
8. prints the audit log and checks that no token appears in it

Tests:

```sh
go test -race ./...
go vet ./...
staticcheck ./...        # go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
```

You can check policy offline before you deploy it:

```sh
go run ./cmd/keybroker explain -config examples/config.yaml \
  -claims examples/claims-feature-branch.json -scopes deploy:payments
# DENY reason=no_matching_rule
#   - rule "payments-deploy-prod": claim "environment" is missing
#   - rule "org-artifacts-read": scope "deploy:payments" is not granted by this rule
```

## API

`POST /v1/token` with `Content-Type: application/json`. The body is at most
64 KiB, and unknown fields are rejected.

```json
{ "subject_token": "<OIDC JWT>", "scopes": ["deploy:payments"], "audience": "deployer", "ttl_seconds": 300 }
```

`scopes`, `audience` and `ttl_seconds` are optional. If you leave out `scopes`,
you get every scope the matching rule allows. You can leave out `audience`
only when the rule lists exactly one. The TTL you get is the smallest of your
request, the rule's `ttl` and 15 minutes.

| Status | `error` | When |
|---|---|---|
| 200 | – | `{access_token, token_type, expires_in, scope, audience, rule[, cloud_credential]}` |
| 400 | `invalid_request` | Bad content type, malformed or oversized body, out-of-range fields |
| 401 | `invalid_token` | Verification failed, or the token was already used |
| 403 | `access_denied` | No rule allowed the request |
| 429 | `rate_limited` | Global or per-subject limit; `Retry-After` is set |
| 503 | `temporarily_unavailable` | Replay cache full (fails closed) |

`GET /.well-known/jwks.json` returns the public keys. `GET /healthz` is the
liveness check.

**Downstream verifiers** must check the following:

- `alg` is `EdDSA`
- `typ` is `at+jwt`
- `iss` is the keybroker URL
- `aud` is their own name
- `exp` has not passed
- the `scope` claim contains the scope they need

Minted tokens also carry:

- `sub`: the workload's subject
- `src_iss`: the original issuer
- `rule`: the policy rule that allowed the request
- a fresh `jti`

## Configuration

See [`examples/config.yaml`](examples/config.yaml). The file has three parts:

- `broker`: the `iss` keybroker puts in minted tokens, the default TTL, clock
  skew, the maximum age of inbound tokens, rate limits and the replay-cache
  size.
- `issuers`: the OIDC issuers keybroker trusts. Each entry pins its own JWKS
  URL, accepted audiences and allowed algorithms.
- `policy.rules`: tried in order, and the first match wins. Each rule's `match`
  maps claim names to patterns. All listed claims must match (AND); a list of
  patterns for one claim matches if any of them does (OR). Patterns use Go's
  `path.Match`, so `*` does not cross `/`: `refs/heads/*` matches
  `refs/heads/main` but not `refs/heads/feature/x`. Only string claims are
  compared, and a claim that is not a string causes the rule not to match.

The loader **refuses to start** if any of these are true:

- the config has unknown fields
- an issuer allows `HS*` or `none`
- a JWKS URL uses `http` on a host other than loopback
- a rule has no conditions (it would match every repository on GitHub)
- a rule refers to an issuer that isn't configured
- a TTL is above 15 minutes

## Threat model (STRIDE)

The assets are:

- the signing key
- the scopes it can grant
- the integrity of the policy
- the audit trail

The trust boundaries are:

- the network, between the workload and keybroker
- the issuer's JWKS endpoint
- the host or platform that runs keybroker

| Threat | Example | Mitigation in this repo | Residual risk |
|---|---|---|---|
| **S**poofing | Forged OIDC token; `alg: none`; HS256 signed with the issuer's public RSA key; attacker JWKS via an embedded `jwk` header; token from another GitHub org | go-jose rejects algorithms outside an asymmetric allow-list before any crypto runs. Per-issuer algorithm list. JWK key type and `alg` must agree with the header. Embedded `jwk` header is rejected. JWKS URL is pinned in config, with no discovery and no redirects. Exact `iss` match. `aud` must be in the configured list. Policy requires at least one claim condition. | Trust in the issuer itself: a compromised GitHub OIDC signing key defeats this. |
| **S**poofing | Token minted for another relying party replayed here | `aud` check. The example config requires a dedicated audience. | Workflows must request the right audience. |
| **T**ampering | Modified claims (e.g. `ref`) | Signature verified before any claim is used. Only `iss` is read before verification, to pick a key set, and it is checked again afterwards. | – |
| **T**ampering | Policy changed to widen scopes | Policy is reviewed config. On GCP it is a versioned Secret Manager secret, so changes are IAM-controlled and audit-logged. | Anyone with write access to the config secret can grant scopes. Treat that access as admin. |
| **R**epudiation | "That deploy token wasn't us" | One JSON audit record per decision: request id, issuer, subject, a hash of the inbound jti, rule, scopes, audience, TTL, issued jti. | Logs are on stdout. Retention and tamper-evidence depend on the log sink (Cloud Logging, buckets with retention lock). |
| **I**nformation disclosure | Tokens in logs | No audit field holds a token. A slog hook redacts credential-like keys and anything shaped like a JWT. A test asserts that inbound, minted and cloud tokens never appear in logs. | A future log call with a new key name that holds a non-JWT secret would not be caught. |
| **I**nformation disclosure | Learning the policy by probing | Verification and policy failures return generic errors. Details go only to the audit log. `expose_deny_reasons` is off by default. | The 401 vs 403 difference still tells a caller its token was valid. |
| **I**nformation disclosure | Signing key leak | Key is mounted from Secret Manager, readable only by the runtime SA. It is never in Terraform state, the image or logs. The JWKS test asserts no private parameters are published. | The key sits in process memory. There is no HSM/KMS signing (see Limitations). |
| **D**enial of service | Floods; huge bodies; slowloris | Global token bucket before crypto. Per-subject bucket after authentication, so subjects can't be spoofed to drain another's budget. 64 KiB body limit, 16 KiB token limit, 16 KiB header limit. Read-header, read, write and idle timeouts. Bounded replay and limiter maps that fail closed. | A single instance is the bottleneck. A global limit hit by an attacker also blocks legitimate callers. |
| **D**enial of service | Random `kid`s forcing JWKS fetches | Unknown-kid refresh happens at most once per 30 s, concurrent refreshes are combined into one, there is a 5 s fetch timeout and a 1 MiB JWKS limit. | – |
| **D**enial of service | Issuer JWKS outage | Cached keys keep working for up to 1 h, then verification fails closed. | Up to an hour of trust in a key the issuer may have revoked during the outage. |
| **E**levation of privilege | Replaying a captured OIDC token for more tokens | `(iss, jti)` replay cache until `exp + skew`. Concurrent duplicates are tested to give exactly one success. | The cache is per instance (see Limitations). |
| **E**levation of privilege | Requesting more scope than allowed | Requested scopes must be a subset of the matched rule's scopes. TTL is capped by the rule and by a hard 15 min limit in two separate places. | Rule order matters: a broad early rule can shadow a narrow later one. `explain` helps catch this. |
| **E**levation of privilege | Long-lived inbound token laundered into fresh short tokens | Inbound tokens are rejected if `exp - iat` is more than `max_inbound_token_age` (default 1 h). Each inbound token can be used once. | – |

## Security decisions and trade-offs

- **JWKS URL pinned, no OIDC discovery.** One less network dependency and SSRF
  surface. The trust anchor is visible in reviewed config. The cost is that
  if the issuer moves its JWKS, the config has to change.
- **Ed25519 for minted tokens.** It has no parameter choices to get wrong,
  deterministic signatures and small keys. The cost is that some older JWT
  libraries cannot verify EdDSA. ES256 would be the fallback.
- **The replay check runs before the policy check.** A token is consumed even
  when the policy denies it, so a caller cannot probe the policy repeatedly
  with one token. The cost is that a legitimate caller who asks for the wrong
  scope needs a new OIDC token, which is cheap on GitHub.
- **Fail closed** when the replay cache or rate-limiter table is full, and when
  cached JWKS keys are older than 1 h. Availability is traded for safety.
- **Fail open (bounded)** on a JWKS fetch error while cached keys are under
  1 h old. This avoids a single issuer hiccup taking the broker down.
- **Generic client errors** with detailed audit records. Easier for operators,
  less useful to attackers.
- **First-match rule order** instead of "most specific wins". Easier to reason
  about and to explain. Authors put narrow rules first.
- **The signing key is not created by Terraform**, so it never appears in
  state or plan output. Adding it is a manual `gcloud secrets versions add`
  step.
- **`max_instances = 1` by default** in Terraform, because the replay cache
  is in memory.

### Dependencies

| Module | Why |
|---|---|
| `github.com/go-jose/go-jose/v4` | JOSE/JWT parsing and signing. Writing JWS verification by hand is a classic source of vulnerabilities. go-jose makes callers name the allowed algorithms when parsing, which is the main defence against algorithm confusion. It is maintained and widely used (it was formerly Square's). |
| `gopkg.in/yaml.v3` | YAML config with `KnownFields(true)` for strict decoding. The standard library has no YAML. |

Everything else (HTTP, rate limiting, logging via `log/slog`, crypto) uses the
standard library. The tests use only the standard library and the two modules
above.

## Deploying to GCP (described, never applied)

`terraform/` is a root module. It passes `terraform fmt -check` and
`terraform validate` locally, and the CI workflow runs both. Locally it has
also passed `terraform plan` against the
example variables, run with a dummy token and `-refresh=false`, which planned
18 resources. **It has never been applied.** To use it you need your own
project, and it will incur Cloud Run and Secret Manager charges.

It creates:

- **Cloud Run v2 service.** It runs as a dedicated **runtime service account**
  that has **no project-level roles**. Its only permission is
  `secretAccessor` on two secrets. The image must be pinned by digest. The
  service uses gen2, 0–`max_instances` instances (default 1), startup and
  liveness probes on `/healthz`, and the key is mounted read-only with mode
  0400.
- **Secret Manager:** `<name>-signing-key` (the container only) and
  `<name>-config` (the policy YAML, versioned). Both use user-managed
  replication in one region.
- **Workload Identity Federation pool and provider for GitHub OIDC:**
  - The `attribute_condition` restricts it to your org, by immutable
    `repository_owner_id`, and to your repository. Without a condition, any
    GitHub repository could federate.
  - A **deployer service account** can be impersonated only by
    `principalSet://…/attribute.repository_ref/<owner/repo>@refs/heads/main`.
  - That account has `run.developer` on this one service and
    `serviceAccountUser` on the runtime SA.
- `roles/run.invoker` for `allUsers` only when `allow_unauthenticated = true`.
  GitHub-hosted runners have no Google identity unless they also federate.

Steps if you do apply it yourself:

1. `keybroker genkey -out key.pem -pub key.pub.pem`
2. `gcloud secrets versions add <name>-signing-key --data-file=key.pem`
3. Shred `key.pem`.
4. Set `broker.issuer` to the service URL.

### Key rotation

To rotate the signing key:

1. Add a new secret version.
2. Deploy with `KEYBROKER_PREVIOUS_PUBLIC_KEYS` pointing at the old public key,
   so tokens already issued still verify. The Terraform module does not yet
   mount that file; you would add a third secret volume.
3. Remove the old key after 15 minutes, the maximum token lifetime, plus the
   downstream JWKS cache time.

Rotating the issuer's keys needs no action: an unknown `kid` triggers a JWKS
refresh, which is covered by tests.

### GCP backend (design only)

`backend.Exchanger` is where a real cloud credential would be produced. Only a
mock exists, so nothing in this repository can call a cloud API. A GCP
implementation would work like this:

1. keybroker gets its own identity: on Cloud Run, from the metadata server.
2. It calls `iamcredentials.googleapis.com/…/serviceAccounts/<target>:generateAccessToken`
   with `lifetime` ≤ the granted TTL and OAuth scopes taken from the rule.
   This needs `roles/iam.serviceAccountTokenCreator` on **each target SA
   only**, never project-wide.
3. Alternatively, it posts the workload's OIDC token to `sts.googleapis.com/v1/token`
   with a WIF provider as audience (RFC 8693 token exchange). That way Google
   checks the identity again, and keybroker only adds policy and audit.

## Using it from GitHub Actions (sketch)

```yaml
permissions:
  id-token: write   # lets the job request an OIDC token
  contents: read
steps:
  - name: get scoped token
    run: |
      oidc=$(curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=keybroker" | jq -r .value)
      tok=$(curl -sSf https://keybroker.example.com/v1/token \
        -H 'Content-Type: application/json' \
        -d "{\"subject_token\":\"$oidc\",\"scopes\":[\"deploy:payments\"]}" | jq -r .access_token)
      echo "::add-mask::$tok"
      echo "KB_TOKEN=$tok" >> "$GITHUB_ENV"
```

## Limitations

- **Single instance.** The replay cache and rate limits live in process memory.
  Running more than one instance would need a shared store with an atomic
  insert-if-absent (e.g. Redis `SET NX PX`, or a Firestore transaction).
  Until then, Terraform defaults to `max_instances = 1`.
- **The signing key is held in memory.** A stronger design signs with Cloud
  KMS (`asymmetricSign`, Ed25519 or EC P-256) so the private key never leaves
  the HSM. The `mint.Signer` would need a `crypto.Signer` backed by KMS.
- **No mTLS or proof of possession.** Minted tokens are bearer tokens. DPoP
  (RFC 9449) or mTLS-bound tokens would limit the damage from a stolen token.
- **No revocation** for minted tokens. Short TTLs are the mitigation.
- **Policy is static.** There is no hot reload: changing it means a new
  revision, which is deliberate so every change is reviewed.
- **No metrics endpoint.** There are no Prometheus/OpenTelemetry metrics; the
  audit log is the only telemetry.
- **The request format is JSON, not RFC 8693 form encoding.**
- **Untested on real deployments.** The image build runs only in CI, because
  no container runtime was available where this was written. Cloud Run and
  WIF behaviour are taken from Google's documentation, not observed.
- `cmd/fakeissuer` signs anything it is asked to. It exists for the demo and
  refuses to bind to non-loopback addresses.

## License

MIT. See [LICENSE](LICENSE).
