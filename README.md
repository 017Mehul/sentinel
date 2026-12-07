# sentinel

[![CI](https://github.com/017Mehul/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/017Mehul/sentinel/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/go-1.26-blue)](https://golang.org/dl/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A full authentication microservice built in Go. I started this to get a proper understanding of auth flows — JWTs, refresh token rotation, MFA, OAuth — by actually building them rather than dropping in a library.

It covers most of what you'd need in a real app: register/login, email verification, password reset, TOTP-based MFA, Google and GitHub OAuth, RBAC, sessions, and some infrastructure stuff like rate limiting and webhook delivery.

---

## What's in here

**Auth core**
- Register, verify email, login, logout
- Password reset flow
- RS256 JWTs with a JWKS endpoint so downstream services can validate tokens without touching the private key
- Refresh token rotation — if a token gets reused, the whole family is revoked
- Progressive account lockout after too many failed attempts
- HIBP password check using k-anonymity (only the first 5 chars of the SHA-1 hash get sent)

**MFA**
- TOTP setup with QR code
- 10 SHA-256 hashed backup codes on enrollment
- MFA secrets are encrypted at rest with AES-256-GCM

**OAuth2**
- Google and GitHub
- State param CSRF check — if Redis is down, the callback is rejected rather than skipped
- Accounts get linked if the email already exists

**Infrastructure**
- Redis-backed rate limiting with `X-RateLimit-*` headers
- Idempotency middleware using atomic `SET NX` to stop duplicate mutations on retries
- OpenTelemetry traces exported to Jaeger
- Prometheus metrics at `/metrics`
- Transactional outbox for async notification delivery (SMTP dispatcher is the production path)
- HMAC-SHA256 signed webhooks

---

## Stack

| | |
|---|---|
| Language | Go 1.26.11 |
| Web | Gin |
| RPC | gRPC + Protobuf |
| DB | PostgreSQL 16 (pgx/v5 + golang-migrate) |
| Cache | Redis 7 (go-redis/v9) |
| DI | Google Wire |
| Observability | OpenTelemetry, Jaeger, Prometheus |
| Testing | testify + testcontainers-go |

---

## Getting started

You need Go 1.26.11+ and Docker.

```bash
git clone https://github.com/017Mehul/sentinel.git
cd sentinel

go mod tidy
cp .env.example .env

# generate RSA key pair
make gen-keys

# spin up postgres, redis, jaeger
docker compose up --build
```

Once running:

| | |
|---|---|
| HTTP API | http://localhost:8080 |
| gRPC | localhost:9090 |
| Metrics | http://localhost:8080/metrics |
| JWKS | http://localhost:8080/.well-known/jwks.json |
| Jaeger | http://localhost:16686 |

Run migrations if you're not using Docker Compose for the DB:

```bash
make migrate-up
```

---

## gRPC API

The gRPC service listens on `:9090` by default and exposes `auth.v1.AuthService`:

- `ValidateToken`: validates a supplied access token and checks that its session remains active.
- `GetUser`: requires `authorization: Bearer <access-token>`; users may read their own profile, while admins may read another user's profile.
- `CheckPermission`: requires a bearer token; users may check their own permissions, while admins may check another user's permissions.

For `GetUser` and `CheckPermission`, pass the access token in gRPC metadata using the `authorization` key. Requests without valid authentication are rejected with `UNAUTHENTICATED`; unauthorized cross-user requests return `PERMISSION_DENIED`.

## Testing

```bash
make test                # unit tests with race detector
make test-cover          # coverage report
make test-integration    # integration tests via Testcontainers (needs Docker)
make security            # gosec + govulncheck
```

---

## API

### Health & system
| Method | Path | |
|---|---|---|
| GET | `/healthz` | liveness |
| GET | `/ready` | readiness (DB + Redis) |
| GET | `/version` | build info |
| GET | `/.well-known/jwks.json` | public key set |
| GET | `/metrics` | prometheus |

### Auth
| Method | Path | |
|---|---|---|
| POST | `/api/v1/auth/register` | create account |
| POST | `/api/v1/auth/verify-email` | verify email |
| POST | `/api/v1/auth/login` | login |
| POST | `/api/v1/auth/refresh` | rotate refresh token |
| POST | `/api/v1/auth/logout` | revoke session |
| POST | `/api/v1/auth/forgot-password` | request reset token |
| POST | `/api/v1/auth/reset-password` | reset password |

### User (requires auth)
| Method | Path | |
|---|---|---|
| GET | `/api/v1/users/me` | profile + roles |
| GET | `/api/v1/sessions` | list current user's sessions |
| DELETE | `/api/v1/sessions/current` | revoke current session |
| DELETE | `/api/v1/sessions/:id` | revoke a selected session owned by the caller |
| PATCH | `/api/v1/users/me` | update profile |

### MFA (requires auth)
| Method | Path | |
|---|---|---|
| POST | `/api/v1/mfa/setup` | generate TOTP secret + QR |
| POST | `/api/v1/mfa/enable` | enable after verifying OTP |
| POST | `/api/v1/mfa/disable` | disable MFA |

### OAuth2
| Method | Path | |
|---|---|---|
| GET | `/api/v1/oauth/google/login` | redirect to Google |
| GET | `/api/v1/oauth/google/callback` | Google callback |
| GET | `/api/v1/oauth/github/login` | redirect to GitHub |
| GET | `/api/v1/oauth/github/callback` | GitHub callback |

### Admin (requires `admin` role)
| Method | Path | |
|---|---|---|
| GET | `/api/v1/admin/roles` | list roles |
| GET | `/api/v1/admin/permissions` | list permissions |
| GET | `/api/v1/admin/audit-logs` | audit log |
| POST | `/api/v1/admin/users/roles` | assign role |
| DELETE | `/api/v1/admin/users/roles` | revoke role |

---

## Project layout

```
cmd/
  server/       # HTTP + gRPC entrypoint
  worker/       # outbox worker
config/         # Viper config + env expansion
configs/        # app.yaml, feature_flags.yaml
internal/
  auth/         # login, register, refresh, logout, recovery
  mfa/          # TOTP + backup codes
  oauth/        # Google + GitHub
  session/      # session management
  user/         # profile handlers
  admin/        # RBAC + audit log
  webhook/      # webhook delivery
  worker/       # background jobs
  shared/       # errors, response envelope, context keys
migrations/     # SQL migration files
pkg/
  cache/        # Redis + distributed lock
  crypto/       # bcrypt, AES-256-GCM, HIBP, SecureRandom
  database/     # pgxpool
  token/        # RS256 JWT + JWKS
  middleware/   # rate limiting, idempotency
  secrets/      # local / Vault / AWS secrets
  tracing/      # OpenTelemetry
  metrics/      # Prometheus
tests/integration/
proto/auth/v1/
```

---

## A few design notes

**RS256 over HS256** — downstream services can validate tokens using only the public key from JWKS. With HS256 you'd have to share the secret everywhere, which makes rotation a pain.

**Fail-closed on OAuth state** — if Redis is unavailable during a callback, the request is rejected. Skipping a CSRF check because the cache is slow isn't acceptable.

**Token hashes only** — refresh tokens are stored as SHA-256 hashes. If the DB leaks, raw tokens can't be replayed. Same logic as storing password hashes.

**Atomic idempotency** — `SET NX` is a single command, so there's no race window between checking and setting the lock. Two concurrent identical requests can't both slip through.

---

## Make targets

```
make build             build all binaries
make run               build + run
make gen-keys          generate RSA key pair
make migrate-up        run pending migrations
make migrate-down      rollback last migration
make test              unit tests
make test-cover        tests + coverage
make test-integration  integration tests
make lint              golangci-lint
make security          gosec + govulncheck
make docker-up         start Docker stack
make docker-down       stop Docker stack
make clean             remove build artifacts
```

---

## License

[MIT](LICENSE)

## JWT key rotation

Sentinel supports overlapping JWT signing keys so tokens issued before a rotation remain verifiable during the migration window.

1. Generate a new RSA key pair (2048 bits or stronger).
2. Deploy the new private/public key as `JWT_PRIVATE_KEY_PATH` and `JWT_PUBLIC_KEY_PATH`.
3. Set a new `JWT_CURRENT_KEY_ID` value.
4. Move the previous public key to the path configured by `JWT_PREVIOUS_PUBLIC_KEY_PATH` and set `JWT_PREVIOUS_KEY_ID` to the old key ID.
5. Restart Sentinel. New access tokens use the new `kid`; the previous public key remains accepted for verification.
6. After the maximum access-token lifetime has elapsed, remove the previous-key settings and deploy again.

Keep private keys out of source control and restrict their filesystem permissions. In production, Sentinel rejects missing JWT key files and weak RSA keys.

## Portfolio Web Console

Sentinel includes a responsive, light enterprise security console in `web/`, designed to be deployed independently from the Go API.

The console now supports signing in against the Go API and loading the current profile, active sessions, roles, permissions, and audit events from the backend. Admin-only endpoints remain protected by the API. Access and refresh tokens are held in memory only and are not persisted in browser storage.

**Important:** the original overview charts and sample overview rows are illustrative presentation data, not live telemetry. The connected data tables show actual API responses. The current API does not yet provide an administrative user directory, session revocation by arbitrary session ID, MFA status listing, or OAuth provider configuration endpoints, so those are not presented as completed live controls.

### Preview / deploy the UI

Serve `web/` as a static site or deploy it to a static host. Configure the Go API's CORS allowlist for the exact frontend origin, use HTTPS, then select **Connect API** and sign in. See [web/README.md](web/README.md) for the endpoints and current limitations.


### Production preflight

Before opening the listeners, run `CONFIG_PATH=/path/to/app.yaml sentinel -check-config` with the actual deployment environment and mounted certificate/key files. This validates settings without connecting to Postgres, Redis, NATS or SMTP.

- Select `APP_ENV=production`. Set a non-default database password, `DB_SSL_MODE=verify-full`, and authenticated Redis with `REDIS_TLS_ENABLED=true`. Install the trusted CA chain in the runtime image and use certificate hostnames for both services.
- Provide dedicated signing keys and a JWT audience; configure HTTP/gRPC server certificates (`TLS_ENABLED=true`), exact HTTPS browser origins, enabled rate limits, and an implicit-TLS SMTP endpoint (typically port 465) and a verified sender address. The production server delivers outbox email through that SMTP configuration; do not run a second standalone worker unless you deliberately want another replica. When OAuth is enabled, supply a generated state secret of at least 32 bytes. Never copy development defaults to production.
- Set `SENTINEL_HEALTHCHECK_URL` to the HTTPS liveness URL whose hostname matches the certificate (for example, `https://identity.internal:8080/healthz`). Keep liveness separate from `/ready`, which checks database and Redis availability with a bounded deadline.
- Before launch, exercise email verification, sign-in and revocation with two staging apps; check metrics and audit delivery, restores and rollback, rotation of signing/application keys, and dependency/container scan results. Passing config preflight alone is not a release gate.
