# Sentinel staging release checklist

The bundled Docker Compose stack is for local development. It binds HTTP, gRPC, PostgreSQL, Redis, Jaeger and OTLP to the host's IPv4 loopback. The default compose profile is not a production deployment.

Before promotion:

- Use production configuration and deployment-managed secrets, with TLS at the public edge, private DB and cache access, and restricted management and metrics routes. Never reuse local signing keys.
- Run the server and notification worker with an independently configured staging SMTP sink. Have staging-only users complete verification, password reset, MFA, refresh and logout. Verify session invalidation and role checks through HTTP and gRPC using test accounts.
- Run dependency/security checks, the race detector, and the integration suite; record the exact image digest and migration version.
- Rehearse Postgres restoration and JWT rotation against staging; record the compatible prior image and operator responsible for rollback.
- Use synthetic data for staging and confirm logs/traces contain no token, password or reset message contents. Confirm readiness turns unhealthy on unavailable dependencies and recovers when restored.

The checklist is evidence to collect, not a claim that live verification has passed.
