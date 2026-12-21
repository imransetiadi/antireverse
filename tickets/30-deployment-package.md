# 30. Deployment package

**Status:** 30c built 2026-12-21 (this ticket). 30a (dependency audit) and 28e (own-database tests on the server) went with it.

**Goal:** a hosted release needs something deployable before a provider is chosen: the API and the Console packaged, configured and started against `AR_DATABASE_URL`.

**Decision:** Jev `two_images_compose`, confidence 0.92, no requirement contradicted (over one image with a command switch, and documentation only). Two targets of one Dockerfile (`api`, `console`), a compose file with PostgreSQL 16, an environment example, and a CI job that builds and starts them.

**Built:**
- `deploy/Dockerfile`: build stage (`npm ci`, `next build`), `api` target (starts through tsx, `/data` volume for the key files, `HOST=0.0.0.0`, health check on `/healthz`), `console` target (`next start`, `AR_API_URL` at start). Both run as `node`.
- `deploy/compose.yml`, `deploy/env.example`, `.dockerignore`. Services bind to 127.0.0.1.
- CI job "Deployment images": `docker compose up --build` with throwaway settings, then `/healthz` and the Console's page.
- OPERATION.md §3.1.
- Checked locally: the API starts in production mode with every optional variable empty (as the compose file passes them) against a PostgreSQL 16 server and answers `/healthz`. The image build itself is checked only by CI (no Docker daemon in the cloud session).

**Not decided, needs the owner:** where it runs; the domain (the Console's address, the passkey relying-party id and origin depend on it); whether PostgreSQL is a managed service; a mail provider for sign-in codes; who holds the secrets and how they reach the host.

**Left:** a reverse proxy with TLS in the package once the host is known; the image registry and a release workflow for images; Console `standalone` output to shrink the image.
