-- Slice 29a: plans, per-Organization subscriptions and limits.
--
-- `plans` is global (the same rows for every Organization), read-only for the request role. `figures_confirmed` says the
-- owner has fixed the prices and included amounts: until it is true the figures are placeholders and gate nobody
-- (the API refuses over a limit only where it is true). An Organization with no subscription row is on Free.
-- `subscriptions` is tenant-scoped and read-only for the request role: a plan is set by the payment path (slice 29b)
-- or the operator, never by the tenant itself.

CREATE TABLE plans (
  key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]{0,31}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
  position integer NOT NULL UNIQUE,
  price_idr bigint NOT NULL CHECK (price_idr >= 0),
  included_requests bigint NOT NULL CHECK (included_requests >= 0),
  included_apps integer NOT NULL CHECK (included_apps >= 0),
  included_guard_devices bigint NOT NULL CHECK (included_guard_devices >= 0),
  included_sandbox_minutes integer NOT NULL CHECK (included_sandbox_minutes >= 0),
  overage_idr_per_1000_requests bigint NOT NULL CHECK (overage_idr_per_1000_requests >= 0),
  overage_idr_per_sandbox_minute bigint NOT NULL CHECK (overage_idr_per_sandbox_minute >= 0),
  figures_confirmed boolean NOT NULL DEFAULT false
);
GRANT SELECT ON plans TO ar_app;

-- Placeholder figures, not a price list: the owner replaces them and sets figures_confirmed.
INSERT INTO plans (key, name, position, price_idr, included_requests, included_apps, included_guard_devices,
                   included_sandbox_minutes, overage_idr_per_1000_requests, overage_idr_per_sandbox_minute)
VALUES
  ('free', 'Free', 1, 0, 100000, 1, 500, 30, 0, 0),
  ('team', 'Team', 2, 500000, 5000000, 5, 25000, 600, 150, 2000),
  ('business', 'Business', 3, 2500000, 50000000, 25, 250000, 3000, 100, 1500);

CREATE TABLE subscriptions (
  organization_id text PRIMARY KEY REFERENCES organizations(id),
  plan_key text NOT NULL REFERENCES plans(key),
  status text NOT NULL CHECK (status IN ('active', 'grace')),
  period_start date NOT NULL,
  period_end date NOT NULL CHECK (period_end > period_start),
  updated_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON subscriptions TO ar_app;
ALTER TABLE subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscriptions FORCE ROW LEVEL SECURITY;
CREATE POLICY subscriptions_tenant ON subscriptions
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), ''));
