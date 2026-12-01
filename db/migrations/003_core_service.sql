-- Core identity service additions (Saphal — core system design / zero trust)
--
-- 1. 'mfa_enroll' tickets: a user who has passed the password step but has
--    not enrolled an authenticator yet gets a 10-minute single-use enrollment
--    ticket (scanning a QR code does not fit in a 60-second login ticket).
-- 2. Extra audit event types so that 100% of security-relevant events are
--    logged (step-up MFA, CSRF rejects, rate limits, service authentication,
--    admin actions).
-- 3. service_parties: the registry that maps every mTLS client certificate
--    to a registered party (the client portal, admin tooling). A certificate
--    signed by our CA is NOT enough on its own: its SHA-256 fingerprint must
--    be registered here, unrevoked, and the connection must come from one of
--    the party's allowed IP ranges. Setting revoked_at cuts a party off on
--    its very next request (immediate revocation, no CRL to wait for).
--
-- Existing databases: apply with
--   docker compose exec postgres psql -U zeroid_owner -d zeroid -f /zeroid-db/migrations/003_core_service.sql

BEGIN;

ALTER TABLE one_time_tokens DROP CONSTRAINT one_time_tokens_purpose_check;
ALTER TABLE one_time_tokens ADD CONSTRAINT one_time_tokens_purpose_check
    CHECK (purpose IN ('email_verify', 'password_reset', 'login_ticket', 'mfa_enroll'));

ALTER TABLE auth_events DROP CONSTRAINT auth_events_event_type_check;
ALTER TABLE auth_events ADD CONSTRAINT auth_events_event_type_check
    CHECK (event_type IN (
        'register',
        'email_verify',
        'login_password',
        'login_totp',
        'login_recovery_code',
        'lockout',
        'logout',
        'session_revoked',
        'totp_enroll',
        'password_reset_request',
        'password_reset',
        -- added by 003
        'mfa_stepup',
        'recovery_codes_regenerated',
        'csrf_rejected',
        'rate_limited',
        'service_auth',
        'admin_action'
    ));

CREATE TABLE service_parties (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    -- portal: the Next.js client portal (may relay end-user requests)
    -- admin:  operator tooling (admin endpoints)
    role          text        NOT NULL CHECK (role IN ('portal', 'admin')),
    -- SHA-256 of the client certificate's DER encoding.
    cert_sha256   bytea       NOT NULL UNIQUE CHECK (octet_length(cert_sha256) = 32),
    -- Server-side IP allowlist: connections from anywhere else are refused
    -- even with a valid certificate. Empty array = no IP is allowed.
    allowed_cidrs cidr[]      NOT NULL DEFAULT '{}',
    created_at    timestamptz NOT NULL DEFAULT now(),
    revoked_at    timestamptz
);

-- The service may only READ the registry. Registering / revoking parties is
-- an operator action done with the owner role (cmd/zeroid-admin), so a
-- compromised service cannot register a new trusted party for itself.
GRANT SELECT ON service_parties TO zeroid_app;

COMMIT;
