-- Redirect-based sign-in (Saphal): ZeroID is the identity provider, customer
-- apps (relying parties) redirect users to ZeroID's own pages and get back a
-- single-use authorization code (OAuth 2.0 authorization-code flow + PKCE).
-- The code is exchanged server-to-server over mTLS.
--
-- Existing databases:
--   docker compose exec postgres psql -U zeroid_owner -d zeroid -f /zeroid-db/migrations/004_oauth.sql

BEGIN;

-- Exact redirect URIs a client party may receive codes at (no wildcards).
ALTER TABLE service_parties
    ADD COLUMN redirect_uris text[] NOT NULL DEFAULT '{}';

-- A pending /authorize request while the user signs in at ZeroID. The
-- browser holds only a random ID; this row holds the trusted parameters.
CREATE TABLE authorization_requests (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    request_hash   bytea       NOT NULL UNIQUE CHECK (octet_length(request_hash) = 32),
    client_id      text        NOT NULL REFERENCES service_parties (name),
    redirect_uri   text        NOT NULL CHECK (char_length(redirect_uri) <= 512),
    state          text        NOT NULL CHECK (char_length(state) BETWEEN 8 AND 256),
    code_challenge text        NOT NULL CHECK (char_length(code_challenge) = 43), -- base64url(SHA-256)
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    CHECK (expires_at > created_at)
);

-- Authorization codes: SHA-256 stored, single use, 60 seconds, bound to the
-- client, redirect URI and PKCE challenge.
CREATE TABLE authorization_codes (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    code_hash      bytea       NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    client_id      text        NOT NULL REFERENCES service_parties (name),
    user_id        uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    redirect_uri   text        NOT NULL,
    code_challenge text        NOT NULL CHECK (char_length(code_challenge) = 43),
    mfa_at         timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    -- Session created from this code; revoked if the code is ever replayed.
    session_id     uuid        REFERENCES sessions (id) ON DELETE SET NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX authorization_codes_user_idx ON authorization_codes (user_id);

-- NULL = the user's session on ZeroID itself; otherwise the session belongs
-- to that client party and is only valid when that party presents it.
ALTER TABLE sessions ADD COLUMN client_id text REFERENCES service_parties (name);

ALTER TABLE auth_events DROP CONSTRAINT auth_events_event_type_check;
ALTER TABLE auth_events ADD CONSTRAINT auth_events_event_type_check
    CHECK (event_type IN (
        'register', 'email_verify', 'login_password', 'login_totp', 'login_recovery_code',
        'lockout', 'logout', 'session_revoked', 'totp_enroll', 'password_reset_request',
        'password_reset', 'mfa_stepup', 'recovery_codes_regenerated', 'csrf_rejected',
        'rate_limited', 'service_auth', 'admin_action',
        -- added by 004
        'oauth_authorize', 'oauth_token'
    ));

GRANT SELECT, INSERT, UPDATE, DELETE ON authorization_requests, authorization_codes TO zeroid_app;

COMMIT;
