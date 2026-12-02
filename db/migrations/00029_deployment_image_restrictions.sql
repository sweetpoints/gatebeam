-- +goose Up
CREATE TABLE deployment_image_restrictions (
 id uuid PRIMARY KEY,
 digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
 advisory text NOT NULL CHECK (advisory ~ '^CVE-[0-9]{4}-[0-9]{4,}$' AND length(advisory) <= 32),
 blocked boolean NOT NULL,
 evidence text NOT NULL CHECK (length(btrim(evidence)) BETWEEN 1 AND 2048),
 actor name NOT NULL DEFAULT session_user,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 revision bigint NOT NULL CHECK (revision > 0),
 UNIQUE (digest, advisory, revision)
);
-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'image restriction audit history is forward-only'; END $$;
-- +goose StatementEnd
