-- Applied at startup. Every statement is idempotent.

CREATE TABLE IF NOT EXISTS scim_users (
    id          text        PRIMARY KEY,
    external_id text,
    user_name   text        NOT NULL,
    active      boolean     NOT NULL,
    version     bigint      NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL,
    -- The full SCIM document without "meta". The columns above repeat the
    -- attributes that are filtered on or constrained, so they can be indexed.
    data        jsonb       NOT NULL
);

-- userName is unique regardless of case (caseExact = false in RFC 7643),
-- and this is also the index behind filter=userName eq "...".
CREATE UNIQUE INDEX IF NOT EXISTS scim_users_user_name_key ON scim_users (lower(user_name));
CREATE INDEX IF NOT EXISTS scim_users_external_id_idx ON scim_users (external_id) WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS scim_groups (
    id           text        PRIMARY KEY,
    external_id  text,
    display_name text        NOT NULL,
    version      bigint      NOT NULL DEFAULT 1,
    created_at   timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL
);

-- SCIM itself does not make group names unique, but Entra ID matches groups
-- by displayName and needs it to be. This index enforces that and serves
-- filter=displayName eq "...".
CREATE UNIQUE INDEX IF NOT EXISTS scim_groups_display_name_key ON scim_groups (lower(display_name));

-- Membership is a table of its own, not an array inside the group row, so
-- deleting a user removes their memberships through the foreign key.
CREATE TABLE IF NOT EXISTS scim_group_members (
    group_id text NOT NULL REFERENCES scim_groups (id) ON DELETE CASCADE,
    user_id  text NOT NULL REFERENCES scim_users (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS scim_group_members_user_idx ON scim_group_members (user_id);
