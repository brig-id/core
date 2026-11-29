-- Multi-identity services (spec `model.md` §4, `protocol.md` §2, §6).

-- The colour of an identity, one of the six the interface draws identities
-- in. Until now the interface gave an identity the colour of its position in
-- the list, oldest first; each identity keeps that colour.
ALTER TABLE identities ADD COLUMN color TEXT NOT NULL DEFAULT 'amber';
UPDATE identities SET color = (
    SELECT CASE (COUNT(*) - 1) % 6
        WHEN 0 THEN 'amber' WHEN 1 THEN 'coral' WHEN 2 THEN 'rose'
        WHEN 3 THEN 'violet' WHEN 4 THEN 'cyan' ELSE 'green' END
    FROM identities AS earlier
    WHERE earlier.account_id = identities.account_id
      AND (earlier.created_at < identities.created_at
           OR (earlier.created_at = identities.created_at AND earlier.id <= identities.id))
);

-- What a registered client declares that a client describing itself puts in
-- its document: whether it is a multi-identity service (0 or 1), and the
-- address of its own settings. Set by the administrator.
ALTER TABLE clients ADD COLUMN multi_identity INTEGER NOT NULL DEFAULT 0;
ALTER TABLE clients ADD COLUMN manage_uri TEXT;

-- The operator's decisions about multi-identity services, by `client_id`:
--   approved  may receive a projection when the setting `multi_identity` is
--             `approved`
--   refused   never receives one, whatever the setting
-- No reference to `clients`: a client that describes itself is not in that
-- table before someone signs in to it.
CREATE TABLE multi_identity_clients (
    client_id  TEXT    NOT NULL PRIMARY KEY,
    decision   TEXT    NOT NULL CHECK (decision IN ('approved', 'refused')),
    created_at INTEGER NOT NULL
);

-- A projection: the identities of one account that one multi-identity
-- service sees together. One per account and client; the service knows it
-- by an identifier derived from `id` and its `client_id` (PSID).
CREATE TABLE projections (
    id         TEXT    NOT NULL PRIMARY KEY,
    account_id TEXT    NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id  TEXT    NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (account_id, client_id)
);
CREATE INDEX idx_projections_client_id ON projections(client_id);

-- The identities of a projection. `appearance` is what the identity looks
-- like for that service when the person changed it: a JSON object with
-- `name`, `logo` and `color`, each optional, encrypted under the account's
-- key; NULL when it looks as it does in brig·id.
CREATE TABLE projection_identities (
    projection_id TEXT    NOT NULL REFERENCES projections(id) ON DELETE CASCADE,
    identity_id   TEXT    NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    appearance    BLOB,                        -- encrypted
    added_at      INTEGER NOT NULL,
    PRIMARY KEY (projection_id, identity_id)
);
CREATE INDEX idx_projection_identities_identity_id ON projection_identities(identity_id);
