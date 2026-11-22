-- Which accounts have signed in to which OIDC client. A client may ask the provider only about
-- these (`/oauth2/apps`): holding a client secret says nothing about people who never used the
-- client. Written when a code is exchanged for tokens.
CREATE TABLE app_accounts (
    client_id        TEXT    NOT NULL,
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    first_sign_in_at INTEGER NOT NULL,
    PRIMARY KEY (client_id, user_id)
) WITHOUT ROWID;
CREATE INDEX app_accounts_user ON app_accounts (user_id);

-- Sign-ins from before this table: the security log holds them for a year.
INSERT OR IGNORE INTO app_accounts (client_id, user_id, first_sign_in_at)
SELECT json_extract(detail, '$.client'), user_id, MIN(created_at)
  FROM security_events
 WHERE kind = 'app_sign_in'
   AND user_id IS NOT NULL
   AND json_valid(detail)
   AND json_extract(detail, '$.client') IS NOT NULL
 GROUP BY 1, 2;
