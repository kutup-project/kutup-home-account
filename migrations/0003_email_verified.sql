-- Whether `email` was confirmed by an administrator. A user may type any address into their own
-- profile, so only admin-set addresses are passed on to apps as verified (`email_verified` in
-- OIDC, `Remote-Email` at the gate).
--
-- Existing addresses start unconfirmed: until now users could set them themselves and nothing
-- recorded who did. An admin confirms one by saving the user in the admin page.
ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0;

UPDATE users SET email = NULL WHERE email IS NOT NULL AND trim(email) = '';

-- One account per address, whatever the letter case. Where accounts already share one, the
-- oldest account keeps it (unconfirmed, like every other existing address).
UPDATE users SET email = NULL
 WHERE email IS NOT NULL
   AND EXISTS (SELECT 1 FROM users o WHERE o.id < users.id AND o.email = users.email COLLATE NOCASE);

CREATE UNIQUE INDEX users_email ON users (email COLLATE NOCASE) WHERE email IS NOT NULL;
