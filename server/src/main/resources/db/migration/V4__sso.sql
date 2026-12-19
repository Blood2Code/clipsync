-- UzDevid ID single sign-on: an account may be linked to one SSO identity (its stable "sub").
-- The SSO only says who the person is; the encryption key still comes from a secret the person chooses.
ALTER TABLE users ADD COLUMN sso_subject VARCHAR(40);
CREATE UNIQUE INDEX idx_users_sso_subject ON users (sso_subject);
