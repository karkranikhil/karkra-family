CREATE TABLE users(id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL, password_hash TEXT NOT NULL, password_salt TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN('family','admin')), revoked_at TEXT);
CREATE TABLE invitations(id TEXT PRIMARY KEY,token_hash TEXT NOT NULL UNIQUE,email TEXT NOT NULL COLLATE NOCASE,name TEXT NOT NULL,expires INTEGER NOT NULL,created_at TEXT NOT NULL,accepted_at TEXT,revoked_at TEXT,accepted_user_id TEXT REFERENCES users(id));
ALTER TABLE sessions ADD COLUMN user_id TEXT REFERENCES users(id);
DELETE FROM sessions;
CREATE INDEX invitations_email ON invitations(email);
