/**
 * SQLite database layer using Node's built-in `node:sqlite` module.
 * All queries strictly use parameterized `?` placeholders to prevent SQL injection.
 */

const path = require("path");
const { DatabaseSync } = require("node:sqlite");

const DEFAULT_DB_PATH = path.join(__dirname, "..", "secure_login.db");

function createDatabase(dbPath = DEFAULT_DB_PATH) {
  const db = new DatabaseSync(dbPath);

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      totp_secret TEXT,
      two_factor_enabled INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `);

  return {
    findByEmail(email) {
      const stmt = db.prepare("SELECT * FROM users WHERE email = ?");
      return stmt.get(email.toLowerCase()) || null;
    },

    findByUsername(username) {
      const stmt = db.prepare("SELECT * FROM users WHERE username = ?");
      return stmt.get(username) || null;
    },

    findById(id) {
      const stmt = db.prepare(
        "SELECT id, username, email, totp_secret, two_factor_enabled, created_at FROM users WHERE id = ?"
      );
      return stmt.get(id) || null;
    },

    createUser({ username, email, passwordHash }) {
      const stmt = db.prepare(
        "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)"
      );
      const info = stmt.run(username, email.toLowerCase(), passwordHash);
      return this.findById(Number(info.lastInsertRowid));
    },

    saveTotpSecret(userId, secret) {
      const stmt = db.prepare(
        "UPDATE users SET totp_secret = ? WHERE id = ?"
      );
      stmt.run(secret, userId);
    },

    setTwoFactorEnabled(userId, enabled) {
      const stmt = db.prepare(
        "UPDATE users SET two_factor_enabled = ? WHERE id = ?"
      );
      stmt.run(enabled ? 1 : 0, userId);
    },

    close() {
      db.close();
    },
  };
}

module.exports = { createDatabase };
