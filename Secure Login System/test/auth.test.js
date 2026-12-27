/**
 * Unit tests for Secure Login System (run with `node --test`).
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { createDatabase } = require("../src/db");
const {
  buildOtpAuthUri,
  generateTotpCode,
  generateTotpSecret,
  verifyTotpCode,
} = require("../src/totp");

test("Parameterized SQLite queries resist SQL injection strings", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "secure-login-"));
  const dbPath = path.join(tmpDir, "test.db");
  const db = createDatabase(dbPath);

  try {
    db.createUser({
      username: "alice01",
      email: "alice@example.com",
      passwordHash: "$2a$12$examplehashedpasswordvalue",
    });

    const found = db.findByEmail("alice@example.com");
    assert.equal(found.username, "alice01");

    // Attempt classic SQL injection string in email parameter
    const injected = db.findByEmail("' OR '1'='1");
    assert.equal(injected, null);
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("TOTP 2FA generates and verifies 6-digit codes", () => {
  const secret = generateTotpSecret();
  assert.ok(secret.length >= 16);

  const code = generateTotpCode(secret);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotpCode(secret, code), true);
  assert.equal(verifyTotpCode(secret, "000000"), false);

  const uri = buildOtpAuthUri({ secret, email: "alice@example.com" });
  assert.ok(uri.startsWith("otpauth://totp/"));
  assert.ok(uri.includes(`secret=${secret}`));
});
