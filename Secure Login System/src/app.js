/**
 * Express application for the Secure Login System.
 * Implements:
 * - Helmet security headers
 * - Rate limiting on auth endpoints
 * - Joi input validation
 * - bcrypt password hashing
 * - Parameterized SQLite queries (SQL injection protection)
 * - Secure session management with regeneration on login & destruction on logout
 * - Optional RFC 6238 TOTP Two-Factor Authentication (2FA)
 * - Centralized error handling (no stack traces leaked in production)
 */

const crypto = require("crypto");
const path = require("path");
const bcrypt = require("bcryptjs");
const express = require("express");
const rateLimit = require("express-rate-limit");
const session = require("express-session");
const helmet = require("helmet");

const { createDatabase } = require("./db");
const {
  buildOtpAuthUri,
  generateTotpSecret,
  verifyTotpCode,
} = require("./totp");
const { loginSchema, registerSchema, totpSchema } = require("./validation");

function createApp(options = {}) {
  const app = express();
  const db = options.db || createDatabase(options.dbPath);
  const isProd = process.env.NODE_ENV === "production";
  const saltRounds = Number(process.env.BCRYPT_SALT_ROUNDS) || 12;
  const sessionSecret =
    process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");

  // 1. Security Headers (Helmet)
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
        },
      },
    })
  );

  // 2. Body Parsing with size limit
  app.use(express.json({ limit: "16kb" }));

  // 3. Session Management
  app.use(
    session({
      name: "secure_login_sid",
      secret: sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        sameSite: "lax",
        secure: isProd,
        maxAge: 60 * 60 * 1000, // 1 hour
      },
    })
  );

  // 4. Rate Limiting on Auth Routes (Brute-Force / DoS Protection)
  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: options.rateLimitMax || 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: "Too many authentication attempts. Please try again later.",
    },
  });

  // Serve static frontend files
  app.use(express.static(path.join(__dirname, "..", "public")));

  function requireAuth(req, res, next) {
    if (!req.session || !req.session.userId) {
      return res.status(401).json({ error: "Authentication required." });
    }
    return next();
  }

  // Register new user
  app.post("/api/auth/register", authLimiter, async (req, res, next) => {
    try {
      const { error, value } = registerSchema.validate(req.body, {
        abortEarly: true,
      });
      if (error) {
        return res.status(400).json({ error: error.details[0].message });
      }

      const { username, email, password } = value;

      if (db.findByEmail(email) || db.findByUsername(username)) {
        return res
          .status(409)
          .json({ error: "An account with that email or username already exists." });
      }

      const passwordHash = await bcrypt.hash(password, saltRounds);
      const user = db.createUser({ username, email, passwordHash });

      return res.status(201).json({
        message: "Registration successful. You can now log in.",
        user: {
          id: user.id,
          username: user.username,
          email: user.email,
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  // Login user (step 1: password check; step 2 if 2FA enabled)
  app.post("/api/auth/login", authLimiter, async (req, res, next) => {
    try {
      const { error, value } = loginSchema.validate(req.body, {
        abortEarly: true,
      });
      if (error) {
        return res.status(400).json({ error: error.details[0].message });
      }

      const { email, password } = value;
      const user = db.findByEmail(email);

      // Always return a generic error message to prevent account enumeration
      if (!user) {
        return res.status(401).json({ error: "Invalid email or password." });
      }

      const passwordMatches = await bcrypt.compare(password, user.password_hash);
      if (!passwordMatches) {
        return res.status(401).json({ error: "Invalid email or password." });
      }

      // Regenerate session ID to prevent session fixation
      return req.session.regenerate((regenErr) => {
        if (regenErr) {
          return next(regenErr);
        }

        if (user.two_factor_enabled) {
          req.session.pending2faUserId = user.id;
          return res.json({
            requires2fa: true,
            message: "Please enter your 6-digit authenticator code.",
          });
        }

        req.session.userId = user.id;
        return res.json({
          requires2fa: false,
          message: "Login successful.",
          user: {
            id: user.id,
            username: user.username,
            email: user.email,
            twoFactorEnabled: Boolean(user.two_factor_enabled),
          },
        });
      });
    } catch (err) {
      return next(err);
    }
  });

  // Login step 2: verify TOTP 2FA code
  app.post("/api/auth/verify-2fa", authLimiter, (req, res, next) => {
    try {
      if (!req.session || !req.session.pending2faUserId) {
        return res
          .status(400)
          .json({ error: "No pending 2FA login session found." });
      }

      const { error, value } = totpSchema.validate(req.body);
      if (error) {
        return res.status(400).json({ error: error.details[0].message });
      }

      const user = db.findById(req.session.pending2faUserId);
      if (!user || !user.totp_secret) {
        return res.status(401).json({ error: "2FA verification failed." });
      }

      if (!verifyTotpCode(user.totp_secret, value.token)) {
        return res.status(401).json({ error: "Invalid or expired 2FA code." });
      }

      const verifiedUserId = user.id;
      return req.session.regenerate((regenErr) => {
        if (regenErr) {
          return next(regenErr);
        }
        req.session.userId = verifiedUserId;
        return res.json({
          message: "2FA verification successful.",
          user: {
            id: user.id,
            username: user.username,
            email: user.email,
            twoFactorEnabled: true,
          },
        });
      });
    } catch (err) {
      return next(err);
    }
  });

  // Get current authenticated user profile
  app.get("/api/auth/me", requireAuth, (req, res) => {
    const user = db.findById(req.session.userId);
    if (!user) {
      return res.status(401).json({ error: "Session user no longer exists." });
    }
    return res.json({
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        twoFactorEnabled: Boolean(user.two_factor_enabled),
        createdAt: user.created_at,
      },
    });
  });

  // Generate a new 2FA secret for the logged-in user
  app.post("/api/auth/2fa/setup", requireAuth, (req, res) => {
    const user = db.findById(req.session.userId);
    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }

    const secret = generateTotpSecret();
    db.saveTotpSecret(user.id, secret);
    const otpauthUri = buildOtpAuthUri({ secret, email: user.email });

    return res.json({
      secret,
      otpauthUri,
      message:
        "Add this secret key to your authenticator app, then verify with a 6-digit code to enable 2FA.",
    });
  });

  // Enable 2FA after verifying a 6-digit TOTP code
  app.post("/api/auth/2fa/enable", requireAuth, (req, res) => {
    const { error, value } = totpSchema.validate(req.body);
    if (error) {
      return res.status(400).json({ error: error.details[0].message });
    }

    const user = db.findById(req.session.userId);
    if (!user || !user.totp_secret) {
      return res
        .status(400)
        .json({ error: "Please run 2FA setup before enabling." });
    }

    if (!verifyTotpCode(user.totp_secret, value.token)) {
      return res.status(401).json({ error: "Invalid 6-digit authenticator code." });
    }

    db.setTwoFactorEnabled(user.id, true);
    return res.json({ message: "Two-Factor Authentication enabled." });
  });

  // Disable 2FA
  app.post("/api/auth/2fa/disable", requireAuth, (req, res) => {
    db.setTwoFactorEnabled(req.session.userId, false);
    return res.json({ message: "Two-Factor Authentication disabled." });
  });

  // Logout & destroy session
  app.post("/api/auth/logout", (req, res, next) => {
    req.session.destroy((err) => {
      if (err) {
        return next(err);
      }
      res.clearCookie("secure_login_sid");
      return res.json({ message: "Logged out successfully." });
    });
  });

  // Global error handler (avoids leaking stack traces in production)
  app.use((err, req, res, _next) => {
    console.error("[ERROR]", err.message);
    if (!isProd) {
      console.error(err.stack);
    }
    res.status(500).json({
      error: isProd ? "Internal server error." : err.message,
    });
  });

  return { app, db };
}

module.exports = { createApp };
