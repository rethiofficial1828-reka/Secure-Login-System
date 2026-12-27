# Secure Login System

A Node.js & Express secure login web application demonstrating modern web authentication and security best practices: **bcrypt** password hashing, **Joi** input validation, **parameterized SQLite queries** to prevent SQL injection, **Helmet** security headers, **rate limiting**, secure **session management with logout**, and optional **TOTP Two-Factor Authentication (2FA)**.

Built following the [Node.js Security Best Practices for Beginners (2025)](https://www.youtube.com/watch?v=BbbOPxzK5EY) tutorial (CodeLucky) and extended into a full-stack secure login web app.

## Key Features

- **User Registration & Login with `bcryptjs` Hashing**
  - Passwords are never stored in plaintext; hashed with per-user salted bcrypt (default 12 salt rounds) and verified via `bcrypt.compare()`.
  - Generic login error messages prevent email/account enumeration.
- **Input Validation & SQL Injection Protection**
  - All request bodies are validated with **Joi** schemas (`src/validation.js`), enforcing valid emails, alphanumeric usernames, and strong passwords.
  - All SQLite queries (`src/db.js`, using Node's built-in `node:sqlite`) use **parameterized `?` placeholders** so user input is never interpolated into SQL statements.
- **Secure Session Management & Logout**
  - Uses `express-session` with `httpOnly: true`, `sameSite: 'lax'`, and `secure: true` in production.
  - Calls `req.session.regenerate()` upon login to prevent session fixation, and destroys the session and clears the cookie on logout.
- **Optional Two-Factor Authentication (RFC 6238 TOTP 2FA)**
  - Users can generate a Base32 TOTP secret from their dashboard, add it to an authenticator app (Google Authenticator, Authy, etc.), and confirm a 6-digit code to enable 2FA.
  - Constant-time code verification via `crypto.timingSafeEqual()`.
- **Defense-in-Depth Best Practices**
  - **Helmet** security headers (including CSP, HSTS, `X-Content-Type-Options`).
  - **Rate Limiting** (`express-rate-limit`) on `/api/auth/*` routes to mitigate brute-force attacks.
  - **Environment Variables** (`dotenv`) so secrets are never hardcoded.
  - **Global Error Handler** that hides stack traces in production.

## Project Structure

```text
Secure Login System/
├── src/
│   ├── server.js       # Entry point (loads dotenv and starts HTTP server)
│   ├── app.js          # Express routes, Helmet, rate limiter, sessions, 2FA, error handler
│   ├── db.js           # Parameterized SQLite queries via Node's built-in node:sqlite
│   ├── validation.js   # Joi input validation schemas
│   └── totp.js         # RFC 6238 TOTP 2FA secret generation and verification
├── public/
│   ├── index.html      # Login, Register, 2FA, and Dashboard UI
│   ├── styles.css      # Responsive dark theme styles
│   └── app.js          # Frontend fetch logic (DOM XSS-safe textContent rendering)
├── test/
│   └── auth.test.js    # Unit tests (SQL injection resistance & TOTP 2FA)
├── package.json        # Dependencies and npm scripts
├── .gitignore          # Excludes node_modules/, .env, and *.db files
└── README.md           # Project documentation
```

## Getting Started

### Prerequisites

- **Node.js 22.5+** (uses Node's built-in `node:sqlite` module — no C++ build tools required)

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure Environment Variables

Create a `.env` file in the project root (never commit `.env` to Git):

```env
PORT=3000
NODE_ENV=development
SESSION_SECRET=replace_with_a_long_random_secret_string_at_least_32_chars
BCRYPT_SALT_ROUNDS=12
```

### 3. Run the Web App

```bash
npm start
```

Open `localhost:3000` in your browser to register an account, log in, optionally enable 2FA, and test logout.

### 4. Run Unit Tests & Security Audit

```bash
npm test
npm audit
```

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Validate input, hash password with bcrypt, create user |
| `POST` | `/api/auth/login` | Authenticate credentials; returns 2FA prompt if enabled |
| `POST` | `/api/auth/verify-2fa` | Verify 6-digit TOTP code to complete login |
| `GET` | `/api/auth/me` | Return current authenticated user profile |
| `POST` | `/api/auth/2fa/setup` | Generate a new TOTP secret for the logged-in user |
| `POST` | `/api/auth/2fa/enable` | Verify a 6-digit code and enable 2FA |
| `POST` | `/api/auth/2fa/disable` | Disable 2FA for the logged-in user |
| `POST` | `/api/auth/logout` | Destroy server session and clear session cookie |
