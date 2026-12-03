# secure-login-system
A secure Node.js and Express authentication web application featuring bcryptjs password hashing, Joi input validation, parameterized SQLite queries to prevent SQL injection, HttpOnly session management with logout, rate limiting, and TOTP Two-Factor Authentication (2FA).


# Secure Login System (Node.js, Express & SQLite)

A security-hardened authentication web application built with **Node.js**, **Express**, and **SQLite**. This project demonstrates defense-in-depth web security practices—protecting user credentials, sessions, and database queries against common attacks such as SQL injection, brute-force credential stuffing, XSS cookie theft, and session fixation.

---

## Key Security Features

- **Cryptographic Password Hashing (`bcryptjs`):**
  - Salts and hashes all user passwords using 12 salt rounds (`bcrypt.hash`) before storing them in SQLite.
  - Verifies credentials safely during login (`bcrypt.compare`) without ever storing or logging plaintext passwords.
- **Strict Input Validation (`Joi`):**
  - Validates and sanitizes incoming registration and login payloads against strict schemas.
  - Enforces strong password complexity (8–64 characters, requiring at least one uppercase letter, one lowercase letter, one numeric digit, and one special character).
- **SQL Injection Prevention (Parameterized Queries):**
  - Uses prepared SQLite statements with `?` parameter placeholders (`db.prepare(...)`) for all user lookups and insertions, neutralizing SQL injection payloads (e.g., `' OR 1=1 --`).
- **Hardened Session Management & Logout (`express-session`):**
  - Issues `HttpOnly` and `SameSite=strict` session cookies to prevent client-side JavaScript (XSS) access and reduce CSRF exposure.
  - Regenerates session IDs (`req.session.regenerate`) upon successful login to prevent session fixation attacks.
  - Protects authenticated routes (`/dashboard`, `/setup-2fa`) via custom `requireAuth` middleware and completely destroys server-side sessions and cookies upon `/logout`.
- **Two-Factor Authentication (TOTP 2FA):**
  - Implements Time-Based One-Time Password (TOTP) 2FA using `otplib` and `qrcode`.
  - Generates a unique secret key and scannable QR code compatible with **Google Authenticator**, **Authy**, and other standard authenticator apps.
- **HTTP Security Headers & Rate Limiting:**
  - Configures protective HTTP response headers via `helmet`.
  - Enforces IP-based rate limiting (`express-rate-limit`, maximum 10 attempts per 15-minute window) on `/register` and `/login` routes to mitigate brute-force and automated credential stuffing attacks.

---

## Technology Stack

| Layer | Technology / Library | Purpose |
| :--- | :--- | :--- |
| **Runtime & Server** | Node.js, Express (`express`) | HTTP routing, middleware pipeline, server-rendered UI |
| **Database** | SQLite (`node:sqlite`) | Lightweight relational storage with parameterized queries |
| **Password Security** | `bcryptjs` | Salted password hashing and verification |
| **Validation** | `joi` | Request body schema validation and password policy enforcement |
| **Session & Auth** | `express-session`, `otplib`, `qrcode` | Secure cookie sessions and TOTP 2FA QR generation |
| **Network Hardening** | `helmet`, `express-rate-limit` | Security headers and brute-force request throttling |

---

## Project Structure

```text
secure-login-system/
├── package.json        # Project metadata and npm dependencies
├── server.js           # Complete Express server, security middleware, DB setup, and routes
├── users.db            # Local SQLite database (auto-generated on first run; excluded from Git)
├── .gitignore          # Excludes node_modules/ and users.db from version control
└── README.md           # Project documentation
