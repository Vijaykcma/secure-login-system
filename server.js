const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Joi = require("joi");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { DatabaseSync } = require("node:sqlite");
const { authenticator } = require("otplib");
const QRCode = require("qrcode");

const app = express();
const PORT = 3000;
const SALT_ROUNDS = 12;

// ---------------------------------------------------------
// 1. Security Middleware (Headers, Body Parsing, Sessions, Rate Limiting)
// ---------------------------------------------------------
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

app.use(
  session({
    name: "secure_sid",
    secret: "replace_this_with_a_strong_env_secret_key_2026",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "strict",
      maxAge: 1000 * 60 * 30, // 30 minutes
    },
  })
);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10,
  message: "Too many authentication attempts. Please try again after 15 minutes.",
});

// ---------------------------------------------------------
// 2. Built-in Node.js SQLite Database Setup
// ---------------------------------------------------------
const db = new DatabaseSync("./users.db");
console.log("[✓] Connected to SQLite database (users.db)");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    twofa_secret TEXT,
    twofa_enabled INTEGER DEFAULT 0
  )
`);

// ---------------------------------------------------------
// 3. Input Validation Schemas (Joi)
// ---------------------------------------------------------
const registerSchema = Joi.object({
  username: Joi.string().alphanum().min(3).max(25).required(),
  email: Joi.string().email().required(),
  password: Joi.string()
    .min(8)
    .max(64)
    .pattern(new RegExp("^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[@$!%*?&#^()_+=-]).+$"))
    .required()
    .messages({
      "string.pattern.base":
        "Password must include uppercase, lowercase, number, and special character.",
    }),
});

const loginSchema = Joi.object({
  email: Joi.string().email().required(),
  password: Joi.string().required(),
  totpCode: Joi.string().allow("").optional(),
});

// ---------------------------------------------------------
// 4. HTML Layout Helper
// ---------------------------------------------------------
function renderPage(title, bodyHtml) {
  return `<!DOCTYPE html>
  <html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${title} | Secure Auth</title>
    <style>
      body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
      .card { background: #1e293b; padding: 2rem; border-radius: 12px; width: 100%; max-width: 420px; box-shadow: 0 10px 25px rgba(0,0,0,0.4); }
      h2 { margin-top: 0; color: #38bdf8; }
      label { display: block; margin-top: 1rem; font-size: 0.9rem; color: #cbd5e1; }
      input { width: 100%; padding: 0.65rem; margin-top: 0.35rem; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #fff; box-sizing: border-box; }
      button { width: 100%; padding: 0.75rem; margin-top: 1.5rem; background: #2563eb; color: #fff; border: none; border-radius: 6px; font-weight: 600; cursor: pointer; }
      button:hover { background: #1d4ed8; }
      .btn-danger { background: #dc2626; }
      .btn-danger:hover { background: #b91c1c; }
      .alert { padding: 0.75rem; border-radius: 6px; margin-bottom: 1rem; font-size: 0.9rem; }
      .error { background: rgba(220, 38, 38, 0.2); border: 1px solid #ef4444; color: #fca5a5; }
      .success { background: rgba(22, 163, 74, 0.2); border: 1px solid #22c55e; color: #86efac; }
      a { color: #38bdf8; text-decoration: none; }
      .links { margin-top: 1rem; text-align: center; font-size: 0.9rem; }
      .badge { display: inline-block; padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.8rem; background: #0284c7; }
    </style>
  </head>
  <body><div class="card">${bodyHtml}</div></body>
  </html>`;
}

// Middleware to protect authenticated routes
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.redirect("/login");
  next();
}

// ---------------------------------------------------------
// 5. Routes: Home, Register, Login, Dashboard, 2FA, Logout
// ---------------------------------------------------------
app.get("/", (req, res) => {
  if (req.session.userId) return res.redirect("/dashboard");
  res.redirect("/login");
});

// Registration Page
app.get("/register", (req, res) => {
  res.send(
    renderPage(
      "Register",
      `<h2>Create Secure Account</h2>
      <form method="POST" action="/register">
        <label>Username (alphanumeric, 3-25 chars)</label>
        <input type="text" name="username" required />
        <label>Email Address</label>
        <input type="email" name="email" required />
        <label>Password (min 8 chars, upper, lower, digit, symbol)</label>
        <input type="password" name="password" required />
        <button type="submit">Register</button>
      </form>
      <div class="links">Already have an account? <a href="/login">Sign in</a></div>`
    )
  );
});

app.post("/register", authLimiter, async (req, res) => {
  const { error, value } = registerSchema.validate(req.body);
  if (error) {
    return res.status(400).send(
      renderPage(
        "Registration Error",
        `<div class="alert error">${error.details[0].message}</div>
         <div class="links"><a href="/register">Go Back</a></div>`
      )
    );
  }

  try {
    const hashedPassword = await bcrypt.hash(value.password, SALT_ROUNDS);
    const stmt = db.prepare(`INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)`);
    stmt.run(value.username, value.email, hashedPassword);

    res.send(
      renderPage(
        "Registered",
        `<div class="alert success">Account created securely!</div>
         <div class="links"><a href="/login">Proceed to Login</a></div>`
      )
    );
  } catch (err) {
    res.status(400).send(
      renderPage(
        "Registration Error",
        `<div class="alert error">Username or email is already registered.</div>
         <div class="links"><a href="/register">Try Again</a></div>`
      )
    );
  }
});

// Login Page
app.get("/login", (req, res) => {
  res.send(
    renderPage(
      "Login",
      `<h2>Secure Login</h2>
      <form method="POST" action="/login">
        <label>Email Address</label>
        <input type="email" name="email" required />
        <label>Password</label>
        <input type="password" name="password" required />
        <label>2FA Code (only if enabled on your account)</label>
        <input type="text" name="totpCode" placeholder="6-digit authenticator code" maxlength="6" />
        <button type="submit">Login</button>
      </form>
      <div class="links">Don't have an account? <a href="/register">Register</a></div>`
    )
  );
});

app.post("/login", authLimiter, async (req, res) => {
  const { error, value } = loginSchema.validate(req.body);
  if (error) {
    return res.status(400).send(
      renderPage(
        "Login Failed",
        `<div class="alert error">Invalid input format.</div>
         <div class="links"><a href="/login">Back to Login</a></div>`
      )
    );
  }

  const stmt = db.prepare(`SELECT * FROM users WHERE email = ?`);
  const user = stmt.get(value.email);

  if (!user) {
    return res.status(401).send(
      renderPage(
        "Login Failed",
        `<div class="alert error">Invalid email or password.</div>
         <div class="links"><a href="/login">Try Again</a></div>`
      )
    );
  }

  const isMatch = await bcrypt.compare(value.password, user.password_hash);
  if (!isMatch) {
    return res.status(401).send(
      renderPage(
        "Login Failed",
        `<div class="alert error">Invalid email or password.</div>
         <div class="links"><a href="/login">Try Again</a></div>`
      )
    );
  }

  if (user.twofa_enabled) {
    const isValidToken = authenticator.check(value.totpCode || "", user.twofa_secret);
    if (!isValidToken) {
      return res.status(401).send(
        renderPage(
          "2FA Required",
          `<div class="alert error">Invalid or missing 6-digit Two-Factor Authentication code.</div>
           <div class="links"><a href="/login">Back to Login</a></div>`
        )
      );
    }
  }

  req.session.regenerate((err) => {
    if (err) return res.status(500).send("Session error");
    req.session.userId = user.id;
    req.session.username = user.username;
    res.redirect("/dashboard");
  });
});

// Protected Dashboard
app.get("/dashboard", requireAuth, (req, res) => {
  const stmt = db.prepare(`SELECT username, email, twofa_enabled FROM users WHERE id = ?`);
  const user = stmt.get(req.session.userId);
  if (!user) return res.redirect("/logout");

  const twoFaStatus = user.twofa_enabled
    ? `<span class="badge" style="background:#16a34a;">2FA Enabled</span>`
    : `<span class="badge" style="background:#ca8a04;">2FA Disabled</span> — <a href="/setup-2fa">Enable Now</a>`;

  res.send(
    renderPage(
      "Dashboard",
      `<h2>Welcome, ${user.username}!</h2>
      <p><strong>Email:</strong> ${user.email}</p>
      <p><strong>Security Status:</strong> ${twoFaStatus}</p>
      <p style="font-size:0.85rem; color:#94a3b8;">Your session is protected via HttpOnly cookies, bcrypt password hashing, and parameterized SQL queries.</p>
      <form method="POST" action="/logout">
        <button type="submit" class="btn-danger">Logout</button>
      </form>`
    )
  );
});

// Optional Two-Factor Authentication (2FA) Setup
app.get("/setup-2fa", requireAuth, async (req, res) => {
  const secret = authenticator.generateSecret();
  req.session.temp2faSecret = secret;

  const otpauthUrl = authenticator.keyuri(req.session.username, "SecureLoginApp", secret);
  const qrImageUrl = await QRCode.toDataURL(otpauthUrl);

  res.send(
    renderPage(
      "Setup 2FA",
      `<h2>Two-Factor Authentication</h2>
      <p style="font-size:0.9rem;">Scan this QR code with Google Authenticator or Authy, then enter the 6-digit code below:</p>
      <div style="text-align:center; margin:1rem 0;">
        <img src="${qrImageUrl}" alt="2FA QR Code" style="border-radius:8px;" />
        <p style="font-size:0.8rem; color:#94a3b8;">Manual Secret: <code>${secret}</code></p>
      </div>
      <form method="POST" action="/setup-2fa">
        <label>Verification Code</label>
        <input type="text" name="token" maxlength="6" required />
        <button type="submit">Verify & Enable 2FA</button>
      </form>
      <div class="links"><a href="/dashboard">Cancel</a></div>`
    )
  );
});

app.post("/setup-2fa", requireAuth, (req, res) => {
  const { token } = req.body;
  const secret = req.session.temp2faSecret;

  if (!secret || !authenticator.check(token, secret)) {
    return res.send(
      renderPage(
        "2FA Error",
        `<div class="alert error">Invalid verification code. Please try again.</div>
         <div class="links"><a href="/setup-2fa">Retry Setup</a></div>`
      )
    );
  }

  const stmt = db.prepare(`UPDATE users SET twofa_secret = ?, twofa_enabled = 1 WHERE id = ?`);
  stmt.run(secret, req.session.userId);
  delete req.session.temp2faSecret;
  res.redirect("/dashboard");
});

// Logout & Session Destruction
app.post("/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("secure_sid");
    res.redirect("/login");
  });
});

app.listen(PORT, () => {
  console.log(`[✓] Secure Login System running at http://localhost:${PORT}`);
});