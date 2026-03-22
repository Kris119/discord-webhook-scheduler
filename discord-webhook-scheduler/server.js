const express = require('express');
const cors = require('cors');
const cron = require('node-cron');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const Database = require('better-sqlite3');
const path = require('path');
const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;

// ============ SECURITY CONFIG ============

const JWT_SECRET = process.env.JWT_SECRET;
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY;
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET;
const STRIPE_PRICE_ID = process.env.STRIPE_PRICE_ID;
const FRONTEND_URL = process.env.FRONTEND_URL || 'http://localhost:3000';
const NODE_ENV = process.env.NODE_ENV || 'development';

// CRITICAL: Require JWT_SECRET in production
if (NODE_ENV === 'production' && !JWT_SECRET) {
  console.error('FATAL: JWT_SECRET environment variable is required in production');
  process.exit(1);
}

// Use provided secret or generate one (dev only)
const jwtSecret = JWT_SECRET || crypto.randomBytes(64).toString('hex');

// Initialize Stripe only if key exists
let stripe = null;
if (STRIPE_SECRET_KEY) {
  stripe = require('stripe')(STRIPE_SECRET_KEY);
}

// ============ DATABASE ============

const DATA_DIR = process.env.DATA_PATH ? path.dirname(process.env.DATA_PATH) : './data';
const DB_PATH = path.join(DATA_DIR, 'dispatchify.db');

const fs = require('fs');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const db = new Database(DB_PATH);

// Create tables with security fields
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    plan TEXT DEFAULT 'free',
    stripeCustomerId TEXT,
    stripeSubscriptionId TEXT,
    createdAt TEXT NOT NULL,
    updatedAt TEXT NOT NULL,
    failedLoginAttempts INTEGER DEFAULT 0,
    lockedUntil TEXT,
    lastLoginAt TEXT,
    lastLoginIp TEXT,
    passwordChangedAt TEXT,
    emailVerified INTEGER DEFAULT 0,
    verificationToken TEXT,
    resetToken TEXT,
    resetTokenExpires TEXT
  );
  
  CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    userId TEXT NOT NULL,
    webhookUrl TEXT NOT NULL,
    content TEXT,
    username TEXT,
    avatarUrl TEXT,
    embed TEXT,
    scheduledTime TEXT NOT NULL,
    repeat TEXT DEFAULT 'once',
    timezone TEXT DEFAULT 'UTC',
    status TEXT DEFAULT 'pending',
    createdAt TEXT NOT NULL,
    lastRun TEXT,
    runCount INTEGER DEFAULT 0,
    FOREIGN KEY (userId) REFERENCES users(id) ON DELETE CASCADE
  );
  
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    userId TEXT NOT NULL,
    token TEXT UNIQUE NOT NULL,
    userAgent TEXT,
    ip TEXT,
    createdAt TEXT NOT NULL,
    expiresAt TEXT NOT NULL,
    FOREIGN KEY (userId) REFERENCES users(id) ON DELETE CASCADE
  );
  
  CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    userId TEXT,
    action TEXT NOT NULL,
    ip TEXT,
    userAgent TEXT,
    details TEXT,
    createdAt TEXT NOT NULL
  );
  
  CREATE INDEX IF NOT EXISTS idx_schedules_userId ON schedules(userId);
  CREATE INDEX IF NOT EXISTS idx_schedules_status ON schedules(status);
  CREATE INDEX IF NOT EXISTS idx_sessions_userId ON sessions(userId);
  CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token);
  CREATE INDEX IF NOT EXISTS idx_audit_userId ON audit_log(userId);
`);

console.log('Database initialized with security tables');

// ============ SECURITY MIDDLEWARE ============

// Helmet for security headers
app.use(helmet({
  contentSecurityPolicy: false, // Disable for API
  crossOriginEmbedderPolicy: false
}));

// Trust proxy for rate limiting behind Railway
app.set('trust proxy', 1);

// CORS - strict in production
const allowedOrigins = NODE_ENV === 'production' 
  ? [FRONTEND_URL, 'https://dispatchify.com', 'https://www.dispatchify.com']
  : true;

app.use(cors({
  origin: function(origin, callback) {
    if (!origin) return callback(null, true);
    if (allowedOrigins === true) return callback(null, true);
    if (allowedOrigins.includes(origin)) return callback(null, true);
    callback(new Error('Not allowed by CORS'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// Rate limiters
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // 10 attempts per window
  message: { error: 'Too many login attempts. Please try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.ip + ':' + (req.body?.email || 'unknown')
});

const signupLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 5, // 5 signups per hour per IP
  message: { error: 'Too many accounts created. Please try again later.' }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 60, // 60 requests per minute
  message: { error: 'Too many requests. Please slow down.' }
});

const scheduleLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 50, // 50 schedules per hour
  message: { error: 'Schedule limit reached. Please try again later.' }
});

// Apply API rate limiter to all routes
app.use('/api/', apiLimiter);

// Parse JSON for all routes except Stripe webhook
app.use((req, res, next) => {
  if (req.originalUrl === '/api/stripe/webhook') {
    next();
  } else {
    express.json({ limit: '10kb' })(req, res, next); // Limit body size
  }
});

app.use(cookieParser());

// ============ SECURITY HELPERS ============

// Audit logging
function auditLog(userId, action, req, details = null) {
  try {
    db.prepare(`
      INSERT INTO audit_log (id, userId, action, ip, userAgent, details, createdAt)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      uuidv4(),
      userId,
      action,
      getClientIp(req),
      req.headers['user-agent']?.substring(0, 500) || 'unknown',
      details ? JSON.stringify(details) : null,
      new Date().toISOString()
    );
  } catch (err) {
    console.error('Audit log error:', err);
  }
}

// Get real client IP
function getClientIp(req) {
  return req.headers['x-forwarded-for']?.split(',')[0]?.trim() || 
         req.headers['x-real-ip'] || 
         req.connection?.remoteAddress ||
         req.ip ||
         'unknown';
}

// Validate email format
function isValidEmail(email) {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email) && email.length <= 254;
}

// Validate password strength
function isStrongPassword(password) {
  // At least 8 chars, 1 uppercase, 1 lowercase, 1 number
  if (password.length < 8) return { valid: false, message: 'Password must be at least 8 characters' };
  if (password.length > 128) return { valid: false, message: 'Password too long' };
  if (!/[a-z]/.test(password)) return { valid: false, message: 'Password must contain a lowercase letter' };
  if (!/[A-Z]/.test(password)) return { valid: false, message: 'Password must contain an uppercase letter' };
  if (!/[0-9]/.test(password)) return { valid: false, message: 'Password must contain a number' };
  return { valid: true };
}

// Check if account is locked
function isAccountLocked(user) {
  if (!user.lockedUntil) return false;
  return new Date(user.lockedUntil) > new Date();
}

// Lock account after failed attempts
function handleFailedLogin(user, req) {
  const attempts = (user.failedLoginAttempts || 0) + 1;
  let lockedUntil = null;
  
  // Progressive lockout
  if (attempts >= 10) {
    lockedUntil = new Date(Date.now() + 60 * 60 * 1000).toISOString(); // 1 hour
  } else if (attempts >= 5) {
    lockedUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString(); // 15 minutes
  }
  
  db.prepare('UPDATE users SET failedLoginAttempts = ?, lockedUntil = ? WHERE id = ?')
    .run(attempts, lockedUntil, user.id);
  
  auditLog(user.id, 'LOGIN_FAILED', req, { attempts });
  
  return { attempts, lockedUntil };
}

// Reset failed attempts on successful login
function handleSuccessfulLogin(user, req) {
  const now = new Date().toISOString();
  db.prepare('UPDATE users SET failedLoginAttempts = 0, lockedUntil = NULL, lastLoginAt = ?, lastLoginIp = ? WHERE id = ?')
    .run(now, getClientIp(req), user.id);
  
  auditLog(user.id, 'LOGIN_SUCCESS', req);
}

// Generate secure token
function generateSecureToken() {
  return crypto.randomBytes(32).toString('hex');
}

// Sanitize user object for response (remove sensitive fields)
function sanitizeUser(user) {
  const { password, resetToken, resetTokenExpires, verificationToken, failedLoginAttempts, lockedUntil, ...safe } = user;
  return safe;
}

// ============ AUTH MIDDLEWARE ============

function authenticate(req, res, next) {
  const token = req.cookies.token || req.headers.authorization?.replace('Bearer ', '');
  
  if (!token) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  
  try {
    const decoded = jwt.verify(token, jwtSecret);
    
    // Check if session exists and is valid
    const session = db.prepare('SELECT * FROM sessions WHERE token = ? AND userId = ?')
      .get(token, decoded.id);
    
    if (!session) {
      return res.status(401).json({ error: 'Session expired' });
    }
    
    if (new Date(session.expiresAt) < new Date()) {
      db.prepare('DELETE FROM sessions WHERE id = ?').run(session.id);
      return res.status(401).json({ error: 'Session expired' });
    }
    
    // Check if user still exists and is not locked
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(decoded.id);
    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }
    
    if (isAccountLocked(user)) {
      return res.status(403).json({ error: 'Account temporarily locked' });
    }
    
    req.user = decoded;
    req.session = session;
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Token expired' });
    }
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function requirePro(req, res, next) {
  const user = db.prepare('SELECT plan FROM users WHERE id = ?').get(req.user.id);
  
  if (!user || user.plan !== 'pro') {
    auditLog(req.user.id, 'PRO_ACCESS_DENIED', req);
    return res.status(403).json({ error: 'Pro plan required' });
  }
  
  next();
}

// ============ AUTH ROUTES ============

// Sign up
app.post('/api/auth/signup', signupLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    
    // Validate inputs
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }
    
    const cleanEmail = email.toLowerCase().trim();
    
    if (!isValidEmail(cleanEmail)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }
    
    const passwordCheck = isStrongPassword(password);
    if (!passwordCheck.valid) {
      return res.status(400).json({ error: passwordCheck.message });
    }
    
    // Check if email exists
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(cleanEmail);
    if (existing) {
      // Don't reveal if email exists - timing attack prevention
      await bcrypt.hash(password, 12); // Same time as real hash
      return res.status(400).json({ error: 'Unable to create account' });
    }
    
    // Hash password with strong cost factor
    const hashedPassword = await bcrypt.hash(password, 12);
    
    // Create user
    const userId = uuidv4();
    const now = new Date().toISOString();
    const verificationToken = generateSecureToken();
    
    db.prepare(`
      INSERT INTO users (id, email, password, plan, createdAt, updatedAt, verificationToken, passwordChangedAt)
      VALUES (?, ?, ?, 'free', ?, ?, ?, ?)
    `).run(userId, cleanEmail, hashedPassword, now, now, verificationToken, now);
    
    // Create session
    const token = jwt.sign(
      { id: userId, email: cleanEmail, iat: Math.floor(Date.now() / 1000) },
      jwtSecret,
      { expiresIn: '7d' } // Shorter expiry for security
    );
    
    const sessionId = uuidv4();
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    
    db.prepare(`
      INSERT INTO sessions (id, userId, token, userAgent, ip, createdAt, expiresAt)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(sessionId, userId, token, req.headers['user-agent']?.substring(0, 500), getClientIp(req), now, expiresAt);
    
    // Set secure cookie
    res.cookie('token', token, {
      httpOnly: true,
      secure: NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: '/'
    });
    
    auditLog(userId, 'SIGNUP', req);
    
    res.json({ 
      success: true, 
      user: { id: userId, email: cleanEmail, plan: 'free' }
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }
    
    const cleanEmail = email.toLowerCase().trim();
    
    // Find user
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(cleanEmail);
    
    if (!user) {
      // Timing attack prevention - still hash even if user doesn't exist
      await bcrypt.hash(password, 12);
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    
    // Check if account is locked
    if (isAccountLocked(user)) {
      const lockTime = new Date(user.lockedUntil);
      const minutesLeft = Math.ceil((lockTime - new Date()) / 60000);
      return res.status(403).json({ 
        error: `Account locked. Try again in ${minutesLeft} minutes.` 
      });
    }
    
    // Check password
    const validPassword = await bcrypt.compare(password, user.password);
    
    if (!validPassword) {
      const result = handleFailedLogin(user, req);
      
      if (result.lockedUntil) {
        return res.status(403).json({ 
          error: 'Too many failed attempts. Account temporarily locked.' 
        });
      }
      
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    
    // Success - reset failed attempts
    handleSuccessfulLogin(user, req);
    
    // Invalidate old sessions (optional - for single session per user)
    // db.prepare('DELETE FROM sessions WHERE userId = ?').run(user.id);
    
    // Create new session
    const token = jwt.sign(
      { id: user.id, email: user.email, iat: Math.floor(Date.now() / 1000) },
      jwtSecret,
      { expiresIn: '7d' }
    );
    
    const now = new Date().toISOString();
    const sessionId = uuidv4();
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    
    db.prepare(`
      INSERT INTO sessions (id, userId, token, userAgent, ip, createdAt, expiresAt)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(sessionId, user.id, token, req.headers['user-agent']?.substring(0, 500), getClientIp(req), now, expiresAt);
    
    res.cookie('token', token, {
      httpOnly: true,
      secure: NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: '/'
    });
    
    res.json({ 
      success: true, 
      user: { id: user.id, email: user.email, plan: user.plan }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Logout
app.post('/api/auth/logout', authenticate, (req, res) => {
  try {
    // Delete current session
    db.prepare('DELETE FROM sessions WHERE token = ?').run(req.cookies.token);
    
    auditLog(req.user.id, 'LOGOUT', req);
    
    res.clearCookie('token', { path: '/' });
    res.json({ success: true });
  } catch (err) {
    console.error('Logout error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Logout all sessions
app.post('/api/auth/logout-all', authenticate, (req, res) => {
  try {
    const result = db.prepare('DELETE FROM sessions WHERE userId = ?').run(req.user.id);
    
    auditLog(req.user.id, 'LOGOUT_ALL', req, { sessions: result.changes });
    
    res.clearCookie('token', { path: '/' });
    res.json({ success: true, sessionsRevoked: result.changes });
  } catch (err) {
    console.error('Logout all error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Get current user
app.get('/api/auth/me', authenticate, (req, res) => {
  try {
    const user = db.prepare('SELECT id, email, plan, createdAt, lastLoginAt FROM users WHERE id = ?')
      .get(req.user.id);
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    res.json({ user });
  } catch (err) {
    console.error('Get user error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Change password
app.post('/api/auth/change-password', authenticate, authLimiter, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current and new password required' });
    }
    
    const passwordCheck = isStrongPassword(newPassword);
    if (!passwordCheck.valid) {
      return res.status(400).json({ error: passwordCheck.message });
    }
    
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    
    const validPassword = await bcrypt.compare(currentPassword, user.password);
    if (!validPassword) {
      auditLog(req.user.id, 'PASSWORD_CHANGE_FAILED', req);
      return res.status(401).json({ error: 'Current password is incorrect' });
    }
    
    const hashedPassword = await bcrypt.hash(newPassword, 12);
    const now = new Date().toISOString();
    
    db.prepare('UPDATE users SET password = ?, passwordChangedAt = ?, updatedAt = ? WHERE id = ?')
      .run(hashedPassword, now, now, req.user.id);
    
    // Invalidate all other sessions
    db.prepare('DELETE FROM sessions WHERE userId = ? AND token != ?')
      .run(req.user.id, req.cookies.token);
    
    auditLog(req.user.id, 'PASSWORD_CHANGED', req);
    
    res.json({ success: true });
  } catch (err) {
    console.error('Change password error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Get active sessions
app.get('/api/auth/sessions', authenticate, (req, res) => {
  try {
    const sessions = db.prepare(`
      SELECT id, userAgent, ip, createdAt, expiresAt 
      FROM sessions 
      WHERE userId = ? AND expiresAt > ?
      ORDER BY createdAt DESC
    `).all(req.user.id, new Date().toISOString());
    
    // Mark current session
    const currentToken = req.cookies.token;
    const currentSession = db.prepare('SELECT id FROM sessions WHERE token = ?').get(currentToken);
    
    const sessionsWithCurrent = sessions.map(s => ({
      ...s,
      current: s.id === currentSession?.id
    }));
    
    res.json({ sessions: sessionsWithCurrent });
  } catch (err) {
    console.error('Get sessions error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Revoke specific session
app.delete('/api/auth/sessions/:sessionId', authenticate, (req, res) => {
  try {
    const result = db.prepare('DELETE FROM sessions WHERE id = ? AND userId = ?')
      .run(req.params.sessionId, req.user.id);
    
    if (result.changes === 0) {
      return res.status(404).json({ error: 'Session not found' });
    }
    
    auditLog(req.user.id, 'SESSION_REVOKED', req, { sessionId: req.params.sessionId });
    
    res.json({ success: true });
  } catch (err) {
    console.error('Revoke session error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ============ PASSWORD RESET ============

// Request password reset
const resetLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 3, // 3 reset requests per hour per IP
  message: { error: 'Too many reset requests. Please try again later.' }
});

app.post('/api/auth/forgot-password', resetLimiter, async (req, res) => {
  try {
    const { email } = req.body;
    
    if (!email) {
      return res.status(400).json({ error: 'Email required' });
    }
    
    const cleanEmail = email.toLowerCase().trim();
    
    // Always return success to prevent email enumeration
    const successResponse = { 
      success: true, 
      message: 'If an account exists with this email, you will receive reset instructions.' 
    };
    
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(cleanEmail);
    
    if (!user) {
      // Simulate delay to prevent timing attacks
      await new Promise(resolve => setTimeout(resolve, 100 + Math.random() * 200));
      return res.json(successResponse);
    }
    
    // Check if there's already a valid reset token (prevent spam)
    if (user.resetTokenExpires && new Date(user.resetTokenExpires) > new Date()) {
      // Token still valid, don't generate new one but return success
      return res.json(successResponse);
    }
    
    // Generate secure reset token
    const rawToken = crypto.randomBytes(32).toString('hex');
    
    // Store HASHED token in DB (so if DB is leaked, tokens are useless)
    const hashedToken = crypto.createHash('sha256').update(rawToken).digest('hex');
    
    // Short expiry: 15 minutes
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    
    db.prepare('UPDATE users SET resetToken = ?, resetTokenExpires = ?, updatedAt = ? WHERE id = ?')
      .run(hashedToken, expiresAt, new Date().toISOString(), user.id);
    
    auditLog(user.id, 'PASSWORD_RESET_REQUESTED', req);
    
    // In production, send email here with the raw token
    // For now, log it (remove in production!)
    console.log(`[DEV] Password reset token for ${cleanEmail}: ${rawToken}`);
    console.log(`[DEV] Reset link: ${FRONTEND_URL}?reset=${rawToken}`);
    
    // TODO: Integrate email service (SendGrid, AWS SES, etc.)
    // await sendResetEmail(user.email, rawToken);
    
    res.json(successResponse);
  } catch (err) {
    console.error('Forgot password error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Verify reset token (check if valid before showing reset form)
app.post('/api/auth/verify-reset-token', async (req, res) => {
  try {
    const { token } = req.body;
    
    if (!token || token.length !== 64) {
      return res.status(400).json({ error: 'Invalid token' });
    }
    
    // Hash the provided token to compare with stored hash
    const hashedToken = crypto.createHash('sha256').update(token).digest('hex');
    
    const user = db.prepare(`
      SELECT id FROM users 
      WHERE resetToken = ? AND resetTokenExpires > ?
    `).get(hashedToken, new Date().toISOString());
    
    if (!user) {
      return res.status(400).json({ error: 'Invalid or expired reset token' });
    }
    
    res.json({ valid: true });
  } catch (err) {
    console.error('Verify reset token error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Reset password with token
app.post('/api/auth/reset-password', resetLimiter, async (req, res) => {
  try {
    const { token, newPassword } = req.body;
    
    if (!token || token.length !== 64) {
      return res.status(400).json({ error: 'Invalid token' });
    }
    
    if (!newPassword) {
      return res.status(400).json({ error: 'New password required' });
    }
    
    const passwordCheck = isStrongPassword(newPassword);
    if (!passwordCheck.valid) {
      return res.status(400).json({ error: passwordCheck.message });
    }
    
    // Hash the provided token to compare with stored hash
    const hashedToken = crypto.createHash('sha256').update(token).digest('hex');
    
    const user = db.prepare(`
      SELECT * FROM users 
      WHERE resetToken = ? AND resetTokenExpires > ?
    `).get(hashedToken, new Date().toISOString());
    
    if (!user) {
      auditLog(null, 'PASSWORD_RESET_FAILED_INVALID_TOKEN', req);
      return res.status(400).json({ error: 'Invalid or expired reset token' });
    }
    
    // Hash new password
    const hashedPassword = await bcrypt.hash(newPassword, 12);
    const now = new Date().toISOString();
    
    // Update password and INVALIDATE token (one-time use)
    db.prepare(`
      UPDATE users SET 
        password = ?, 
        resetToken = NULL, 
        resetTokenExpires = NULL, 
        passwordChangedAt = ?,
        failedLoginAttempts = 0,
        lockedUntil = NULL,
        updatedAt = ?
      WHERE id = ?
    `).run(hashedPassword, now, now, user.id);
    
    // Invalidate ALL existing sessions (force re-login)
    db.prepare('DELETE FROM sessions WHERE userId = ?').run(user.id);
    
    auditLog(user.id, 'PASSWORD_RESET_SUCCESS', req);
    
    res.json({ success: true, message: 'Password reset successfully. Please log in.' });
  } catch (err) {
    console.error('Reset password error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Delete account
app.delete('/api/auth/account', authenticate, async (req, res) => {
  try {
    const { password } = req.body;
    
    if (!password) {
      return res.status(400).json({ error: 'Password required to delete account' });
    }
    
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      auditLog(req.user.id, 'ACCOUNT_DELETE_FAILED', req);
      return res.status(401).json({ error: 'Incorrect password' });
    }
    
    // Cancel Stripe subscription if exists
    if (stripe && user.stripeSubscriptionId) {
      try {
        await stripe.subscriptions.cancel(user.stripeSubscriptionId);
      } catch (err) {
        console.error('Failed to cancel Stripe subscription:', err);
      }
    }
    
    // Delete user data
    db.prepare('DELETE FROM schedules WHERE userId = ?').run(req.user.id);
    db.prepare('DELETE FROM sessions WHERE userId = ?').run(req.user.id);
    db.prepare('DELETE FROM users WHERE id = ?').run(req.user.id);
    
    auditLog(null, 'ACCOUNT_DELETED', req, { deletedUserId: req.user.id, email: user.email });
    
    res.clearCookie('token', { path: '/' });
    res.json({ success: true });
  } catch (err) {
    console.error('Delete account error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ============ STRIPE ROUTES ============

app.post('/api/stripe/checkout', authenticate, async (req, res) => {
  if (!stripe) {
    return res.status(500).json({ error: 'Stripe not configured' });
  }
  
  try {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    if (user.plan === 'pro') {
      return res.status(400).json({ error: 'Already subscribed to Pro' });
    }
    
    let customerId = user.stripeCustomerId;
    
    if (!customerId) {
      const customer = await stripe.customers.create({
        email: user.email,
        metadata: { userId: user.id }
      });
      customerId = customer.id;
      
      db.prepare('UPDATE users SET stripeCustomerId = ?, updatedAt = ? WHERE id = ?')
        .run(customerId, new Date().toISOString(), user.id);
    }
    
    const session = await stripe.checkout.sessions.create({
      customer: customerId,
      payment_method_types: ['card'],
      line_items: [{
        price: STRIPE_PRICE_ID,
        quantity: 1
      }],
      mode: 'subscription',
      success_url: `${FRONTEND_URL}?upgrade=success`,
      cancel_url: `${FRONTEND_URL}?upgrade=cancelled`,
      metadata: { userId: user.id }
    });
    
    auditLog(user.id, 'STRIPE_CHECKOUT_CREATED', req);
    
    res.json({ url: session.url });
  } catch (err) {
    console.error('Stripe checkout error:', err);
    res.status(500).json({ error: 'Failed to create checkout session' });
  }
});

app.post('/api/stripe/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  if (!stripe) {
    return res.status(500).json({ error: 'Stripe not configured' });
  }
  
  const sig = req.headers['stripe-signature'];
  
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.error('Webhook signature verification failed:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }
  
  const now = new Date().toISOString();
  
  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object;
      const userId = session.metadata?.userId;
      
      if (userId) {
        db.prepare('UPDATE users SET plan = ?, stripeSubscriptionId = ?, updatedAt = ? WHERE id = ?')
          .run('pro', session.subscription, now, userId);
        auditLog(userId, 'UPGRADED_TO_PRO', { ip: 'stripe-webhook' }, { subscriptionId: session.subscription });
        console.log(`User ${userId} upgraded to Pro`);
      }
      break;
    }
    
    case 'customer.subscription.deleted': {
      const subscription = event.data.object;
      const customerId = subscription.customer;
      
      const user = db.prepare('SELECT id FROM users WHERE stripeCustomerId = ?').get(customerId);
      if (user) {
        db.prepare('UPDATE users SET plan = ?, stripeSubscriptionId = NULL, updatedAt = ? WHERE stripeCustomerId = ?')
          .run('free', now, customerId);
        auditLog(user.id, 'SUBSCRIPTION_CANCELLED', { ip: 'stripe-webhook' });
        console.log(`User ${user.id} subscription cancelled`);
      }
      break;
    }
    
    case 'invoice.payment_failed': {
      const invoice = event.data.object;
      const customerId = invoice.customer;
      
      const user = db.prepare('SELECT id FROM users WHERE stripeCustomerId = ?').get(customerId);
      if (user) {
        auditLog(user.id, 'PAYMENT_FAILED', { ip: 'stripe-webhook' });
        console.log(`Payment failed for user ${user.id}`);
      }
      break;
    }
  }
  
  res.json({ received: true });
});

app.post('/api/stripe/portal', authenticate, async (req, res) => {
  if (!stripe) {
    return res.status(500).json({ error: 'Stripe not configured' });
  }
  
  try {
    const user = db.prepare('SELECT stripeCustomerId FROM users WHERE id = ?').get(req.user.id);
    
    if (!user?.stripeCustomerId) {
      return res.status(400).json({ error: 'No subscription found' });
    }
    
    const session = await stripe.billingPortal.sessions.create({
      customer: user.stripeCustomerId,
      return_url: FRONTEND_URL
    });
    
    auditLog(req.user.id, 'STRIPE_PORTAL_ACCESSED', req);
    
    res.json({ url: session.url });
  } catch (err) {
    console.error('Portal error:', err);
    res.status(500).json({ error: 'Failed to create portal session' });
  }
});

// ============ SCHEDULE ROUTES ============

function processVariables(text) {
  if (!text) return text;
  
  const now = new Date();
  const day = now.getDate().toString().padStart(2, '0');
  const month = (now.getMonth() + 1).toString().padStart(2, '0');
  const year = now.getFullYear();
  const hours = now.getHours().toString().padStart(2, '0');
  const minutes = now.getMinutes().toString().padStart(2, '0');
  
  const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  const months = ['January', 'February', 'March', 'April', 'May', 'June', 
                  'July', 'August', 'September', 'October', 'November', 'December'];
  
  return text
    .replace(/\{date\}/g, `${day}/${month}/${year}`)
    .replace(/\{date_short\}/g, `${day}/${month}`)
    .replace(/\{time\}/g, `${hours}:${minutes}`)
    .replace(/\{datetime\}/g, `${day}/${month}/${year} ${hours}:${minutes}`)
    .replace(/\{day\}/g, days[now.getDay()])
    .replace(/\{month\}/g, months[now.getMonth()])
    .replace(/\{year\}/g, year.toString())
    .replace(/\{random\}/g, Math.floor(Math.random() * 1000).toString());
}

async function sendToDiscord(schedule) {
  const { webhookUrl, content, username, avatarUrl, embed } = schedule;
  const embedObj = embed ? JSON.parse(embed) : null;
  
  const processedContent = processVariables(content);
  
  const payload = {};
  
  if (processedContent) {
    payload.content = processedContent;
  }
  
  if (username) {
    payload.username = username;
  }
  
  if (avatarUrl) {
    payload.avatar_url = avatarUrl;
  }
  
  if (embedObj && (embedObj.title || embedObj.description)) {
    const embedPayload = {
      color: embedObj.color ? parseInt(embedObj.color.replace('#', ''), 16) : 5793266
    };
    
    if (embedObj.title) embedPayload.title = processVariables(embedObj.title);
    if (embedObj.description) embedPayload.description = processVariables(embedObj.description);
    if (embedObj.footer) embedPayload.footer = { text: processVariables(embedObj.footer) };
    if (embedObj.image) embedPayload.image = { url: embedObj.image };
    
    payload.embeds = [embedPayload];
  }
  
  try {
    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    
    return response.ok;
  } catch (err) {
    console.error('Error sending to Discord:', err);
    return false;
  }
}

// Health check (public)
app.get('/', (req, res) => {
  const scheduleCount = db.prepare('SELECT COUNT(*) as count FROM schedules WHERE status = ?').get('pending');
  res.json({ 
    status: 'ok', 
    schedules: scheduleCount.count,
    time: new Date().toISOString()
  });
});

// Create scheduled message
app.post('/api/schedule', authenticate, requirePro, scheduleLimiter, (req, res) => {
  try {
    const { 
      webhookUrl, 
      content, 
      username, 
      avatarUrl, 
      embed,
      scheduledTime,
      repeat,
      timezone
    } = req.body;
    
    // Validate webhook URL
    if (!webhookUrl || !webhookUrl.includes('discord.com/api/webhooks/')) {
      return res.status(400).json({ error: 'Invalid webhook URL' });
    }
    
    // Validate URL format
    try {
      new URL(webhookUrl);
    } catch {
      return res.status(400).json({ error: 'Invalid webhook URL format' });
    }
    
    if (!scheduledTime) {
      return res.status(400).json({ error: 'Scheduled time required' });
    }
    
    // Validate content length
    if (content && content.length > 2000) {
      return res.status(400).json({ error: 'Content exceeds 2000 characters' });
    }
    
    if (!content && (!embed || (!embed.title && !embed.description))) {
      return res.status(400).json({ error: 'Message content or embed required' });
    }
    
    // Validate repeat value
    const validRepeats = ['once', 'hourly', 'daily', 'weekly'];
    if (repeat && !validRepeats.includes(repeat)) {
      return res.status(400).json({ error: 'Invalid repeat value' });
    }
    
    // Check schedule limit per user
    const userSchedules = db.prepare('SELECT COUNT(*) as count FROM schedules WHERE userId = ? AND status = ?')
      .get(req.user.id, 'pending');
    
    if (userSchedules.count >= 50) {
      return res.status(400).json({ error: 'Maximum 50 active schedules allowed' });
    }
    
    const id = uuidv4();
    const now = new Date().toISOString();
    
    db.prepare(`
      INSERT INTO schedules (id, userId, webhookUrl, content, username, avatarUrl, embed, scheduledTime, repeat, timezone, status, createdAt)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
    `).run(
      id,
      req.user.id,
      webhookUrl,
      content || '',
      (username || '').substring(0, 80),
      avatarUrl || '',
      embed ? JSON.stringify(embed) : null,
      new Date(scheduledTime).toISOString(),
      repeat || 'once',
      timezone || 'UTC',
      now
    );
    
    const schedule = db.prepare('SELECT * FROM schedules WHERE id = ?').get(id);
    
    if (schedule.embed) {
      schedule.embed = JSON.parse(schedule.embed);
    }
    
    auditLog(req.user.id, 'SCHEDULE_CREATED', req, { scheduleId: id });
    
    res.json({ success: true, schedule });
  } catch (err) {
    console.error('Create schedule error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Get user's schedules
app.get('/api/schedules', authenticate, requirePro, (req, res) => {
  try {
    const schedules = db.prepare(`
      SELECT * FROM schedules 
      WHERE userId = ? AND status = 'pending'
      ORDER BY scheduledTime ASC
    `).all(req.user.id);
    
    schedules.forEach(s => {
      if (s.embed) {
        s.embed = JSON.parse(s.embed);
      }
    });
    
    res.json({ schedules });
  } catch (err) {
    console.error('Get schedules error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Get single schedule
app.get('/api/schedule/:id', authenticate, (req, res) => {
  try {
    const schedule = db.prepare('SELECT * FROM schedules WHERE id = ? AND userId = ?')
      .get(req.params.id, req.user.id);
    
    if (!schedule) {
      return res.status(404).json({ error: 'Schedule not found' });
    }
    
    if (schedule.embed) {
      schedule.embed = JSON.parse(schedule.embed);
    }
    
    res.json({ schedule });
  } catch (err) {
    console.error('Get schedule error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Delete schedule
app.delete('/api/schedule/:id', authenticate, (req, res) => {
  try {
    const result = db.prepare('DELETE FROM schedules WHERE id = ? AND userId = ?')
      .run(req.params.id, req.user.id);
    
    if (result.changes === 0) {
      return res.status(404).json({ error: 'Schedule not found' });
    }
    
    auditLog(req.user.id, 'SCHEDULE_DELETED', req, { scheduleId: req.params.id });
    
    res.json({ success: true });
  } catch (err) {
    console.error('Delete schedule error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ============ CRON JOB ============

cron.schedule('* * * * *', async () => {
  const now = new Date();
  
  const dueSchedules = db.prepare(`
    SELECT * FROM schedules 
    WHERE status = 'pending' AND scheduledTime <= ?
  `).all(now.toISOString());
  
  if (dueSchedules.length === 0) {
    return;
  }
  
  console.log(`[${now.toISOString()}] Processing ${dueSchedules.length} due messages`);
  
  for (const schedule of dueSchedules) {
    const success = await sendToDiscord(schedule);
    
    if (success) {
      console.log(`✓ Message ${schedule.id} sent`);
      
      if (schedule.repeat === 'once') {
        db.prepare('UPDATE schedules SET status = ?, lastRun = ?, runCount = runCount + 1 WHERE id = ?')
          .run('completed', now.toISOString(), schedule.id);
      } else {
        const nextTime = new Date(schedule.scheduledTime);
        
        switch (schedule.repeat) {
          case 'hourly':
            nextTime.setHours(nextTime.getHours() + 1);
            break;
          case 'daily':
            nextTime.setDate(nextTime.getDate() + 1);
            break;
          case 'weekly':
            nextTime.setDate(nextTime.getDate() + 7);
            break;
        }
        
        db.prepare('UPDATE schedules SET scheduledTime = ?, lastRun = ?, runCount = runCount + 1 WHERE id = ?')
          .run(nextTime.toISOString(), now.toISOString(), schedule.id);
      }
    } else {
      console.log(`✗ Message ${schedule.id} failed`);
      db.prepare('UPDATE schedules SET status = ?, lastRun = ? WHERE id = ?')
        .run('failed', now.toISOString(), schedule.id);
    }
  }
});

// Clean up expired sessions daily
cron.schedule('0 0 * * *', () => {
  const result = db.prepare('DELETE FROM sessions WHERE expiresAt < ?').run(new Date().toISOString());
  console.log(`Cleaned up ${result.changes} expired sessions`);
});

// ============ ERROR HANDLING ============

app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// ============ START SERVER ============

app.listen(PORT, () => {
  console.log(`Dispatchify server running on port ${PORT}`);
  console.log(`Environment: ${NODE_ENV}`);
  const userCount = db.prepare('SELECT COUNT(*) as count FROM users').get();
  const scheduleCount = db.prepare('SELECT COUNT(*) as count FROM schedules WHERE status = ?').get('pending');
  console.log(`Users: ${userCount.count}, Pending schedules: ${scheduleCount.count}`);
});
