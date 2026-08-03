const express = require('express');
const cors = require('cors');
const cron = require('node-cron');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');
const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const fs = require('fs');
const { OAuth2Client } = require('google-auth-library');

const app = express();
const PORT = process.env.PORT || 3000;

// ============ SECURITY CONFIG ============

const JWT_SECRET = process.env.JWT_SECRET;
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY;
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET;
const STRIPE_PRICE_ID = process.env.STRIPE_PRICE_ID;
const FRONTEND_URL = process.env.FRONTEND_URL || 'http://localhost:3000';
const NODE_ENV = process.env.NODE_ENV || 'development';
const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;

// Never crash on missing JWT_SECRET - auto-generate one and warn instead.
// Note: an auto-generated secret changes on every restart, which will log
// out all existing sessions. Set JWT_SECRET yourself to avoid that.
if (!JWT_SECRET) {
  console.warn('WARNING: JWT_SECRET not set. Generating a temporary one for this run.');
  console.warn('Sessions will not persist across restarts until you set JWT_SECRET in your host\'s environment variables.');
}

const jwtSecret = JWT_SECRET || crypto.randomBytes(64).toString('hex');

// Initialize Stripe only if key exists
let stripe = null;
if (STRIPE_SECRET_KEY) {
  stripe = require('stripe')(STRIPE_SECRET_KEY);
} else {
  console.warn('WARNING: STRIPE_SECRET_KEY not set. Payment features will not work until it is configured.');
}

// ============ GOOGLE OAUTH CONFIG ============
// From Google Cloud Console -> APIs & Services -> Credentials -> OAuth client ID.
// Used to verify that a token really came from Google and wasn't forged.
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;
let googleClient = null;
if (GOOGLE_CLIENT_ID) {
  googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);
} else {
  console.warn('WARNING: GOOGLE_CLIENT_ID not set. Google sign-in will not work until it is configured.');
}

// ============ JSON FILE DATABASE ============

// Works on any host: uses DATA_PATH if set (e.g. Railway/Render persistent volume),
// otherwise falls back to a local ./data folder that always exists.
const DATA_DIR = process.env.DATA_PATH ? path.dirname(process.env.DATA_PATH) : path.join(__dirname, 'data');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
const SCHEDULES_FILE = path.join(DATA_DIR, 'schedules.json');
const AUDIT_FILE = path.join(DATA_DIR, 'audit.json');
const FAVORITES_FILE = path.join(DATA_DIR, 'favorites.json');

// Database helpers
function loadData(file) {
  try {
    if (fs.existsSync(file)) {
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    }
  } catch (err) {
    console.error(`Error loading ${file}:`, err);
  }
  return [];
}

function saveData(file, data) {
  try {
    fs.writeFileSync(file, JSON.stringify(data, null, 2));
  } catch (err) {
    console.error(`Error saving ${file}:`, err);
  }
}

// In-memory data (loaded from files)
let users = loadData(USERS_FILE);
let sessions = loadData(SESSIONS_FILE);
let schedules = loadData(SCHEDULES_FILE);
let auditLog = loadData(AUDIT_FILE);
let favorites = loadData(FAVORITES_FILE);

console.log(`Database loaded: ${users.length} users, ${sessions.length} sessions, ${schedules.length} schedules, ${favorites.length} favorites`);

// ============ SECURITY MIDDLEWARE ============

app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false
}));

app.set('trust proxy', 1);

app.use(cors({
  origin: function(origin, callback) {
    if (!origin) return callback(null, true);
    callback(null, true);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// Rate limiters
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { error: 'Too many login attempts. Please try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.ip + ':' + (req.body?.email || 'unknown')
});

const signupLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5,
  message: { error: 'Too many accounts created. Please try again later.' }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  message: { error: 'Too many requests. Please slow down.' }
});

const scheduleLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 50,
  message: { error: 'Schedule limit reached. Please try again later.' }
});

const resetLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 3,
  message: { error: 'Too many reset requests. Please try again later.' }
});

app.use('/api/', apiLimiter);

app.use((req, res, next) => {
  if (req.originalUrl === '/api/stripe/webhook') {
    next();
  } else {
    express.json({ limit: '10kb' })(req, res, next);
  }
});

app.use(cookieParser());

// ============ SECURITY HELPERS ============

function audit(userId, action, req, details = null) {
  try {
    auditLog.push({
      id: uuidv4(),
      userId,
      action,
      ip: getClientIp(req),
      userAgent: (req.headers?.['user-agent'] || 'unknown').substring(0, 500),
      details,
      createdAt: new Date().toISOString()
    });
    // Keep only last 1000 entries
    if (auditLog.length > 1000) auditLog = auditLog.slice(-1000);
    saveData(AUDIT_FILE, auditLog);
  } catch (err) {
    console.error('Audit log error:', err);
  }
}

function getClientIp(req) {
  return req.headers['x-forwarded-for']?.split(',')[0]?.trim() || 
         req.headers['x-real-ip'] || 
         req.connection?.remoteAddress ||
         req.ip || 'unknown';
}

function isValidEmail(email) {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email) && email.length <= 254;
}

function isStrongPassword(password) {
  if (password.length < 8) return { valid: false, message: 'Password must be at least 8 characters' };
  if (password.length > 128) return { valid: false, message: 'Password too long' };
  if (!/[a-z]/.test(password)) return { valid: false, message: 'Password must contain a lowercase letter' };
  if (!/[A-Z]/.test(password)) return { valid: false, message: 'Password must contain an uppercase letter' };
  if (!/[0-9]/.test(password)) return { valid: false, message: 'Password must contain a number' };
  return { valid: true };
}

function isAccountLocked(user) {
  if (!user.lockedUntil) return false;
  return new Date(user.lockedUntil) > new Date();
}

function handleFailedLogin(user, req) {
  const attempts = (user.failedLoginAttempts || 0) + 1;
  let lockedUntil = null;
  
  if (attempts >= 10) {
    lockedUntil = new Date(Date.now() + 60 * 60 * 1000).toISOString();
  } else if (attempts >= 5) {
    lockedUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  }
  
  user.failedLoginAttempts = attempts;
  user.lockedUntil = lockedUntil;
  saveData(USERS_FILE, users);
  
  audit(user.id, 'LOGIN_FAILED', req, { attempts });
  
  return { attempts, lockedUntil };
}

function handleSuccessfulLogin(user, req) {
  user.failedLoginAttempts = 0;
  user.lockedUntil = null;
  user.lastLoginAt = new Date().toISOString();
  user.lastLoginIp = getClientIp(req);
  saveData(USERS_FILE, users);
  
  audit(user.id, 'LOGIN_SUCCESS', req);
}

function generateSecureToken() {
  return crypto.randomBytes(32).toString('hex');
}

// ============ AUTH MIDDLEWARE ============

function authenticate(req, res, next) {
  const token = req.cookies.token || req.headers.authorization?.replace('Bearer ', '');
  
  if (!token) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  
  try {
    const decoded = jwt.verify(token, jwtSecret);
    
    const session = sessions.find(s => s.token === token && s.userId === decoded.id);
    
    if (!session) {
      return res.status(401).json({ error: 'Session expired' });
    }
    
    if (new Date(session.expiresAt) < new Date()) {
      sessions = sessions.filter(s => s.id !== session.id);
      saveData(SESSIONS_FILE, sessions);
      return res.status(401).json({ error: 'Session expired' });
    }
    
    const user = users.find(u => u.id === decoded.id);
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
  const user = users.find(u => u.id === req.user.id);
  
  if (!user || user.plan !== 'pro') {
    audit(req.user.id, 'PRO_ACCESS_DENIED', req);
    return res.status(403).json({ error: 'Pro plan required' });
  }
  
  next();
}

// ============ AUTH ROUTES ============

// Google Sign-In: verifies the ID token from Google Identity Services (sent by
// the frontend after a successful Google login), then finds or creates a
// matching user. Google's own verification is what proves the person controls
// that email - no separate email verification step needed on our side.
app.post('/api/auth/google', authLimiter, async (req, res) => {
  try {
    if (!googleClient) {
      return res.status(503).json({ error: 'Google sign-in is not configured' });
    }

    const { credential } = req.body;
    if (!credential) {
      return res.status(400).json({ error: 'Missing Google credential' });
    }

    let payload;
    try {
      const ticket = await googleClient.verifyIdToken({
        idToken: credential,
        audience: GOOGLE_CLIENT_ID
      });
      payload = ticket.getPayload();
    } catch (verifyErr) {
      console.error('Google token verification failed:', verifyErr.message);
      return res.status(401).json({ error: 'Invalid Google credential' });
    }

    const googleId = payload.sub;
    const cleanEmail = (payload.email || '').toLowerCase().trim();

    if (!googleId || !cleanEmail) {
      return res.status(400).json({ error: 'Google account missing required info' });
    }

    const now = new Date().toISOString();
    let user = users.find(u => u.googleId === googleId);

    if (!user) {
      // No existing Google-linked account. Check if this email already exists
      // from a legacy password signup - only link if that account has never
      // been used with a password (password === null), since Google's
      // verification is real proof of ownership but a stray unverified
      // password-only account with the same typed-in email is not.
      const existingByEmail = users.find(u => u.email === cleanEmail);

      if (existingByEmail && existingByEmail.password) {
        // A password-based account already owns this email. Do not silently
        // merge - that would let anyone who signs in with Google under a
        // typed (not verified) email take over an existing account.
        return res.status(409).json({
          error: 'An account with this email already exists. Log in with your password instead.'
        });
      }

      if (existingByEmail) {
        // Existing account has no password (shouldn't normally happen given
        // current signup flow, but handled safely) - link Google to it.
        existingByEmail.googleId = googleId;
        existingByEmail.googleName = payload.name || null;
        existingByEmail.googlePicture = payload.picture || null;
        existingByEmail.updatedAt = now;
        user = existingByEmail;
      } else {
        user = {
          id: uuidv4(),
          email: cleanEmail,
          password: null,
          googleId,
          googleName: payload.name || null,
          googlePicture: payload.picture || null,
          plan: 'free',
          stripeCustomerId: null,
          stripeSubscriptionId: null,
          createdAt: now,
          updatedAt: now,
          failedLoginAttempts: 0,
          lockedUntil: null,
          lastLoginAt: now,
          lastLoginIp: getClientIp(req),
          passwordChangedAt: null,
          resetToken: null,
          resetTokenExpires: null
        };
        users.push(user);
        audit(user.id, 'SIGNUP_GOOGLE', req);
      }

      saveData(USERS_FILE, users);
    } else {
      user.lastLoginAt = now;
      user.lastLoginIp = getClientIp(req);
      user.updatedAt = now;
      saveData(USERS_FILE, users);
    }

    const token = jwt.sign(
      { id: user.id, email: user.email, iat: Math.floor(Date.now() / 1000) },
      jwtSecret,
      { expiresIn: '7d' }
    );

    const session = {
      id: uuidv4(),
      userId: user.id,
      token,
      userAgent: (req.headers['user-agent'] || '').substring(0, 500),
      ip: getClientIp(req),
      createdAt: now,
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()
    };

    sessions.push(session);
    saveData(SESSIONS_FILE, sessions);

    res.cookie('token', token, {
      httpOnly: true,
      secure: NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: '/'
    });

    audit(user.id, 'LOGIN_GOOGLE', req);

    res.json({
      success: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        plan: user.plan,
        name: user.googleName,
        picture: user.googlePicture,
        hasPassword: !!user.password,
        cancelAtPeriodEnd: !!user.cancelAtPeriodEnd,
        currentPeriodEnd: user.currentPeriodEnd || null
      }
    });
  } catch (err) {
    console.error('Google auth error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/signup', signupLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    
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
    
    const existing = users.find(u => u.email === cleanEmail);
    if (existing) {
      await bcrypt.hash(password, 12);
      return res.status(400).json({ error: 'Unable to create account' });
    }
    
    const hashedPassword = await bcrypt.hash(password, 12);
    const userId = uuidv4();
    const now = new Date().toISOString();
    
    const newUser = {
      id: userId,
      email: cleanEmail,
      password: hashedPassword,
      plan: 'free',
      stripeCustomerId: null,
      stripeSubscriptionId: null,
      createdAt: now,
      updatedAt: now,
      failedLoginAttempts: 0,
      lockedUntil: null,
      lastLoginAt: now,
      lastLoginIp: getClientIp(req),
      passwordChangedAt: now,
      resetToken: null,
      resetTokenExpires: null
    };
    
    users.push(newUser);
    saveData(USERS_FILE, users);
    
    const token = jwt.sign(
      { id: userId, email: cleanEmail, iat: Math.floor(Date.now() / 1000) },
      jwtSecret,
      { expiresIn: '7d' }
    );
    
    const session = {
      id: uuidv4(),
      userId,
      token,
      userAgent: (req.headers['user-agent'] || '').substring(0, 500),
      ip: getClientIp(req),
      createdAt: now,
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()
    };
    
    sessions.push(session);
    saveData(SESSIONS_FILE, sessions);
    
    res.cookie('token', token, {
      httpOnly: true,
      secure: NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: '/'
    });
    
    audit(userId, 'SIGNUP', req);
    
    res.json({ 
      success: true, 
      token,
      user: { id: userId, email: cleanEmail, plan: 'free' }
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }
    
    const cleanEmail = email.toLowerCase().trim();
    const user = users.find(u => u.email === cleanEmail);
    
    if (!user) {
      await bcrypt.hash(password, 12);
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    
    if (isAccountLocked(user)) {
      const lockTime = new Date(user.lockedUntil);
      const minutesLeft = Math.ceil((lockTime - new Date()) / 60000);
      return res.status(403).json({ 
        error: `Account locked. Try again in ${minutesLeft} minutes.` 
      });
    }
    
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
    
    handleSuccessfulLogin(user, req);
    
    const token = jwt.sign(
      { id: user.id, email: user.email, iat: Math.floor(Date.now() / 1000) },
      jwtSecret,
      { expiresIn: '7d' }
    );
    
    const now = new Date().toISOString();
    const session = {
      id: uuidv4(),
      userId: user.id,
      token,
      userAgent: (req.headers['user-agent'] || '').substring(0, 500),
      ip: getClientIp(req),
      createdAt: now,
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()
    };
    
    sessions.push(session);
    saveData(SESSIONS_FILE, sessions);
    
    res.cookie('token', token, {
      httpOnly: true,
      secure: NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: '/'
    });
    
    res.json({ 
      success: true,
      token,
      user: { id: user.id, email: user.email, plan: user.plan }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/logout', authenticate, (req, res) => {
  try {
    sessions = sessions.filter(s => s.token !== req.cookies.token);
    saveData(SESSIONS_FILE, sessions);
    
    audit(req.user.id, 'LOGOUT', req);
    
    res.clearCookie('token', { path: '/' });
    res.json({ success: true });
  } catch (err) {
    console.error('Logout error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/logout-all', authenticate, (req, res) => {
  try {
    const count = sessions.filter(s => s.userId === req.user.id).length;
    sessions = sessions.filter(s => s.userId !== req.user.id);
    saveData(SESSIONS_FILE, sessions);
    
    audit(req.user.id, 'LOGOUT_ALL', req, { sessions: count });
    
    res.clearCookie('token', { path: '/' });
    res.json({ success: true, sessionsRevoked: count });
  } catch (err) {
    console.error('Logout all error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/auth/me', authenticate, (req, res) => {
  try {
    const user = users.find(u => u.id === req.user.id);
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    res.json({ 
      user: { 
        id: user.id, 
        email: user.email, 
        plan: user.plan, 
        createdAt: user.createdAt,
        lastLoginAt: user.lastLoginAt,
        hasPassword: !!user.password,
        picture: user.googlePicture || null,
        name: user.googleName || null,
        cancelAtPeriodEnd: !!user.cancelAtPeriodEnd,
        currentPeriodEnd: user.currentPeriodEnd || null
      }
    });
  } catch (err) {
    console.error('Get user error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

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
    
    const user = users.find(u => u.id === req.user.id);

    if (!user.password) {
      return res.status(400).json({ error: 'This account signs in with Google and has no password to change.' });
    }
    
    const validPassword = await bcrypt.compare(currentPassword, user.password);
    if (!validPassword) {
      audit(req.user.id, 'PASSWORD_CHANGE_FAILED', req);
      return res.status(401).json({ error: 'Current password is incorrect' });
    }
    
    user.password = await bcrypt.hash(newPassword, 12);
    user.passwordChangedAt = new Date().toISOString();
    user.updatedAt = new Date().toISOString();
    saveData(USERS_FILE, users);
    
    // Invalidate other sessions
    const currentToken = req.cookies.token;
    sessions = sessions.filter(s => s.userId !== req.user.id || s.token === currentToken);
    saveData(SESSIONS_FILE, sessions);
    
    audit(req.user.id, 'PASSWORD_CHANGED', req);
    
    res.json({ success: true });
  } catch (err) {
    console.error('Change password error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Password reset routes
app.post('/api/auth/forgot-password', resetLimiter, async (req, res) => {
  try {
    const { email } = req.body;
    
    if (!email) {
      return res.status(400).json({ error: 'Email required' });
    }
    
    const cleanEmail = email.toLowerCase().trim();
    const successResponse = { 
      success: true, 
      message: 'If an account exists with this email, you will receive reset instructions.' 
    };
    
    const user = users.find(u => u.email === cleanEmail);
    
    if (!user) {
      await new Promise(resolve => setTimeout(resolve, 100 + Math.random() * 200));
      return res.json(successResponse);
    }
    
    if (user.resetTokenExpires && new Date(user.resetTokenExpires) > new Date()) {
      return res.json(successResponse);
    }
    
    const rawToken = crypto.randomBytes(32).toString('hex');
    const hashedToken = crypto.createHash('sha256').update(rawToken).digest('hex');
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    
    user.resetToken = hashedToken;
    user.resetTokenExpires = expiresAt;
    user.updatedAt = new Date().toISOString();
    saveData(USERS_FILE, users);
    
    audit(user.id, 'PASSWORD_RESET_REQUESTED', req);
    
    console.log(`[DEV] Password reset token for ${cleanEmail}: ${rawToken}`);
    console.log(`[DEV] Reset link: ${FRONTEND_URL}?reset=${rawToken}`);
    
    res.json(successResponse);
  } catch (err) {
    console.error('Forgot password error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/verify-reset-token', async (req, res) => {
  try {
    const { token } = req.body;
    
    if (!token || token.length !== 64) {
      return res.status(400).json({ error: 'Invalid token' });
    }
    
    const hashedToken = crypto.createHash('sha256').update(token).digest('hex');
    const user = users.find(u => 
      u.resetToken === hashedToken && 
      u.resetTokenExpires && 
      new Date(u.resetTokenExpires) > new Date()
    );
    
    if (!user) {
      return res.status(400).json({ error: 'Invalid or expired reset token' });
    }
    
    res.json({ valid: true });
  } catch (err) {
    console.error('Verify reset token error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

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
    
    const hashedToken = crypto.createHash('sha256').update(token).digest('hex');
    const user = users.find(u => 
      u.resetToken === hashedToken && 
      u.resetTokenExpires && 
      new Date(u.resetTokenExpires) > new Date()
    );
    
    if (!user) {
      audit(null, 'PASSWORD_RESET_FAILED_INVALID_TOKEN', req);
      return res.status(400).json({ error: 'Invalid or expired reset token' });
    }
    
    const now = new Date().toISOString();
    user.password = await bcrypt.hash(newPassword, 12);
    user.resetToken = null;
    user.resetTokenExpires = null;
    user.passwordChangedAt = now;
    user.failedLoginAttempts = 0;
    user.lockedUntil = null;
    user.updatedAt = now;
    saveData(USERS_FILE, users);
    
    // Invalidate all sessions
    sessions = sessions.filter(s => s.userId !== user.id);
    saveData(SESSIONS_FILE, sessions);
    
    audit(user.id, 'PASSWORD_RESET_SUCCESS', req);
    
    res.json({ success: true, message: 'Password reset successfully. Please log in.' });
  } catch (err) {
    console.error('Reset password error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/auth/sessions', authenticate, (req, res) => {
  try {
    const userSessions = sessions
      .filter(s => s.userId === req.user.id && new Date(s.expiresAt) > new Date())
      .map(s => ({
        id: s.id,
        userAgent: s.userAgent,
        ip: s.ip,
        createdAt: s.createdAt,
        expiresAt: s.expiresAt,
        current: s.token === req.cookies.token
      }));
    
    res.json({ sessions: userSessions });
  } catch (err) {
    console.error('Get sessions error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/auth/sessions/:sessionId', authenticate, (req, res) => {
  try {
    const idx = sessions.findIndex(s => s.id === req.params.sessionId && s.userId === req.user.id);
    
    if (idx === -1) {
      return res.status(404).json({ error: 'Session not found' });
    }
    
    sessions.splice(idx, 1);
    saveData(SESSIONS_FILE, sessions);
    
    audit(req.user.id, 'SESSION_REVOKED', req, { sessionId: req.params.sessionId });
    
    res.json({ success: true });
  } catch (err) {
    console.error('Revoke session error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/auth/account', authenticate, async (req, res) => {
  try {
    const user = users.find(u => u.id === req.user.id);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Password-based accounts must confirm with their password. Google-only
    // accounts (no password set) skip this check, since being authenticated
    // via a valid session token is already sufficient proof for them - there's
    // no password to check against.
    if (user.password) {
      const { password } = req.body;

      if (!password) {
        return res.status(400).json({ error: 'Password required to delete account' });
      }

      const validPassword = await bcrypt.compare(password, user.password);
      if (!validPassword) {
        audit(req.user.id, 'ACCOUNT_DELETE_FAILED', req);
        return res.status(401).json({ error: 'Incorrect password' });
      }
    }
    
    if (stripe && user.stripeSubscriptionId) {
      try {
        await stripe.subscriptions.cancel(user.stripeSubscriptionId);
      } catch (err) {
        console.error('Failed to cancel Stripe subscription:', err);
      }
    }
    
    const userId = req.user.id;
    const userEmail = user.email;
    
    users = users.filter(u => u.id !== userId);
    sessions = sessions.filter(s => s.userId !== userId);
    schedules = schedules.filter(s => s.userId !== userId);
    favorites = favorites.filter(f => f.userId !== userId);
    
    saveData(USERS_FILE, users);
    saveData(SESSIONS_FILE, sessions);
    saveData(SCHEDULES_FILE, schedules);
    saveData(FAVORITES_FILE, favorites);
    
    audit(null, 'ACCOUNT_DELETED', req, { deletedUserId: userId, email: userEmail });
    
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
    const user = users.find(u => u.id === req.user.id);
    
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
      
      user.stripeCustomerId = customerId;
      user.updatedAt = new Date().toISOString();
      saveData(USERS_FILE, users);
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
    
    audit(user.id, 'STRIPE_CHECKOUT_CREATED', req);
    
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
        const user = users.find(u => u.id === userId);
        if (user) {
          user.plan = 'pro';
          user.stripeSubscriptionId = session.subscription;
          user.updatedAt = now;
          saveData(USERS_FILE, users);
          audit(userId, 'UPGRADED_TO_PRO', { ip: 'stripe-webhook' }, { subscriptionId: session.subscription });
          console.log(`User ${userId} upgraded to Pro`);
        }
      }
      break;
    }
    
    case 'customer.subscription.updated': {
      const subscription = event.data.object;
      const customerId = subscription.customer;

      const user = users.find(u => u.stripeCustomerId === customerId);
      if (user) {
        // cancel_at_period_end is true the moment someone schedules a
        // cancellation (e.g. via the billing portal) - the subscription
        // stays active/Pro until current_period_end, then Stripe fires
        // customer.subscription.deleted separately once it actually ends.
        //
        // Newer Stripe API versions moved current_period_end off the
        // top-level subscription object and onto each subscription item
        // instead, so it must be read from there (falls back to the
        // top-level field for older API versions/accounts that still use it).
        const periodEnd = subscription.current_period_end
          || subscription.items?.data?.[0]?.current_period_end;

        user.cancelAtPeriodEnd = !!subscription.cancel_at_period_end;
        user.currentPeriodEnd = periodEnd
          ? new Date(periodEnd * 1000).toISOString()
          : null;
        user.updatedAt = now;
        saveData(USERS_FILE, users);
        audit(user.id, 'SUBSCRIPTION_UPDATED', { ip: 'stripe-webhook' }, {
          cancelAtPeriodEnd: user.cancelAtPeriodEnd,
          currentPeriodEnd: user.currentPeriodEnd
        });
        console.log(`User ${user.id} subscription updated (cancelAtPeriodEnd: ${user.cancelAtPeriodEnd})`);
      }
      break;
    }

    case 'customer.subscription.deleted': {
      const subscription = event.data.object;
      const customerId = subscription.customer;
      
      const user = users.find(u => u.stripeCustomerId === customerId);
      if (user) {
        user.plan = 'free';
        user.stripeSubscriptionId = null;
        user.cancelAtPeriodEnd = false;
        user.currentPeriodEnd = null;
        user.updatedAt = now;
        saveData(USERS_FILE, users);
        audit(user.id, 'SUBSCRIPTION_CANCELLED', { ip: 'stripe-webhook' });
        console.log(`User ${user.id} subscription cancelled`);
      }
      break;
    }
    
    case 'invoice.payment_failed': {
      const invoice = event.data.object;
      const customerId = invoice.customer;
      
      const user = users.find(u => u.stripeCustomerId === customerId);
      if (user) {
        audit(user.id, 'PAYMENT_FAILED', { ip: 'stripe-webhook' });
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
    const user = users.find(u => u.id === req.user.id);
    
    if (!user?.stripeCustomerId) {
      return res.status(400).json({ error: 'No subscription found' });
    }
    
    const session = await stripe.billingPortal.sessions.create({
      customer: user.stripeCustomerId,
      return_url: FRONTEND_URL
    });
    
    audit(req.user.id, 'STRIPE_PORTAL_ACCESSED', req);
    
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

// Webhook health tracking
const webhookHealth = new Map(); // webhookUrl -> { lastCheck, status, failCount, lastError }

async function checkWebhookHealth(webhookUrl) {
  try {
    const response = await fetch(webhookUrl, { method: 'GET' });
    const isHealthy = response.ok;
    
    let webhookInfo = null;
    if (isHealthy) {
      try {
        webhookInfo = await response.json();
      } catch (e) {
        // Couldn't parse JSON, but webhook is still valid
      }
    }
    
    webhookHealth.set(webhookUrl, {
      lastCheck: new Date().toISOString(),
      status: isHealthy ? 'online' : 'offline',
      failCount: isHealthy ? 0 : (webhookHealth.get(webhookUrl)?.failCount || 0) + 1,
      lastError: isHealthy ? null : `HTTP ${response.status}`,
      webhookInfo: webhookInfo
    });
    
    return isHealthy;
  } catch (err) {
    webhookHealth.set(webhookUrl, {
      lastCheck: new Date().toISOString(),
      status: 'offline',
      failCount: (webhookHealth.get(webhookUrl)?.failCount || 0) + 1,
      lastError: err.message,
      webhookInfo: null
    });
    return false;
  }
}

async function sendToDiscord(schedule, retryCount = 0) {
  const MAX_RETRIES = 3;
  const RETRY_DELAYS = [5000, 15000, 30000]; // 5s, 15s, 30s
  
  const { webhookUrl, content, username, avatarUrl, embed } = schedule;
  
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
  
  if (embed && (embed.title || embed.description)) {
    const embedPayload = {
      color: embed.color ? parseInt(embed.color.replace('#', ''), 16) : 5793266
    };
    
    if (embed.title) embedPayload.title = processVariables(embed.title);
    if (embed.description) embedPayload.description = processVariables(embed.description);
    if (embed.footer) embedPayload.footer = { text: processVariables(embed.footer) };
    if (embed.image) embedPayload.image = { url: embed.image };
    
    payload.embeds = [embedPayload];
  }
  
  try {
    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    
    if (response.ok) {
      // Update health status on success
      webhookHealth.set(webhookUrl, {
        lastCheck: new Date().toISOString(),
        status: 'healthy',
        failCount: 0,
        lastError: null
      });
      console.log(`[SEND] Success for schedule ${schedule.id}`);
      return true;
    }
    
    // Handle rate limiting
    if (response.status === 429) {
      const retryAfter = response.headers.get('retry-after') || 5;
      console.log(`[SEND] Rate limited, retry after ${retryAfter}s`);
      
      if (retryCount < MAX_RETRIES) {
        await new Promise(r => setTimeout(r, retryAfter * 1000));
        return sendToDiscord(schedule, retryCount + 1);
      }
    }
    
    // Handle other errors with retry
    if (retryCount < MAX_RETRIES && response.status >= 500) {
      console.log(`[SEND] Server error ${response.status}, retry ${retryCount + 1}/${MAX_RETRIES}`);
      await new Promise(r => setTimeout(r, RETRY_DELAYS[retryCount]));
      return sendToDiscord(schedule, retryCount + 1);
    }
    
    // Update health status on failure
    webhookHealth.set(webhookUrl, {
      lastCheck: new Date().toISOString(),
      status: 'unhealthy',
      failCount: (webhookHealth.get(webhookUrl)?.failCount || 0) + 1,
      lastError: `HTTP ${response.status}`
    });
    
    console.error(`[SEND] Failed for schedule ${schedule.id}: HTTP ${response.status}`);
    return false;
    
  } catch (err) {
    console.error(`[SEND] Error for schedule ${schedule.id}:`, err.message);
    
    // Retry on network errors
    if (retryCount < MAX_RETRIES) {
      console.log(`[SEND] Network error, retry ${retryCount + 1}/${MAX_RETRIES}`);
      await new Promise(r => setTimeout(r, RETRY_DELAYS[retryCount]));
      return sendToDiscord(schedule, retryCount + 1);
    }
    
    // Update health status
    webhookHealth.set(webhookUrl, {
      lastCheck: new Date().toISOString(),
      status: 'error',
      failCount: (webhookHealth.get(webhookUrl)?.failCount || 0) + 1,
      lastError: err.message
    });
    
    return false;
  }
}

// ============ WEBHOOK HEALTH API ============

// Check a webhook's health (Pro feature)
app.post('/api/webhook/check', authenticate, async (req, res) => {
  try {
    const { webhookUrl } = req.body;
    
    if (!webhookUrl || !webhookUrl.includes('discord.com/api/webhooks/')) {
      return res.status(400).json({ error: 'Invalid webhook URL' });
    }
    
    const isHealthy = await checkWebhookHealth(webhookUrl);
    const health = webhookHealth.get(webhookUrl);
    
    res.json({
      success: true,
      healthy: isHealthy,
      health: health,
      webhookInfo: health?.webhookInfo || null
    });
  } catch (err) {
    console.error('Webhook check error:', err);
    res.status(500).json({ error: 'Failed to check webhook' });
  }
});

// Get health status for all user's webhooks
app.get('/api/webhooks/health', authenticate, (req, res) => {
  try {
    // Get unique webhooks from user's schedules
    const userSchedules = schedules.filter(s => s.userId === req.user.id);
    const uniqueWebhooks = [...new Set(userSchedules.map(s => s.webhookUrl))];
    
    const healthStatus = uniqueWebhooks.map(url => ({
      webhookUrl: url.substring(0, 60) + '...', // Truncate for privacy
      ...(webhookHealth.get(url) || { status: 'unknown', lastCheck: null })
    }));
    
    res.json({
      success: true,
      webhooks: healthStatus
    });
  } catch (err) {
    console.error('Webhook health list error:', err);
    res.status(500).json({ error: 'Failed to get webhook health' });
  }
});

// ============ FAVORITES API ============

// Get user's favorites
app.get('/api/favorites', authenticate, (req, res) => {
  try {
    const userFavorites = favorites.filter(f => f.userId === req.user.id);
    res.json({ success: true, favorites: userFavorites });
  } catch (err) {
    console.error('Get favorites error:', err);
    res.status(500).json({ error: 'Failed to get favorites' });
  }
});

// Add a favorite
app.post('/api/favorites', authenticate, (req, res) => {
  try {
    const { name, url, username, avatarUrl, content, embedEnabled, embed } = req.body;
    
    if (!name || !url) {
      return res.status(400).json({ error: 'Name and URL required' });
    }
    
    if (!url.includes('discord.com/api/webhooks/')) {
      return res.status(400).json({ error: 'Invalid webhook URL' });
    }
    
    // Check free tier limit
    const userFavorites = favorites.filter(f => f.userId === req.user.id);
    const user = users.find(u => u.id === req.user.id);
    const isPro = user && user.plan === 'pro';
    
    if (!isPro && userFavorites.length >= 2) {
      return res.status(403).json({ error: 'Free plan allows 2 favorites. Upgrade to Pro for unlimited!' });
    }
    
    const newFavorite = {
      id: uuidv4(),
      userId: req.user.id,
      name,
      url,
      username: username || '',
      avatarUrl: avatarUrl || '',
      content: content || '',
      embedEnabled: embedEnabled || false,
      embed: embed || null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    
    favorites.push(newFavorite);
    saveData(FAVORITES_FILE, favorites);
    
    res.json({ success: true, favorite: newFavorite });
  } catch (err) {
    console.error('Add favorite error:', err);
    res.status(500).json({ error: 'Failed to add favorite' });
  }
});

// Update a favorite
app.put('/api/favorites/:id', authenticate, (req, res) => {
  try {
    const { id } = req.params;
    const { name, url, username, avatarUrl, content, embedEnabled, embed } = req.body;
    
    const index = favorites.findIndex(f => f.id === id && f.userId === req.user.id);
    
    if (index === -1) {
      return res.status(404).json({ error: 'Favorite not found' });
    }
    
    favorites[index] = {
      ...favorites[index],
      name: name || favorites[index].name,
      url: url || favorites[index].url,
      username: username !== undefined ? username : favorites[index].username,
      avatarUrl: avatarUrl !== undefined ? avatarUrl : favorites[index].avatarUrl,
      content: content !== undefined ? content : favorites[index].content,
      embedEnabled: embedEnabled !== undefined ? embedEnabled : favorites[index].embedEnabled,
      embed: embed !== undefined ? embed : favorites[index].embed,
      updatedAt: new Date().toISOString()
    };
    
    saveData(FAVORITES_FILE, favorites);
    
    res.json({ success: true, favorite: favorites[index] });
  } catch (err) {
    console.error('Update favorite error:', err);
    res.status(500).json({ error: 'Failed to update favorite' });
  }
});

// Delete a favorite
app.delete('/api/favorites/:id', authenticate, (req, res) => {
  try {
    const { id } = req.params;
    const index = favorites.findIndex(f => f.id === id && f.userId === req.user.id);
    
    if (index === -1) {
      return res.status(404).json({ error: 'Favorite not found' });
    }
    
    favorites.splice(index, 1);
    saveData(FAVORITES_FILE, favorites);
    
    res.json({ success: true });
  } catch (err) {
    console.error('Delete favorite error:', err);
    res.status(500).json({ error: 'Failed to delete favorite' });
  }
});

// ============ AI GENERATION API ============

// Track AI usage per user (resets daily)
const aiUsage = new Map(); // oderId -> { count, date }
const AI_DAILY_LIMIT = 10;

function getAIUsage(userId) {
  const today = new Date().toDateString();
  const usage = aiUsage.get(userId);
  
  if (!usage || usage.date !== today) {
    aiUsage.set(userId, { count: 0, date: today });
    return 0;
  }
  return usage.count;
}

function incrementAIUsage(userId) {
  const today = new Date().toDateString();
  const current = getAIUsage(userId);
  aiUsage.set(userId, { count: current + 1, date: today });
}

app.post('/api/ai/generate', authenticate, async (req, res) => {
  try {
    // Check if API key is configured
    if (!ANTHROPIC_API_KEY) {
      return res.status(503).json({ error: 'AI service not configured' });
    }
    
    // Check daily limit
    const usage = getAIUsage(req.user.id);
    if (usage >= AI_DAILY_LIMIT) {
      return res.status(429).json({ 
        error: `Daily limit reached (${AI_DAILY_LIMIT}/day). Resets at midnight.`,
        remaining: 0
      });
    }
    
    const { prompt, style } = req.body;
    
    if (!prompt || prompt.length < 3) {
      return res.status(400).json({ error: 'Please provide a description' });
    }
    
    if (prompt.length > 500) {
      return res.status(400).json({ error: 'Description too long (max 500 chars)' });
    }
    
    // Call Anthropic API
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-20250514',
        max_tokens: 500,
        messages: [{
          role: 'user',
          content: `Generate a Discord embed for the following announcement. Style: ${style || 'announcement'}.

User's request: "${prompt}"

Respond with ONLY valid JSON in this exact format (no markdown, no explanation):
{
  "title": "Embed title with emoji",
  "description": "Main content, can use **bold**, *italic*, and line breaks",
  "color": "#hexcolor",
  "footer": "Footer text"
}

Color guidelines:
- announcement: #5865f2 (blue)
- alert: #ed4245 (red)
- info: #5865f2 (blue)
- success: #57f287 (green)
- event: #eb459e (pink)
- giveaway: #f1c40f (gold)
- rules: #9b59b6 (purple)
- update: #3498db (light blue)

Keep it concise and professional. Use appropriate emojis.`
        }]
      })
    });
    
    if (!response.ok) {
      console.error('Anthropic API error:', response.status);
      return res.status(502).json({ error: 'AI service error' });
    }
    
    const data = await response.json();
    const text = data.content[0].text;
    
    // Parse JSON from response
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    if (!jsonMatch) {
      return res.status(500).json({ error: 'Failed to parse AI response' });
    }
    
    const embed = JSON.parse(jsonMatch[0]);
    
    // Increment usage
    incrementAIUsage(req.user.id);
    
    res.json({
      success: true,
      embed,
      remaining: AI_DAILY_LIMIT - getAIUsage(req.user.id)
    });
    
  } catch (err) {
    console.error('AI generation error:', err);
    res.status(500).json({ error: 'Failed to generate embed' });
  }
});

// Get AI usage stats
app.get('/api/ai/usage', authenticate, (req, res) => {
  const usage = getAIUsage(req.user.id);
  res.json({
    used: usage,
    limit: AI_DAILY_LIMIT,
    remaining: AI_DAILY_LIMIT - usage
  });
});

// Admin route to grant/revoke Pro status
// Usage: POST /api/admin/grant-pro with { email, secret }
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'dispatchify-admin-2024';

app.post('/api/admin/grant-pro', async (req, res) => {
  try {
    const { email, secret, revoke } = req.body;
    
    if (secret !== ADMIN_SECRET) {
      return res.status(403).json({ error: 'Invalid admin secret' });
    }
    
    if (!email) {
      return res.status(400).json({ error: 'Email required' });
    }
    
    const user = users.find(u => u.email === email.toLowerCase().trim());
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    user.plan = revoke ? 'free' : 'pro';
    user.manualPro = !revoke; // Flag to indicate manually granted
    saveData();
    
    console.log(`[ADMIN] ${revoke ? 'Revoked' : 'Granted'} Pro for ${email}`);
    
    res.json({ 
      success: true, 
      email: user.email, 
      plan: user.plan 
    });
  } catch (err) {
    console.error('Admin grant-pro error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/', (req, res) => {
  const pendingCount = schedules.filter(s => s.status === 'pending').length;
  res.json({ 
    status: 'ok', 
    schedules: pendingCount,
    time: new Date().toISOString()
  });
});

app.post('/api/schedule', authenticate, requirePro, scheduleLimiter, (req, res) => {
  try {
    const { webhookUrl, content, username, avatarUrl, embed, scheduledTime, repeat, timezone } = req.body;
    
    if (!webhookUrl || !webhookUrl.includes('discord.com/api/webhooks/')) {
      return res.status(400).json({ error: 'Invalid webhook URL' });
    }
    
    try {
      new URL(webhookUrl);
    } catch {
      return res.status(400).json({ error: 'Invalid webhook URL format' });
    }
    
    if (!scheduledTime) {
      return res.status(400).json({ error: 'Scheduled time required' });
    }
    
    if (content && content.length > 2000) {
      return res.status(400).json({ error: 'Content exceeds 2000 characters' });
    }
    
    if (!content && (!embed || (!embed.title && !embed.description))) {
      return res.status(400).json({ error: 'Message content or embed required' });
    }
    
    const validRepeats = ['once', 'hourly', 'daily', 'weekly'];
    if (repeat && !validRepeats.includes(repeat)) {
      return res.status(400).json({ error: 'Invalid repeat value' });
    }
    
    const userSchedules = schedules.filter(s => s.userId === req.user.id && s.status === 'pending');
    if (userSchedules.length >= 50) {
      return res.status(400).json({ error: 'Maximum 50 active schedules allowed' });
    }
    
    const id = uuidv4();
    const now = new Date().toISOString();
    
    const schedule = {
      id,
      userId: req.user.id,
      webhookUrl,
      content: content || '',
      username: (username || '').substring(0, 80),
      avatarUrl: avatarUrl || '',
      embed: embed || null,
      scheduledTime: new Date(scheduledTime).toISOString(),
      repeat: repeat || 'once',
      timezone: timezone || 'UTC',
      status: 'pending',
      createdAt: now,
      lastRun: null,
      runCount: 0
    };
    
    schedules.push(schedule);
    saveData(SCHEDULES_FILE, schedules);
    
    audit(req.user.id, 'SCHEDULE_CREATED', req, { scheduleId: id });
    
    res.json({ success: true, schedule });
  } catch (err) {
    console.error('Create schedule error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/schedules', authenticate, requirePro, (req, res) => {
  try {
    const userSchedules = schedules
      .filter(s => s.userId === req.user.id && s.status === 'pending')
      .sort((a, b) => new Date(a.scheduledTime) - new Date(b.scheduledTime));
    
    res.json({ schedules: userSchedules });
  } catch (err) {
    console.error('Get schedules error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/schedule/:id', authenticate, (req, res) => {
  try {
    const schedule = schedules.find(s => s.id === req.params.id && s.userId === req.user.id);
    
    if (!schedule) {
      return res.status(404).json({ error: 'Schedule not found' });
    }
    
    res.json({ schedule });
  } catch (err) {
    console.error('Get schedule error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/schedule/:id', authenticate, (req, res) => {
  try {
    const idx = schedules.findIndex(s => s.id === req.params.id && s.userId === req.user.id);
    
    if (idx === -1) {
      return res.status(404).json({ error: 'Schedule not found' });
    }
    
    schedules.splice(idx, 1);
    saveData(SCHEDULES_FILE, schedules);
    
    audit(req.user.id, 'SCHEDULE_DELETED', req, { scheduleId: req.params.id });
    
    res.json({ success: true });
  } catch (err) {
    console.error('Delete schedule error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Retry a failed schedule
app.post('/api/schedule/:id/retry', authenticate, (req, res) => {
  try {
    const schedule = schedules.find(s => s.id === req.params.id && s.userId === req.user.id);
    
    if (!schedule) {
      return res.status(404).json({ error: 'Schedule not found' });
    }
    
    if (schedule.status !== 'failed') {
      return res.status(400).json({ error: 'Only failed schedules can be retried' });
    }
    
    // Reset to pending with new scheduled time (1 minute from now)
    schedule.status = 'pending';
    schedule.failCount = 0;
    schedule.scheduledTime = new Date(Date.now() + 60000).toISOString();
    schedule.lastStatus = null;
    
    saveData(SCHEDULES_FILE, schedules);
    
    audit(req.user.id, 'SCHEDULE_RETRIED', req, { scheduleId: req.params.id });
    
    console.log(`[RETRY] Schedule ${schedule.id} reset to pending`);
    
    res.json({ success: true, schedule });
  } catch (err) {
    console.error('Retry schedule error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ============ CRON JOBS ============

cron.schedule('* * * * *', async () => {
  const now = new Date();
  
  const dueSchedules = schedules.filter(s => 
    s.status === 'pending' && new Date(s.scheduledTime) <= now
  );
  
  if (dueSchedules.length === 0) return;
  
  console.log(`[${now.toISOString()}] Processing ${dueSchedules.length} due messages`);
  
  for (const schedule of dueSchedules) {
    const success = await sendToDiscord(schedule);
    
    if (success) {
      console.log(`✓ Message ${schedule.id} sent`);
      
      schedule.lastRun = now.toISOString();
      schedule.runCount++;
      schedule.lastStatus = 'sent';
      schedule.failCount = 0;
      
      if (schedule.repeat === 'once') {
        schedule.status = 'completed';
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
        
        schedule.scheduledTime = nextTime.toISOString();
      }
    } else {
      console.log(`✗ Message ${schedule.id} failed (after retries)`);
      schedule.lastRun = now.toISOString();
      schedule.lastStatus = 'failed';
      schedule.failCount = (schedule.failCount || 0) + 1;
      
      // After 3 consecutive failures, mark as failed
      if (schedule.failCount >= 3) {
        schedule.status = 'failed';
        console.log(`✗ Message ${schedule.id} marked as failed after ${schedule.failCount} attempts`);
      }
      // Otherwise keep pending to retry next minute
    }
  }
  
  saveData(SCHEDULES_FILE, schedules);
});

// Clean expired sessions daily
cron.schedule('0 0 * * *', () => {
  const before = sessions.length;
  sessions = sessions.filter(s => new Date(s.expiresAt) > new Date());
  saveData(SESSIONS_FILE, sessions);
  console.log(`Cleaned up ${before - sessions.length} expired sessions`);
});

// ============ ERROR HANDLING ============

app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// ============ START SERVER ============
// Binds to 0.0.0.0 explicitly so it works the same on Railway, Render, Fly.io,
// or any other host - some platforms require this instead of the default.

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Dispatchify server running on port ${PORT}`);
  console.log(`Environment: ${NODE_ENV}`);
  console.log(`Users: ${users.length}, Pending schedules: ${schedules.filter(s => s.status === 'pending').length}`);
});
