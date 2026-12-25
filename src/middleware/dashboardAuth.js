
'use strict';

const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { clientIp, readCookie } = require('../utils');
const { createEmailValidator, normalizeEmail } = require('../services/emailValidation');
const { createEmailSender } = require('../services/mailer');

const SESSION_COOKIE = 'api_shield_session';
const SESSION_ISSUER = 'api-shield';
const OTP_LIFETIME_MS = 10 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 5;

function validateDashboardConfig(config) {
  const missing = [];

  if (!String(config.jwtSecret || '').trim()) missing.push('JWT_SECRET');
  if (!String(config.appUrl || '').trim()) missing.push('APP_URL');

  const googleAppsScriptUrl = String(config.googleAppsScriptUrl || '').trim();
  const apiShieldSecret = String(config.apiShieldSecret || '').trim();

  if (config.nodeEnv === 'production') {
    if (config.allowPrivateScanTargets === true) {
      throw new Error('ALLOW_PRIVATE_SCAN_TARGETS must be false in production.');
    }

    if (!googleAppsScriptUrl) missing.push('GOOGLE_APPS_SCRIPT_URL');
    if (!apiShieldSecret) missing.push('API_SHIELD_SECRET');
  }

  if (missing.length) {
    throw new Error(`Missing required dashboard configuration: ${missing.join(', ')}. Set these values in .env before starting API Shield.`);
  }

  let appUrl;
  try {
    appUrl = new URL(config.appUrl);
  } catch {
    appUrl = null;
  }

  if (!appUrl || !['http:', 'https:'].includes(appUrl.protocol)) {
    throw new Error('APP_URL must be a valid http:// or https:// URL.');
  }

  const appHostname = appUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();

  if (config.allowPrivateScanTargets === true
    && !['localhost', '127.0.0.1', '::1'].includes(appHostname)) {
    throw new Error('ALLOW_PRIVATE_SCAN_TARGETS can be enabled only when APP_URL uses a loopback host.');
  }

  if (Boolean(googleAppsScriptUrl) !== Boolean(apiShieldSecret)) {
    throw new Error('GOOGLE_APPS_SCRIPT_URL and API_SHIELD_SECRET must be configured together.');
  }

  if (googleAppsScriptUrl) {
    let scriptUrl;

    try {
      scriptUrl = new URL(googleAppsScriptUrl);
    } catch {
      scriptUrl = null;
    }

    if (!scriptUrl || scriptUrl.protocol !== 'https:') {
      throw new Error('GOOGLE_APPS_SCRIPT_URL must be a valid HTTPS URL.');
    }
  }
}

function validPassword(value) {
  return typeof value === 'string' && value.length >= 8
    && /[A-Za-z]/.test(value) && /\d/.test(value);
}

// Letters only (any language); words may be joined by a single space,
// hyphen, or apostrophe, e.g. "John Smith", "Mary-Jane", "O'Brien".
const NAME_PATTERN = /^[\p{L}]+(?:[ '\-][\p{L}]+)*$/u;
const NAME_MESSAGE = 'Enter your name using letters only (spaces, hyphens and apostrophes are allowed).';

function validName(value) {
  if (typeof value !== 'string') return false;
  const name = value.trim();
  return name.length >= 1 && name.length <= 200 && NAME_PATTERN.test(name);
}

function hashOtp(code, secret) {
  return crypto.createHmac('sha256', secret).update(String(code)).digest('hex');
}

function publicUser(account) {
  return {
    id: account.id,
    email: account.email,
    name: account.name,
    role: account.role,
    active: account.active !== false,
    verified: account.verified === true,
  };
}

function createDashboardAuth(config, accounts, options = {}) {
  const emailValidator = options.emailValidator || createEmailValidator({
    disposableDomainsFile: config.disposableDomainsFile,
  });

  const emailSender = options.emailSender || createEmailSender(config);
  const otpGenerator = options.otpGenerator || (() => String(crypto.randomInt(0, 1_000_000)).padStart(6, '0'));
  const loginAttempts = new Map();
  const dummyPasswordHash = bcrypt.hashSync('API-Shield-Invalid-Password-Only', 10);
  const secureCookie = config.nodeEnv === 'production';

  const cookieOptions = {
    httpOnly: true,
    secure: secureCookie,
    sameSite: 'strict',
    path: '/',
  };

  function setSessionCookie(res, account, loginAt = Date.now()) {
    const token = jwt.sign({
      sub: String(account.id),
      scope: 'admin',
      role: account.role,
      email: account.email,
      dashboardSession: true,
      sessionVersion: Number(account.sessionVersion || 0),
      loginAt: Number.isFinite(Number(loginAt)) ? Number(loginAt) : Date.now(),
    }, config.jwtSecret, {
      algorithm: 'HS256',
      expiresIn: config.jwtExpiresIn,
      issuer: SESSION_ISSUER,
    });

    res.cookie(SESSION_COOKIE, token, cookieOptions);
  }

  function clearSessionCookie(res) {
    res.clearCookie(SESSION_COOKIE, cookieOptions);
  }

  function otpRecord(code, lifetimeMs = OTP_LIFETIME_MS) {
    return {
      hash: hashOtp(code, config.jwtSecret),
      expiresAt: new Date(Date.now() + lifetimeMs).toISOString(),
    };
  }

  function rateLimitKey(req, email) {
    const ip = req.shield?.ip || clientIp(req, config);
    const fingerprint = crypto.createHash('sha256').update(email).digest('hex');
    return `${ip}:${fingerprint}`;
  }

  function loginRateLimited(req, email) {
    const now = Date.now();
    const key = rateLimitKey(req, email);
    const active = (loginAttempts.get(key) || []).filter((timestamp) => now - timestamp < LOGIN_WINDOW_MS);

    if (active.length >= LOGIN_MAX_ATTEMPTS) {
      loginAttempts.set(key, active);
      return true;
    }

    active.push(now);
    loginAttempts.set(key, active);

    if (loginAttempts.size > 10_000) {
      for (const [entryKey, timestamps] of loginAttempts) {
        if (!timestamps.some((timestamp) => now - timestamp < LOGIN_WINDOW_MS)) {
          loginAttempts.delete(entryKey);
        }
      }
    }

    return false;
  }

  function clearLoginAttempts(req, email) {
    loginAttempts.delete(rateLimitKey(req, email));
  }

  async function validateMailbox(value, res) {
    const checked = await emailValidator(value);

    if (checked.valid) return checked.email;

    res.status(400).json({
      error: checked.error,
      message: checked.message,
    });

    return null;
  }

  async function signup(req, res) {
    const body = req.body || {};
    const email = await validateMailbox(body.email, res);

    if (!email) return;

    if (!validName(body.name)) {
      return res.status(400).json({
        error: 'invalid_name',
        message: NAME_MESSAGE,
      });
    }

    if (!validPassword(body.password) || body.password !== body.confirmPassword) {
      return res.status(400).json({
        error: 'invalid_password',
        message: 'Use a password of at least 8 characters with at least one letter and one number; both password fields must match.',
      });
    }

    const existing = await accounts.getByEmail(email);

    if (existing?.verified) {
      return res.status(409).json({
        error: 'email_in_use',
        message: 'An account already uses this email address. Sign in instead.',
      });
    }

    if (existing) {
      const retryStatus = await accounts.getSignupRetryStatus(email);

      if (retryStatus.error === 'resend_limit') {
        return res.status(429).json({
          error: 'resend_limit',
          message: 'You have reached the five-code-per-hour limit. Try again later.',
          email,
          pending: true,
        });
      }

      if (retryStatus.error) {
        return res.status(409).json({
          error: 'email_in_use',
          message: 'This account has changed. Sign in or request a new verification code.',
        });
      }
    }

    const passwordHash = await bcrypt.hash(body.password, 12);
    const code = otpGenerator();
    const otp = otpRecord(code);

    try {
      await emailSender.sendOtp({
        to: email,
        code,
        purpose: 'verify',
      });
    } catch (error) {
      console.error(
        '[auth] verification email delivery failed:',
        error?.cause?.code || error?.code || error?.name || 'unknown'
      );

      return res.status(503).json({
        error: 'email_delivery_failed',
        message: 'The verification email could not be sent. No account was created; please try again.',
      });
    }

    const created = await accounts.createPendingAccount({
      email,
      name: body.name.trim(),
      passwordHash,
      otp: { ...otp, purpose: 'verify' },
    });

    if (created.error === 'resend_limit') {
      return res.status(429).json({
        error: 'resend_limit',
        message: 'You have reached the five-code-per-hour limit. Try again later.',
        email,
        pending: true,
      });
    }

    if (created.error === 'email_in_use') {
      return res.status(409).json({
        error: 'email_in_use',
        message: 'An account already uses this email address.',
      });
    }

    res.set('Cache-Control', 'no-store');

    return res.status(created.refreshed ? 200 : 201).json({
      success: true,
      message: created.refreshed
        ? 'A new verification code was sent to your email.'
        : 'Check your email for a verification code.',
      email,
      pending: true,
    });
  }

  async function verifyEmail(req, res) {
    const body = req.body || {};
    const email = normalizeEmail(body.email);

    if (!email || typeof body.code !== 'string' || !/^\d{6}$/.test(body.code)) {
      return res.status(400).json({
        error: 'otp_invalid',
        message: 'Enter the email address and six-digit code.',
      });
    }

    const account = await accounts.getByEmail(email);

    if (!account) {
      return res.status(400).json({
        error: 'otp_invalid',
        message: 'The verification code is invalid or expired.',
      });
    }

    let newPasswordHash = null;

    if (!account.passwordHash) {
      if (!validName(body.name)) {
        return res.status(400).json({
          error: 'invalid_name',
          message: NAME_MESSAGE,
        });
      }

      if (!validPassword(body.password)) {
        return res.status(400).json({
          error: 'invalid_password',
          message: 'Use a password of at least 8 characters with at least one letter and one number.',
        });
      }

      newPasswordHash = await bcrypt.hash(body.password, 12);
    }

    const result = await accounts.verifyOtp({
      email,
      purpose: 'verify',
      hash: hashOtp(body.code, config.jwtSecret),
      newPasswordHash,
      name: typeof body.name === 'string' ? body.name.trim() : null,
    });

    if (result.error) {
      const responses = {
        otp_invalid: [400, 'The verification code is invalid.'],
        otp_expired: [400, 'The verification code has expired. Request a new code.'],
        attempts_exceeded: [429, 'Too many incorrect codes. Request a new verification code.'],
        password_required: [400, 'A valid password is required to accept this invitation.'],
        signup_closed: [403, 'Signup closed.'],
        invitation_invalid: [403, 'This invitation is no longer valid.'],
      };

      const [status, message] = responses[result.error] || [400, 'The verification code could not be accepted.'];

      return res.status(status).json({
        error: result.error,
        message,
      });
    }

    setSessionCookie(res, result.user);
    res.set('Cache-Control', 'no-store');

    return res.json({
      success: true,
      user: publicUser(result.user),
    });
  }

  async function resendVerification(req, res) {
    const email = normalizeEmail(req.body?.email);

    if (!email) {
      return res.status(400).json({
        error: 'invalid_email',
        message: 'Enter a valid email address.',
      });
    }

    const status = await accounts.getResendStatus(email);

    if (status.error === 'cooldown') {
      return res.status(429).json({
        error: status.error,
        message: 'Wait 60 seconds before requesting another code.',
      });
    }

    if (status.error === 'resend_limit') {
      return res.status(429).json({
        error: status.error,
        message: 'You have reached the five-code-per-hour limit.',
      });
    }

    if (status.error) {
      return res.status(400).json({
        error: status.error,
        message: 'There is no pending verification for this email.',
      });
    }

    const purpose = status.account.invitedBy ? 'invite' : 'verify';
    const code = otpGenerator();
    const otp = otpRecord(code);

    try {
      await emailSender.sendOtp({
        to: email,
        code,
        purpose,
      });
    } catch {
      return res.status(503).json({
        error: 'email_delivery_failed',
        message: 'The verification email could not be sent. Please try again.',
      });
    }

    const replaced = await accounts.replaceVerificationOtp(email, otp);

    if (replaced.error === 'cooldown') {
      return res.status(429).json({
        error: 'cooldown',
        message: 'Wait 60 seconds before requesting another code.',
      });
    }

    if (replaced.error === 'resend_limit') {
      return res.status(429).json({
        error: 'resend_limit',
        message: 'You have reached the five-code-per-hour limit.',
      });
    }

    if (replaced.error) {
      return res.status(400).json({
        error: replaced.error,
        message: 'There is no pending verification for this email.',
      });
    }

    return res.json({
      success: true,
      message: 'A new verification code was sent.',
    });
  }

  async function login(req, res) {
    const email = normalizeEmail(req.body?.email);
    const password = req.body?.password;

    if (!email) {
      return res.status(400).json({
        error: 'invalid_email',
        message: 'Enter a valid email address.',
      });
    }

    if (loginRateLimited(req, email || 'invalid-email')) {
      res.set('Retry-After', '900');

      return res.status(429).json({
        error: 'rate_limited',
        message: 'Too many login attempts. Try again in 15 minutes.',
      });
    }

    const account = email ? await accounts.getByEmail(email) : null;

    if (account && account.active && !account.verified && !account.passwordHash) {
      return res.status(403).json({
        error: 'email_unverified',
        message: 'Please verify your email',
        resendOtp: true,
        email: account.email,
        invited: true,
      });
    }

    const passwordMatches = await bcrypt.compare(
      typeof password === 'string' ? password : '',
      account?.passwordHash || dummyPasswordHash,
    );

    if (!account) {
      return res.status(404).json({
        error: 'account_not_found',
        message: 'No account was found for this email address.',
      });
    }

    if (!passwordMatches || !account.active) {
      return res.status(401).json({
        error: 'invalid_credentials',
        message: 'Invalid email or password',
      });
    }

    if (!account.verified) {
      return res.status(403).json({
        error: 'email_unverified',
        message: 'Please verify your email',
        resendOtp: true,
        email: account.email,
        invited: Boolean(account.invitedBy),
      });
    }

    clearLoginAttempts(req, email);
    setSessionCookie(res, account);
    res.set('Cache-Control', 'no-store');

    return res.json({
      success: true,
      user: publicUser(account),
    });
  }

  async function forgotPassword(req, res) {
    const email = normalizeEmail(req.body?.email);

    const response = {
      success: true,
      message: 'If an active account uses that email, a password reset code has been sent.',
    };

    if (!email) return res.json(response);

    const account = await accounts.getByEmail(email);

    if (!account || !account.verified || !account.active) {
      return res.json(response);
    }

    const code = otpGenerator();
    const otp = otpRecord(code);

    try {
      await emailSender.sendOtp({
        to: email,
        code,
        purpose: 'reset',
      });

      await accounts.createPasswordResetOtp(email, otp);
    } catch {
      console.error('[auth] Password reset email delivery failed.');
    }

    res.set('Cache-Control', 'no-store');

    return res.json(response);
  }

  async function resetPassword(req, res) {
    const email = normalizeEmail(req.body?.email);
    const code = req.body?.code;
    const password = req.body?.password;

    if (!email || typeof code !== 'string' || !/^\d{6}$/.test(code) || !validPassword(password)) {
      return res.status(400).json({
        error: 'invalid_reset',
        message: 'Enter the email, six-digit code, and a password of at least 8 characters with a letter and a number.',
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await accounts.verifyOtp({
      email,
      purpose: 'reset',
      hash: hashOtp(code, config.jwtSecret),
      newPasswordHash: passwordHash,
    });

    if (result.error) {
      const expired = result.error === 'otp_expired';
      const attempts = result.error === 'attempts_exceeded';

      return res.status(attempts ? 429 : 400).json({
        error: result.error,
        message: expired
          ? 'The reset code has expired. Request another code.'
          : attempts
            ? 'Too many incorrect codes. Request another reset code.'
            : 'The reset code is invalid.',
      });
    }

    clearSessionCookie(res);

    try {
      await emailSender.sendPasswordChanged(result.user.email);
    } catch {
      return res.status(503).json({
        success: false,
        passwordChanged: true,
        message: 'Your password was changed, but the notification email could not be sent.',
      });
    }

    return res.json({
      success: true,
      message: 'Your password was changed. You can now sign in.',
    });
  }

  async function changePassword(req, res) {
    const session = await getSession(req);

    if (!session) {
      return res.status(401).json({
        error: 'unauthorized',
        message: 'An authenticated session is required.',
      });
    }

    const { currentPassword, password, confirmPassword } = req.body || {};

    if (typeof currentPassword !== 'string' || !validPassword(password) || password !== confirmPassword) {
      return res.status(400).json({
        error: 'invalid_password',
        message: 'Enter your current password and matching new passwords; the new password must be at least 8 characters with a letter and a number.',
      });
    }

    const account = await accounts.getById(session.id);

    if (!account || !await bcrypt.compare(currentPassword, account.passwordHash || dummyPasswordHash)) {
      return res.status(401).json({
        error: 'current_password_invalid',
        message: 'Current password is incorrect.',
      });
    }

    const updated = await accounts.updatePassword(account.id, await bcrypt.hash(password, 12));

    if (!updated) {
      return res.status(503).json({
        error: 'account_unavailable',
        message: 'The password could not be changed.',
      });
    }

    setSessionCookie(res, updated, session.loginAt ?? Date.now());

    try {
      await emailSender.sendPasswordChanged(updated.email);
    } catch {
      return res.status(503).json({
        success: false,
        passwordChanged: true,
        message: 'Your password was changed, but the notification email could not be sent.',
      });
    }

    return res.json({
      success: true,
      message: 'Your password was changed.',
    });
  }

  async function inviteAdmin(req, emailValue) {
    const owner = await getSession(req);

    if (!owner || owner.role !== 'owner') {
      return {
        status: 403,
        body: {
          error: 'owner_required',
          message: 'Only the owner can invite administrators.',
        },
      };
    }

    const checked = await emailValidator(emailValue);

    if (!checked.valid) {
      return {
        status: 400,
        body: {
          error: checked.error,
          message: checked.message,
        },
      };
    }

    const email = checked.email;
    const existing = await accounts.getByEmail(email);

    if (existing && (existing.verified || existing.invitedBy || !existing.active)) {
      return {
        status: 409,
        body: {
          error: 'email_in_use',
          message: 'This email already has an account or pending invitation.',
        },
      };
    }

    const code = otpGenerator();
    const otp = otpRecord(code);

    try {
      await emailSender.sendOtp({
        to: email,
        code,
        purpose: 'invite',
      });
    } catch {
      return {
        status: 503,
        body: {
          error: 'email_delivery_failed',
          message: 'The invitation email could not be sent. No account was created.',
        },
      };
    }

    const result = await accounts.createInvite({
      email,
      inviterId: owner.id,
      otp,
    });

    if (result.error === 'email_in_use') {
      return {
        status: 409,
        body: {
          error: 'email_in_use',
          message: 'This email already has an account or pending invitation.',
        },
      };
    }

    if (result.error) {
      return {
        status: 403,
        body: {
          error: result.error,
          message: 'Only the owner can invite administrators.',
        },
      };
    }

    return {
      status: 201,
      body: {
        message: 'Invitation sent. The new administrator must verify their email and choose a password.',
        data: publicUser(result.user),
      },
    };
  }

  async function getSession(req) {
    const token = readCookie(req, SESSION_COOKIE);

    if (!token || !config.jwtSecret) return null;

    let payload;

    try {
      payload = jwt.verify(token, config.jwtSecret, {
        algorithms: ['HS256'],
        issuer: SESSION_ISSUER,
      });
    } catch {
      return null;
    }

    if (payload.dashboardSession !== true || payload.scope !== 'admin') {
      return null;
    }

    const account = await accounts.getById(payload.sub);

    if (!account || !account.active || !account.verified
      || Number(account.sessionVersion || 0) !== Number(payload.sessionVersion || 0)) {
      return null;
    }

    const loginAt = Number(payload.loginAt);

    return {
      ...publicUser(account),
      loginAt: Number.isFinite(loginAt) ? loginAt : null,
    };
  }

  async function me(req, res) {
    const user = await getSession(req);

    if (!user) {
      return res.status(401).json({
        error: 'unauthorized',
        message: 'An authenticated session is required.',
      });
    }

    res.set('Cache-Control', 'no-store');

    return res.json({ user });
  }

  function logout(req, res) {
    res.set('Cache-Control', 'no-store');
    clearSessionCookie(res);

    return res.json({ success: true });
  }

  return {
    changePassword,
    clearSessionCookie,
    createEmailSender: emailSender,
    forgotPassword,
    getSession,
    inviteAdmin,
    login,
    logout,
    me,
    resendVerification,
    resetPassword,
    setSessionCookie,
    signup,
    verifyEmail,
  };
}

module.exports = {
  createDashboardAuth,
  hashOtp,
  validateDashboardConfig,
  validPassword,
};
