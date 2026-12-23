'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { domainToASCII } = require('node:url');

const INVALID_EMAIL_MESSAGE = 'Please use a valid email address';

function normalizeEmail(value) {
  const email = String(value || '').trim().toLowerCase();
  if (email.length > 254) return null;
  const separator = email.lastIndexOf('@');
  if (separator <= 0 || separator === email.length - 1) return null;

  const local = email.slice(0, separator);
  const rawDomain = email.slice(separator + 1);
  const domain = domainToASCII(rawDomain);
  if (!domain || local.length > 64 || local.startsWith('.') || local.endsWith('.')
    || local.includes('..') || !/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/i.test(local)) return null;

  const labels = domain.split('.');
  if (labels.length < 2 || labels.some((label) => !label || label.length > 63
    || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label))) return null;
  if (!/^[a-z]{2,63}$/i.test(labels[labels.length - 1])) return null;
  return `${local}@${domain}`;
}

function loadDisposableDomains(file) {
  try {
    return new Set(fs.readFileSync(file, 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim().toLowerCase())
      .filter((line) => line && !line.startsWith('#')));
  } catch (error) {
    if (error.code === 'ENOENT') return new Set();
    throw error;
  }
}

function isBlockedDomain(domain, blocklist) {
  let candidate = domain;
  while (candidate) {
    if (blocklist.has(candidate)) return true;
    const dot = candidate.indexOf('.');
    if (dot === -1) break;
    candidate = candidate.slice(dot + 1);
  }
  return false;
}

function createEmailValidator({ disposableDomainsFile } = {}) {
  const blocklist = loadDisposableDomains(disposableDomainsFile
    || path.join(__dirname, '..', '..', 'config', 'disposable-email-domains.txt'));

  return async function validateEmail(value) {
    const email = normalizeEmail(value);
    if (!email) return { valid: false, error: 'invalid_email', message: INVALID_EMAIL_MESSAGE };

    const domain = email.slice(email.lastIndexOf('@') + 1);
    if (isBlockedDomain(domain, blocklist)) {
      return { valid: false, error: 'disposable_email', message: INVALID_EMAIL_MESSAGE };
    }

    return { valid: true, email };
  };
}

module.exports = {
  INVALID_EMAIL_MESSAGE,
  createEmailValidator,
  normalizeEmail,
};
