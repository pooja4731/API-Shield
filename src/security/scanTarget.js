'use strict';

const dns = require('node:dns').promises;
const net = require('node:net');

const URL_MAX_LENGTH = 2048;
const DNS_TIMEOUT_MS = 5000;
const REDACTED_QUERY_KEYS = /(token|key|secret|password|authorization|signature|credential)/i;

class TargetValidationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'TargetValidationError';
    this.code = code;
  }
}

function ipv4Number(address) {
  if (net.isIP(address) !== 4) return null;
  return address.split('.').reduce((value, part) => (value * 256) + Number(part), 0);
}

function ipv6Number(address) {
  const withoutZone = address.split('%', 1)[0].toLowerCase();
  let normalized = withoutZone;
  if (normalized.includes('.')) {
    const lastColon = normalized.lastIndexOf(':');
    const embedded = normalized.slice(lastColon + 1);
    const value = ipv4Number(embedded);
    if (value === null) return null;
    normalized = `${normalized.slice(0, lastColon)}:${((value >>> 16) & 0xffff).toString(16)}:${(value & 0xffff).toString(16)}`;
  }
  const pieces = normalized.split('::');
  if (pieces.length > 2) return null;
  const left = pieces[0] ? pieces[0].split(':') : [];
  const right = pieces.length === 2 && pieces[1] ? pieces[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if ((pieces.length === 1 && missing !== 0) || (pieces.length === 2 && missing < 1)) return null;
  const groups = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
  if (groups.length !== 8 || groups.some((part) => !/^[\da-f]{1,4}$/.test(part))) return null;
  return groups.reduce((value, part) => (value << 16n) | BigInt(`0x${part}`), 0n);
}

function inIpv4Range(address, start, end) {
  const value = ipv4Number(address);
  return value !== null && value >= start && value <= end;
}

function isBlockedAddress(address) {
  const family = net.isIP(address);
  if (family === 4) {
    return inIpv4Range(address, 0x00000000, 0x00ffffff)
      || inIpv4Range(address, 0x0a000000, 0x0affffff)
      || inIpv4Range(address, 0x7f000000, 0x7fffffff)
      || inIpv4Range(address, 0xa9fe0000, 0xa9feffff)
      || inIpv4Range(address, 0xac100000, 0xac1fffff)
      || inIpv4Range(address, 0xc0a80000, 0xc0a8ffff);
  }
  if (family !== 6) return true;
  const value = ipv6Number(address);
  if (value === null) return true;
  if (value === 0n || value === 1n) return true;
  if ((value >> 32n) === 0xffffn) {
    const mapped = [
      Number((value >> 24n) & 255n),
      Number((value >> 16n) & 255n),
      Number((value >> 8n) & 255n),
      Number(value & 255n),
    ].join('.');
    return isBlockedAddress(mapped);
  }
  return (value >> 121n) === 0x7en // fc00::/7 unique-local
    || (value >> 118n) === 0x3fan; // fe80::/10 link-local
}

function redactTargetUrl(url) {
  const safe = new URL(url.href);
  for (const key of safe.searchParams.keys()) {
    if (REDACTED_QUERY_KEYS.test(key)) safe.searchParams.set(key, '[redacted]');
  }
  return safe.toString();
}

function withTimeout(promise, timeoutMs) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new TargetValidationError(
        'dns_timeout', 'Target DNS lookup timed out.'
      )), timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function validateTargetUrl(value, {
  allowPrivate = false,
  resolveAll = (hostname) => dns.lookup(hostname, { all: true, verbatim: true }),
} = {}) {
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > URL_MAX_LENGTH) {
    throw new TargetValidationError('invalid_url', 'Enter a valid API URL (maximum 2048 characters).');
  }
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw new TargetValidationError('invalid_url', 'Enter a valid API URL.');
  }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname
    || url.username || url.password) {
    throw new TargetValidationError('invalid_url', 'Only credential-free http:// and https:// URLs are allowed.');
  }
  url.hash = '';
  const hostname = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!hostname || hostname.length > 253) {
    throw new TargetValidationError('invalid_url', 'Enter a valid API hostname.');
  }

  let addresses;
  const family = net.isIP(hostname);
  if (family) {
    addresses = [{ address: hostname, family }];
  } else {
    try {
      addresses = await withTimeout(resolveAll(hostname), DNS_TIMEOUT_MS);
    } catch (error) {
      if (error instanceof TargetValidationError) throw error;
      throw new TargetValidationError('dns_failed', 'The target hostname could not be resolved.');
    }
  }
  if (!Array.isArray(addresses) || addresses.length === 0
    || addresses.some((entry) => !entry || !net.isIP(entry.address))) {
    throw new TargetValidationError('dns_failed', 'The target hostname did not resolve to a valid IP address.');
  }
  if (!allowPrivate && addresses.some((entry) => isBlockedAddress(entry.address))) {
    throw new TargetValidationError(
      'unsafe_target',
      'This target resolves to a private, loopback, link-local, or unspecified address and cannot be scanned.'
    );
  }

  return {
    url,
    addresses: addresses.map(({ address, family: addressFamily }) => ({
      address,
      family: addressFamily || net.isIP(address),
    })),
    storedUrl: redactTargetUrl(url),
  };
}

module.exports = {
  TargetValidationError,
  isBlockedAddress,
  redactTargetUrl,
  validateTargetUrl,
};
