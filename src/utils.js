'use strict';
const crypto = require('crypto');
const net = require('net');

const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
// Short, non-reversible identifier so raw credentials never reach Redis or logs.
const fingerprint = (s) => sha256(s).slice(0, 16);

function normalizeIp(value) {
  const address = String(value || '').trim().replace(/^\[|\]$/g, '').split('%')[0];
  const mappedIpv4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(address);
  if (mappedIpv4 && net.isIP(mappedIpv4[1]) === 4) return mappedIpv4[1];
  return net.isIP(address) ? address.toLowerCase() : null;
}

function ipBytes(value) {
  const address = normalizeIp(value);
  const version = address && net.isIP(address);
  if (version === 4) return Buffer.from(address.split('.').map(Number));
  if (version !== 6) return null;

  let expandedAddress = address;
  if (expandedAddress.includes('.')) {
    const lastColon = expandedAddress.lastIndexOf(':');
    const octets = expandedAddress.slice(lastColon + 1).split('.').map(Number);
    const first = ((octets[0] << 8) | octets[1]).toString(16);
    const second = ((octets[2] << 8) | octets[3]).toString(16);
    expandedAddress = `${expandedAddress.slice(0, lastColon + 1)}${first}:${second}`;
  }

  const compression = expandedAddress.indexOf('::');
  const left = (compression < 0 ? expandedAddress : expandedAddress.slice(0, compression))
    .split(':').filter(Boolean);
  const right = compression < 0
    ? []
    : expandedAddress.slice(compression + 2).split(':').filter(Boolean);
  const missing = 8 - left.length - right.length;
  if ((compression < 0 && missing !== 0) || (compression >= 0 && missing < 1)) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return null;

  const bytes = Buffer.alloc(16);
  groups.forEach((group, index) => bytes.writeUInt16BE(parseInt(group, 16), index * 2));
  return bytes;
}

function ipMatchesCidr(ip, cidr) {
  const value = String(cidr || '').trim();
  const separator = value.indexOf('/');
  if (separator < 0) return normalizeIp(ip) === normalizeIp(value);
  if (separator !== value.lastIndexOf('/') || !/^\d+$/.test(value.slice(separator + 1))) return false;

  const addressBytes = ipBytes(ip);
  const networkBytes = ipBytes(value.slice(0, separator));
  if (!addressBytes || !networkBytes || addressBytes.length !== networkBytes.length) return false;
  const prefix = Number(value.slice(separator + 1));
  const maxPrefix = addressBytes.length * 8;
  if (prefix > maxPrefix) return false;

  for (let bit = 0; bit < prefix; bit += 1) {
    const byte = Math.floor(bit / 8);
    const mask = 1 << (7 - (bit % 8));
    if ((addressBytes[byte] & mask) !== (networkBytes[byte] & mask)) return false;
  }
  return true;
}

function readCookie(req, name) {
  const header = req.headers && req.headers.cookie;
  if (typeof header !== 'string') return null;
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    try { return decodeURIComponent(part.slice(separator + 1).trim()); }
    catch { return null; }
  }
  return null;
}

function clientIp(req, config) {
  const remoteAddress = normalizeIp(req.socket.remoteAddress) || 'unknown';
  const trustedProxies = Array.isArray(config.trustedProxies)
    ? config.trustedProxies.map(normalizeIp).filter(Boolean)
    : [];
  if (config.trustProxy && trustedProxies.includes(remoteAddress)) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      const forwardedAddress = normalizeIp(xff.split(',')[0]);
      if (forwardedAddress) return forwardedAddress;
    }
  }
  return remoteAddress;
}

module.exports = { sha256, fingerprint, clientIp, readCookie, normalizeIp, ipMatchesCidr };
