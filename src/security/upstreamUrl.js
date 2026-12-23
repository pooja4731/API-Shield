'use strict';

const dns = require('node:dns').promises;
const net = require('node:net');

const BLOCKED_IPV4_RANGES = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function ipv4Number(address) {
  return address.split('.').reduce((value, octet) => value * 256 + Number(octet), 0);
}

function ipv4InRange(address, network, prefix) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipv4Number(address) & mask) === (ipv4Number(network) & mask);
}

function ipv6Words(address) {
  let value = address.toLowerCase().split('%')[0];
  const embeddedIpv4 = /(?:^|:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(value);
  if (embeddedIpv4) {
    const octets = embeddedIpv4[1].split('.').map(Number);
    if (octets.some((octet) => octet > 255)) return null;
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    value = value.slice(0, -embeddedIpv4[1].length) + high + ':' + low;
  }

  const halves = value.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const zeroCount = 8 - left.length - right.length;
  if ((halves.length === 1 && zeroCount !== 0) || zeroCount < 0) return null;
  const words = [...left, ...Array(zeroCount).fill('0'), ...right].map((word) => Number.parseInt(word || '0', 16));
  return words.length === 8 && words.every((word) => Number.isInteger(word) && word >= 0 && word <= 0xffff)
    ? words
    : null;
}

function isUnsafeIp(address) {
  const family = net.isIP(address);
  if (family === 4) return BLOCKED_IPV4_RANGES.some(([network, prefix]) => ipv4InRange(address, network, prefix));
  if (family !== 6) return true;

  const words = ipv6Words(address);
  if (!words) return true;
  const isIpv4Mapped = words.slice(0, 5).every((word) => word === 0) && words[5] === 0xffff;
  if (isIpv4Mapped) {
    const mapped = [
      words[6] >> 8, words[6] & 0xff, words[7] >> 8, words[7] & 0xff,
    ].join('.');
    return isUnsafeIp(mapped);
  }

  const isGlobalUnicast = (words[0] & 0xe000) === 0x2000;
  const isDocumentation = (words[0] === 0x2001 && words[1] === 0x0db8)
    || (words[0] === 0x3fff && (words[1] & 0xfff0) === 0);
  const isTransitionOrBenchmark = words[0] === 0x2002
    || (words[0] === 0x2001 && words[1] === 0x0002)
    || (words[0] === 0x2001 && words[1] >= 0x0010 && words[1] <= 0x001f);
  return !isGlobalUnicast || isDocumentation || isTransitionOrBenchmark;
}

function isLocalHostname(hostname) {
  return hostname === 'localhost'
    || hostname.endsWith('.localhost')
    || hostname.endsWith('.local')
    || hostname.endsWith('.internal')
    || hostname.endsWith('.onion')
    || !hostname.includes('.');
}

async function validateUpstreamUrl(value) {
  if (typeof value !== 'string' || !value.trim()) throw new Error('A valid upstream URL is required.');

  let url;
  try { url = new URL(value); }
  catch { throw new Error('A valid upstream URL is required.'); }

  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new Error('Upstream URLs must use HTTP or HTTPS without embedded credentials.');
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!hostname || isLocalHostname(hostname)) throw new Error('Private and local upstream destinations are not allowed.');

  if (net.isIP(hostname)) {
    if (isUnsafeIp(hostname)) throw new Error('Private and local upstream destinations are not allowed.');
  } else {
    let addresses;
    try { addresses = await dns.lookup(hostname, { all: true, verbatim: true }); }
    catch { throw new Error('The upstream hostname could not be resolved safely.'); }
    if (!addresses.length || addresses.some(({ address }) => isUnsafeIp(address))) {
      throw new Error('Private and local upstream destinations are not allowed.');
    }
  }

  return url.toString();
}

module.exports = { validateUpstreamUrl, isUnsafeIp };
