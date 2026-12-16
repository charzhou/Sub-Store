/* eslint-disable no-undef */
import getFs from '@/runtime/fs';
import getPath from '@/runtime/path';

const EDNS_OPT_TYPE = 41;
const EDNS_ECS_CODE = 8;
const DEFAULT_FALLBACK_ECS = '223.5.5.0';
const DEFAULT_PUBLIC_UPSTREAMS = [
    'https://dns.alidns.com/dns-query',
    'https://doh.pub/dns-query',
];
const PUBLIC_DOH_HOSTS = new Set([
    'dns.alidns.com',
    'doh.pub',
    'sm2.doh.pub',
    'dns.google',
    'dns.google.com',
    'cloudflare-dns.com',
    'mozilla.cloudflare-dns.com',
    'dns.quad9.net',
    'doh.opendns.com',
    '1.1.1.1',
    '1.0.0.1',
    '8.8.8.8',
    '8.8.4.4',
    '9.9.9.9',
    '223.5.5.5',
    '223.6.6.6',
    '1.12.12.12',
    '120.53.53.53',
]);
const MAX_CACHE_ENTRIES = 1000;
const DEFAULT_MIN_CACHE_TTL_SEC = 600; // 10 minutes server-side cache floor
const DEFAULT_MAX_CACHE_TTL_SEC = 1800; // 30 minutes server-side cache ceiling
const DEFAULT_CLIENT_MIN_TTL_SEC = 300; // 5 minutes minimum TTL returned to clients (prevents 5s re-query storms)
const STALE_RETENTION_MS = 24 * 60 * 60 * 1000; // keep stale DNS answers up to 24h for error fallback
const BASE_COOLDOWN_MS = 60 * 1000; // 1 min base backoff on upstream failure / REFUSED
const MAX_COOLDOWN_MS = 10 * 60 * 1000; // cap backoff at 10 min

const responseCache = new Map();
const inFlightQueries = new Map();
const preferredByPool = new Map();
const upstreamHealth = new Map();
const runtimeStats = {
    totalQueries: 0,
    cacheHits: 0,
    cacheMisses: 0,
    staleHits: 0,
    coalescedHits: 0,
    errors: 0,
    lastQueryAt: null,
};

function recordUpstreamHealth(upstream, { ok, latencyMs = 0, error = '' }) {
    const prev = upstreamHealth.get(upstream) || {
        okCount: 0,
        failCount: 0,
        consecutiveFailures: 0,
        lastOkAt: null,
        lastFailAt: null,
        lastLatencyMs: null,
        lastError: '',
        cooldownUntil: 0,
    };
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    if (ok) {
        prev.okCount += 1;
        prev.consecutiveFailures = 0;
        prev.lastOkAt = nowIso;
        prev.lastLatencyMs = latencyMs;
        prev.lastError = '';
        prev.cooldownUntil = 0;
    } else {
        prev.failCount += 1;
        prev.consecutiveFailures += 1;
        prev.lastFailAt = nowIso;
        prev.lastError = String(error || 'failed');
        const backoff = Math.min(
            MAX_COOLDOWN_MS,
            BASE_COOLDOWN_MS * Math.pow(2, Math.min(prev.consecutiveFailures - 1, 4)),
        );
        prev.cooldownUntil = nowMs + backoff;
    }
    upstreamHealth.set(upstream, prev);
}

function isUpstreamCoolingDown(upstream, nowMs = Date.now()) {
    const h = upstreamHealth.get(upstream);
    return Boolean(h && h.cooldownUntil && h.cooldownUntil > nowMs);
}

function getMinCacheTtlMs() {
    const sec = Number(readEnv('SUB_STORE_DOH_MIN_TTL_SEC'));
    const valid = Number.isFinite(sec) && sec >= 0 ? sec : DEFAULT_MIN_CACHE_TTL_SEC;
    return valid * 1000;
}

function getClientMinTtlSec() {
    const sec = Number(readEnv('SUB_STORE_DOH_CLIENT_TTL_SEC'));
    return Number.isFinite(sec) && sec >= 0 ? sec : DEFAULT_CLIENT_MIN_TTL_SEC;
}

function isPublicDohUrl(urlStr) {
    try {
        const host = new URL(urlStr).hostname.toLowerCase();
        return PUBLIC_DOH_HOSTS.has(host);
    } catch {
        return false;
    }
}

function readEnv(name) {
    try {
        return eval('process.env')[name];
    } catch {
        return undefined;
    }
}

export function base64UrlDecode(str) {
    const normalized = String(str || '')
        .replace(/-/g, '+')
        .replace(/_/g, '/');
    const pad = (4 - (normalized.length % 4)) % 4;
    return Buffer.from(normalized + '='.repeat(pad), 'base64');
}

export function base64UrlEncode(buf) {
    return Buffer.from(buf)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

export function parseIpv4(ip) {
    if (typeof ip !== 'string') return null;
    const cleaned = ip.trim().replace(/^::ffff:/i, '');
    const parts = cleaned.split('.');
    if (parts.length !== 4) return null;
    const nums = parts.map((p) => Number(p));
    if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        return null;
    }
    return new Uint8Array(nums);
}

export function isPublicIpv4(ip) {
    const b = parseIpv4(ip);
    if (!b) return false;
    if (b[0] === 0 || b[0] === 10 || b[0] === 127) return false;
    if (b[0] === 100 && b[1] >= 64 && b[1] <= 127) return false;
    if (b[0] === 169 && b[1] === 254) return false;
    if (b[0] === 172 && b[1] >= 16 && b[1] <= 31) return false;
    if (b[0] === 192 && b[1] === 168) return false;
    if (b[0] === 198 && (b[1] === 18 || b[1] === 19)) return false;
    if (b[0] >= 224) return false;
    return true;
}

export function extractClientIpv4(headers = {}, remoteAddress = '', fallbackIp = '') {
    const getHeader = (key) => {
        const val = headers[key] ?? headers[key.toLowerCase()];
        return Array.isArray(val) ? val[0] : val;
    };

    const fallback = () => {
        const fb = fallbackIp || readEnv('SUB_STORE_DOH_FALLBACK_ECS') || DEFAULT_FALLBACK_ECS;
        return parseIpv4(fb) ? fb.trim() : null;
    };

    // Behind Cloudflare, CF-Connecting-IP is the authoritative client IP.
    // If the client connected over IPv6, do not fall through to X-Real-IP (Cloudflare edge IPv4).
    const cfIp = getHeader('cf-connecting-ip');
    if (typeof cfIp === 'string' && cfIp.trim()) {
        if (isPublicIpv4(cfIp)) {
            return cfIp.trim().replace(/^::ffff:/i, '');
        }
        if (cfIp.includes(':')) {
            return fallback();
        }
    }

    const candidates = [];
    const xff = getHeader('x-forwarded-for');
    if (typeof xff === 'string') {
        for (const item of xff.split(',')) {
            if (item.trim()) candidates.push(item.trim());
        }
    }
    const realIp = getHeader('x-real-ip');
    if (realIp) candidates.push(realIp);
    if (remoteAddress) candidates.push(remoteAddress);

    for (const ip of candidates) {
        if (isPublicIpv4(ip)) {
            return ip.trim().replace(/^::ffff:/i, '');
        }
    }

    return fallback();
}

function skipDnsName(buf, offset) {
    let i = offset;
    while (i < buf.length) {
        const len = buf[i];
        if (len === 0) return i + 1;
        if ((len & 0xc0) === 0xc0) return i + 2 <= buf.length ? i + 2 : -1;
        i += 1 + len;
    }
    return -1;
}

function readDnsName(buf, offset) {
    const labels = [];
    let i = offset;
    let jumped = false;
    let nextOffset = -1;
    let guard = 0;

    while (i < buf.length && guard++ < 128) {
        const len = buf[i];
        if (len === 0) {
            if (!jumped) nextOffset = i + 1;
            return { name: labels.join('.').toLowerCase(), nextOffset };
        }
        if ((len & 0xc0) === 0xc0) {
            if (i + 1 >= buf.length) return null;
            if (!jumped) nextOffset = i + 2;
            i = ((len & 0x3f) << 8) | buf[i + 1];
            jumped = true;
            continue;
        }
        if (i + 1 + len > buf.length) return null;
        labels.push(Buffer.from(buf.subarray(i + 1, i + 1 + len)).toString('ascii'));
        i += 1 + len;
    }
    return null;
}

function buildEcsOption(ipv4Bytes) {
    return Buffer.from([
        0x00,
        EDNS_ECS_CODE,
        0x00,
        0x07,
        0x00,
        0x01,
        24,
        0,
        ipv4Bytes[0],
        ipv4Bytes[1],
        ipv4Bytes[2],
    ]);
}

function hasEcsOption(rdata) {
    let i = 0;
    while (i + 4 <= rdata.length) {
        const code = (rdata[i] << 8) | rdata[i + 1];
        const len = (rdata[i + 2] << 8) | rdata[i + 3];
        if (code === EDNS_ECS_CODE) return true;
        i += 4 + len;
    }
    return false;
}

/**
 * Injects an IPv4 /24 EDNS Client Subnet (ECS) option into a DNS wireformat query
 * if no ECS option is already present.
 */
export function injectEcs(dnsPacket, clientIp) {
    const buf = Buffer.from(dnsPacket);
    const ipv4 = parseIpv4(clientIp);
    if (!ipv4 || buf.length < 12) return buf;

    const qdCount = buf.readUInt16BE(4);
    const anCount = buf.readUInt16BE(6);
    const nsCount = buf.readUInt16BE(8);
    const arCount = buf.readUInt16BE(10);

    let offset = 12;
    for (let q = 0; q < qdCount; q++) {
        offset = skipDnsName(buf, offset);
        if (offset < 0 || offset + 4 > buf.length) return buf;
        offset += 4;
    }

    for (let r = 0; r < anCount + nsCount; r++) {
        offset = skipDnsName(buf, offset);
        if (offset < 0 || offset + 10 > buf.length) return buf;
        const rdLen = buf.readUInt16BE(offset + 8);
        offset += 10 + rdLen;
        if (offset > buf.length) return buf;
    }

    const ecsOpt = buildEcsOption(ipv4);

    for (let r = 0; r < arCount; r++) {
        const nameEnd = skipDnsName(buf, offset);
        if (nameEnd < 0 || nameEnd + 10 > buf.length) return buf;
        const rtype = buf.readUInt16BE(nameEnd);
        const rdLen = buf.readUInt16BE(nameEnd + 8);
        const rdataStart = nameEnd + 10;
        const rdataEnd = rdataStart + rdLen;
        if (rdataEnd > buf.length) return buf;

        if (rtype === EDNS_OPT_TYPE) {
            const rdata = buf.subarray(rdataStart, rdataEnd);
            if (hasEcsOption(rdata)) return buf;

            const out = Buffer.concat([
                buf.subarray(0, rdataEnd),
                ecsOpt,
                buf.subarray(rdataEnd),
            ]);
            out.writeUInt16BE(rdLen + ecsOpt.length, nameEnd + 8);
            return out;
        }
        offset = rdataEnd;
    }

    const optHeader = Buffer.from([
        0x00,
        0x00,
        EDNS_OPT_TYPE,
        0x10,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        (ecsOpt.length >> 8) & 0xff,
        ecsOpt.length & 0xff,
    ]);
    const out = Buffer.concat([buf, optHeader, ecsOpt]);
    out.writeUInt16BE(arCount + 1, 10);
    return out;
}

export function extractDnsQuestion(dnsPacket) {
    const buf = Buffer.from(dnsPacket);
    if (buf.length < 12 || buf.readUInt16BE(4) < 1) return null;
    const parsed = readDnsName(buf, 12);
    if (!parsed || parsed.nextOffset < 0 || parsed.nextOffset + 4 > buf.length) {
        return null;
    }
    const qtype = buf.readUInt16BE(parsed.nextOffset);
    return { name: parsed.name, qtype };
}

/**
 * Parses A records and minimum TTL from a DNS wireformat response.
 * Returns { ok, minTtl, aRecords } where `ok` is false if an A query only returned sinkhole/loopback IPs.
 */
export function inspectDnsResponse(dnsResp, expectedQtype = 1) {
    const buf = Buffer.from(dnsResp);
    if (buf.length < 12) return { ok: false, minTtl: 0, aRecords: [] };

    const rcode = buf[3] & 0x0f;
    if (rcode !== 0 && rcode !== 3) {
        return { ok: false, minTtl: 0, aRecords: [] };
    }

    const qdCount = buf.readUInt16BE(4);
    const anCount = buf.readUInt16BE(6);
    let offset = 12;

    for (let q = 0; q < qdCount; q++) {
        offset = skipDnsName(buf, offset);
        if (offset < 0 || offset + 4 > buf.length) {
            return { ok: false, minTtl: 0, aRecords: [] };
        }
        offset += 4;
    }

    const aRecords = [];
    let minTtl = Infinity;
    for (let a = 0; a < anCount; a++) {
        offset = skipDnsName(buf, offset);
        if (offset < 0 || offset + 10 > buf.length) break;
        const rtype = buf.readUInt16BE(offset);
        const ttl = buf.readUInt32BE(offset + 4);
        const rdLen = buf.readUInt16BE(offset + 8);
        offset += 10;
        if (offset + rdLen > buf.length) break;

        if (ttl > 0 && ttl < minTtl) minTtl = ttl;
        if (rtype === 1 && rdLen === 4) {
            aRecords.push(
                `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`,
            );
        }
        offset += rdLen;
    }

    if (expectedQtype === 1 && aRecords.length > 0) {
        const hasUsable = aRecords.some(
            (ip) => !ip.startsWith('127.') && ip !== '0.0.0.0',
        );
        if (!hasUsable) return { ok: false, minTtl: 0, aRecords };
    }

    return {
        ok: true,
        minTtl: Number.isFinite(minTtl) ? minTtl : 60,
        aRecords,
    };
}

function sanitizeDohUrl(raw) {
    if (typeof raw !== 'string') return '';
    const stripped = raw.trim().split('#')[0].trim();
    return stripped.startsWith('https://') ? stripped : '';
}

/**
 * Extracts https:// DoH URLs from `proxy-server-nameserver` in Clash/Mihomo YAML.
 * Handles inline arrays, multi-line lists, YAML anchors (e.g. `&private_doh`),
 * and strips Mihomo URL fragments (e.g. `#DIRECT&h3=true`).
 */
export function extractProxyServerNameserversFromYaml(text) {
    if (typeof text !== 'string' || !text.includes('proxy-server-nameserver')) {
        return [];
    }
    const urls = [];
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
        const m = lines[i].match(/^(\s*)proxy-server-nameserver\s*:(.*)$/);
        if (!m) continue;
        const indent = m[1].length;
        const inline = m[2].trim();
        const inlineWithoutAnchorOrComment = inline
            .replace(/#.*$/, '')
            .replace(/&\S+/g, '')
            .trim();

        if (inlineWithoutAnchorOrComment) {
            for (const u of inline.match(/https:\/\/[^\s'",\]]+/g) || []) {
                const clean = sanitizeDohUrl(u);
                if (clean) urls.push(clean);
            }
        } else {
            for (let j = i + 1; j < lines.length; j++) {
                const line = lines[j];
                if (!line.trim() || line.trim().startsWith('#')) continue;
                const childIndent = line.match(/^(\s*)/)[1].length;
                if (childIndent <= indent && !line.trimStart().startsWith('-')) {
                    break;
                }
                for (const u of line.match(/https:\/\/[^\s'",\]]+/g) || []) {
                    const clean = sanitizeDohUrl(u);
                    if (clean) urls.push(clean);
                }
            }
        }
    }
    return [...new Set(urls)];
}

function isHostname(value) {
    if (typeof value !== 'string') return false;
    const v = value.trim().toLowerCase();
    if (!v || !v.includes('.') || v.includes(':') || parseIpv4(v)) return false;
    return /^[a-z0-9.-]+$/.test(v);
}

/**
 * Extracts unique proxy `server` hostnames from the `proxies:` section of a Clash/Mihomo YAML.
 */
export function extractProxyServersFromYaml(text) {
    if (typeof text !== 'string' || !text.includes('proxies:')) return [];
    const lines = text.split(/\r?\n/);
    const servers = new Set();
    let inProxies = false;

    for (const line of lines) {
        if (/^proxies\s*:/.test(line)) {
            inProxies = true;
            continue;
        }
        if (inProxies && line.length > 0 && !/^\s/.test(line) && !line.startsWith('#')) {
            break;
        }
        if (!inProxies) continue;

        const m = line.match(/(?:^|\s|[{,])server\s*:\s*['"]?([A-Za-z0-9._-]+)['"]?/);
        if (m && isHostname(m[1])) {
            servers.add(m[1].toLowerCase());
        }
    }
    return [...servers];
}

function getUpstreamsFilePath() {
    const path = getPath();
    const baseDir = readEnv('SUB_STORE_DATA_BASE_PATH') || '.';
    return path.join(baseDir, 'doh-upstreams.json');
}

function normalizeStore(raw) {
    if (Array.isArray(raw)) {
        return {
            version: 2,
            defaultUpstreams: raw.filter(
                (u) => typeof u === 'string' && u.startsWith('https://') && !isPublicDohUrl(u),
            ),
            domainUpstreams: {},
        };
    }
    if (raw && typeof raw === 'object') {
        const defaultUpstreams = Array.isArray(raw.defaultUpstreams)
            ? raw.defaultUpstreams.filter(
                  (u) =>
                      typeof u === 'string' &&
                      u.startsWith('https://') &&
                      !isPublicDohUrl(u),
              )
            : [];
        const domainUpstreams = {};
        if (raw.domainUpstreams && typeof raw.domainUpstreams === 'object') {
            for (const [domain, urls] of Object.entries(raw.domainUpstreams)) {
                if (!isHostname(domain) || !Array.isArray(urls)) continue;
                const clean = [...new Set(urls.filter((u) => typeof u === 'string' && u.startsWith('https://')))];
                if (clean.length > 0) {
                    domainUpstreams[domain.toLowerCase()] = clean;
                }
            }
        }
        return { version: 2, defaultUpstreams, domainUpstreams };
    }
    return { version: 2, defaultUpstreams: [], domainUpstreams: {} };
}

export function loadDohRoutingStore() {
    try {
        const fs = getFs();
        const filePath = getUpstreamsFilePath();
        if (!fs.existsSync(filePath)) {
            return { version: 2, defaultUpstreams: [], domainUpstreams: {} };
        }
        return normalizeStore(JSON.parse(fs.readFileSync(filePath, 'utf8')));
    } catch {
        return { version: 2, defaultUpstreams: [], domainUpstreams: {} };
    }
}

function saveDohRoutingStore(store) {
    try {
        const fs = getFs();
        const path = getPath();
        const filePath = getUpstreamsFilePath();
        fs.mkdirSync(path.dirname(filePath), { recursive: true });
        const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), 'utf8');
        fs.renameSync(tmpPath, filePath);
    } catch {
        // Ignore persistence errors in non-Node or read-only runtimes
    }
}

export function loadDiscoveredUpstreams() {
    return loadDohRoutingStore().defaultUpstreams;
}

export function recordDiscoveredUpstreams(urls = []) {
    const valid = urls.filter(
        (u) =>
            typeof u === 'string' &&
            u.startsWith('https://') &&
            !isPublicDohUrl(u),
    );
    if (valid.length === 0) return;

    const store = loadDohRoutingStore();
    store.defaultUpstreams = [...new Set([...valid, ...store.defaultUpstreams])].slice(0, 32);
    saveDohRoutingStore(store);
}

/**
 * Learns per-node-domain DoH routing from a downloaded Clash/Mihomo subscription YAML.
 * Each proxy server hostname in the subscription is bound to that subscription's own
 * `proxy-server-nameserver` DoH list (or default public DoH if it declares none).
 */
export function recordSubscriptionDohMapping(yamlText) {
    if (typeof yamlText !== 'string') return;
    const servers = extractProxyServersFromYaml(yamlText);
    const dohs = extractProxyServerNameserversFromYaml(yamlText);
    if (servers.length === 0 && dohs.length === 0) return;

    const store = loadDohRoutingStore();
    const privateDohs = dohs.filter((u) => !isPublicDohUrl(u));
    if (privateDohs.length > 0) {
        store.defaultUpstreams = [
            ...new Set([...privateDohs, ...store.defaultUpstreams]),
        ].slice(0, 32);
    }

    const effectiveForSub =
        privateDohs.length > 0
            ? privateDohs
            : dohs.length > 0
            ? dohs
            : DEFAULT_PUBLIC_UPSTREAMS;

    for (const host of servers) {
        store.domainUpstreams[host] = [...new Set(effectiveForSub)];
    }

    saveDohRoutingStore(store);
}

function filterValidUpstreams(list, selfHost = '') {
    const normalizedSelfHost = (selfHost || '').toLowerCase().split(':')[0];
    return [...new Set(list)].filter((u) => {
        try {
            const parsed = new URL(u);
            if (
                normalizedSelfHost &&
                parsed.hostname.toLowerCase() === normalizedSelfHost
            ) {
                return false;
            }
            return parsed.protocol === 'https:';
        } catch {
            return false;
        }
    });
}

export function getCandidateUpstreams({
    qname = '',
    selfHost = '',
    explicitUpstreams = [],
} = {}) {
    if (Array.isArray(explicitUpstreams) && explicitUpstreams.length > 0) {
        return filterValidUpstreams(explicitUpstreams, selfHost);
    }

    const store = loadDohRoutingStore();
    const normalizedQname = (qname || '').toLowerCase().replace(/\.$/, '');
    if (normalizedQname && store.domainUpstreams[normalizedQname]?.length > 0) {
        const mapped = filterValidUpstreams(
            store.domainUpstreams[normalizedQname],
            selfHost,
        );
        if (mapped.length > 0) return mapped;
    }

    const envRaw = readEnv('SUB_STORE_DOH_UPSTREAMS') || '';
    const envList = envRaw
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.startsWith('https://'));
    if (envList.length > 0) {
        return filterValidUpstreams(envList, selfHost);
    }

    // If no per-domain mapping matched, prefer public DoH when domains are mapped
    // (normal unmapped domains), or discovered private DoH when no domain map exists yet.
    const hasDomainMap = Object.keys(store.domainUpstreams).length > 0;
    const fallback =
        !hasDomainMap && store.defaultUpstreams.length > 0
            ? store.defaultUpstreams
            : DEFAULT_PUBLIC_UPSTREAMS;
    return filterValidUpstreams(fallback, selfHost);
}

function getCacheKey(question, clientIp) {
    if (!question) return null;
    const ipv4 = parseIpv4(clientIp);
    const prefix = ipv4 ? `${ipv4[0]}.${ipv4[1]}.${ipv4[2]}.0` : 'none';
    return `${question.name}|${question.qtype}|${prefix}`;
}

function rewriteTransactionId(cachedBuf, requestBuf) {
    const copy = Buffer.from(cachedBuf);
    if (copy.length >= 2 && requestBuf.length >= 2) {
        copy[0] = requestBuf[0];
        copy[1] = requestBuf[1];
    }
    return copy;
}

/**
 * Clamps answer record TTLs in a DNS wireformat response to at least `minTtlSec`
 * (or exact `fixedTtlSec` for stale responses) so clients do not hammer DoH every 5 seconds.
 */
export function clampDnsResponseTtl(dnsResp, minTtlSec = DEFAULT_CLIENT_MIN_TTL_SEC, { fixed = false } = {}) {
    const buf = Buffer.from(dnsResp);
    if (buf.length < 12 || minTtlSec <= 0) return buf;

    const qdCount = buf.readUInt16BE(4);
    const anCount = buf.readUInt16BE(6);
    let offset = 12;

    for (let q = 0; q < qdCount; q++) {
        offset = skipDnsName(buf, offset);
        if (offset < 0 || offset + 4 > buf.length) return buf;
        offset += 4;
    }

    for (let a = 0; a < anCount; a++) {
        offset = skipDnsName(buf, offset);
        if (offset < 0 || offset + 10 > buf.length) break;
        const currentTtl = buf.readUInt32BE(offset + 4);
        const rdLen = buf.readUInt16BE(offset + 8);
        if (offset + 10 + rdLen > buf.length) break;
        if (fixed || currentTtl < minTtlSec) {
            buf.writeUInt32BE(minTtlSec, offset + 4);
        }
        offset += 10 + rdLen;
    }
    return buf;
}

function pruneCacheIfNeeded() {
    if (responseCache.size < MAX_CACHE_ENTRIES) return;
    const now = Date.now();
    for (const [k, v] of responseCache.entries()) {
        if ((v.staleUntil || v.expiresAt) <= now) responseCache.delete(k);
    }
    if (responseCache.size >= MAX_CACHE_ENTRIES) {
        const firstKey = responseCache.keys().next().value;
        if (firstKey) responseCache.delete(firstKey);
    }
}

export function clearDohRuntimeState() {
    const cleared = responseCache.size;
    responseCache.clear();
    inFlightQueries.clear();
    preferredByPool.clear();
    upstreamHealth.clear();
    runtimeStats.totalQueries = 0;
    runtimeStats.cacheHits = 0;
    runtimeStats.cacheMisses = 0;
    runtimeStats.staleHits = 0;
    runtimeStats.coalescedHits = 0;
    runtimeStats.errors = 0;
    runtimeStats.lastQueryAt = null;
    return cleared;
}

export function flushDohCache() {
    const cleared = responseCache.size;
    responseCache.clear();
    preferredByPool.clear();
    for (const h of upstreamHealth.values()) {
        h.cooldownUntil = 0;
        h.consecutiveFailures = 0;
    }
    return cleared;
}

export function getDohRuntimeStatus({ selfHost = '' } = {}) {
    const store = loadDohRoutingStore();
    const healthObj = {};
    for (const [k, v] of upstreamHealth.entries()) {
        healthObj[k] = v;
    }
    const stickyObj = {};
    for (const [k, v] of preferredByPool.entries()) {
        stickyObj[k] = v;
    }
    return {
        defaultUpstreams: getCandidateUpstreams({ selfHost }),
        discoveredPrivateUpstreams: store.defaultUpstreams,
        domainCount: Object.keys(store.domainUpstreams).length,
        domainUpstreams: store.domainUpstreams,
        preferredByPool: stickyObj,
        cacheEntries: responseCache.size,
        stats: { ...runtimeStats },
        upstreamHealth: healthObj,
    };
}

export function buildDnsAQuery(domain, txId = 0x1234) {
    const cleaned = String(domain || '').trim().replace(/\.$/, '');
    if (!cleaned || !isHostname(cleaned)) return null;
    const labels = [];
    for (const part of cleaned.split('.')) {
        const b = Buffer.from(part, 'ascii');
        labels.push(Buffer.from([b.length]), b);
    }
    return Buffer.concat([
        Buffer.from([
            (txId >> 8) & 0xff,
            txId & 0xff,
            0x01,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ]),
        ...labels,
        Buffer.from([0x00, 0x00, 0x01, 0x00, 0x01]),
    ]);
}

function buildFetchTarget(upstream, b64Query) {
    const directUrl = `${upstream}?dns=${b64Query}`;
    const relay = (readEnv('SUB_STORE_DOH_RELAY_URL') || '').trim();
    if (relay && !isPublicDohUrl(upstream)) {
        const sep = relay.includes('?') ? '&' : '?';
        return `${relay}${sep}url=${encodeURIComponent(directUrl)}`;
    }
    return directUrl;
}

async function querySingleUpstream(
    upstream,
    b64Query,
    expectedQtype,
    timeoutMs,
    fetchImpl,
) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const start = Date.now();
    try {
        const resp = await fetchImpl(buildFetchTarget(upstream, b64Query), {
            method: 'GET',
            headers: { Accept: 'application/dns-message' },
            signal: controller.signal,
        });
        if (!resp.ok) {
            recordUpstreamHealth(upstream, { ok: false, error: `HTTP ${resp.status}` });
            throw new Error(`HTTP ${resp.status}`);
        }

        const respBuf = Buffer.from(await resp.arrayBuffer());
        const check = inspectDnsResponse(respBuf, expectedQtype);
        if (!check.ok) {
            recordUpstreamHealth(upstream, { ok: false, error: 'Invalid or sinkholed DNS response' });
            throw new Error('Invalid or sinkholed DNS response');
        }

        recordUpstreamHealth(upstream, { ok: true, latencyMs: Date.now() - start });
        return { upstream, respBuf, check };
    } catch (err) {
        if (!err?.message?.startsWith('HTTP ') && err?.message !== 'Invalid or sinkholed DNS response') {
            recordUpstreamHealth(upstream, { ok: false, error: err?.message || 'fetch error' });
        }
        throw err;
    } finally {
        clearTimeout(timer);
    }
}

export async function resolveDohQuery(
    dnsQueryBuf,
    {
        clientIp = '',
        upstreams = null,
        timeoutMs = 5000,
        selfHost = '',
        fetchImpl = globalThis.fetch,
    } = {},
) {
    runtimeStats.totalQueries += 1;
    runtimeStats.lastQueryAt = new Date().toISOString();

    const rawQuery = Buffer.from(dnsQueryBuf);
    const question = extractDnsQuestion(rawQuery);
    const expectedQtype = question?.qtype || 1;
    const cacheKey = getCacheKey(question, clientIp);
    const nowMs = Date.now();

    const cachedEntry = cacheKey ? responseCache.get(cacheKey) : null;
    if (cachedEntry && cachedEntry.expiresAt > nowMs) {
        runtimeStats.cacheHits += 1;
        return {
            status: 200,
            body: rewriteTransactionId(cachedEntry.body, rawQuery),
            upstream: cachedEntry.upstream,
            cacheStatus: 'HIT',
        };
    }

    // Singleflight: coalesce concurrent identical queries into one upstream request
    if (cacheKey && inFlightQueries.has(cacheKey)) {
        runtimeStats.coalescedHits += 1;
        const shared = await inFlightQueries.get(cacheKey);
        return {
            ...shared,
            body:
                shared.status === 200
                    ? rewriteTransactionId(shared.body, rawQuery)
                    : shared.body,
        };
    }

    const executeUpstreamLookup = async () => {
        const enrichedQuery = injectEcs(rawQuery, clientIp);
        const b64Query = base64UrlEncode(enrichedQuery);
        const candidates =
            Array.isArray(upstreams) && upstreams.length > 0
                ? upstreams
                : getCandidateUpstreams({
                      qname: question?.name || '',
                      selfHost,
                  });

        const poolKey = candidates.join('|');
        const activeCandidates = candidates.filter(
            (u) => !isUpstreamCoolingDown(u),
        );
        let winner = null;

        // Fast path: try this pool's previously healthy upstream first if not cooling down
        const sticky = preferredByPool.get(poolKey);
        if (sticky && activeCandidates.includes(sticky)) {
            try {
                winner = await querySingleUpstream(
                    sticky,
                    b64Query,
                    expectedQtype,
                    timeoutMs,
                    fetchImpl,
                );
            } catch {
                preferredByPool.delete(poolKey);
            }
        }

        // Parallel probe across remaining non-cooling candidates
        const remaining = activeCandidates.filter((u) => u !== sticky);
        if (!winner && remaining.length > 0) {
            try {
                winner = await Promise.any(
                    remaining.map((u) =>
                        querySingleUpstream(
                            u,
                            b64Query,
                            expectedQtype,
                            timeoutMs,
                            fetchImpl,
                        ),
                    ),
                );
            } catch {
                winner = null;
            }
        }

        if (winner) {
            runtimeStats.cacheMisses += 1;
            preferredByPool.set(poolKey, winner.upstream);
            const clampedBody = clampDnsResponseTtl(
                winner.respBuf,
                getClientMinTtlSec(),
            );
            if (cacheKey) {
                pruneCacheIfNeeded();
                const minTtlMs = getMinCacheTtlMs();
                const maxTtlMs = Math.max(minTtlMs, DEFAULT_MAX_CACHE_TTL_SEC * 1000);
                const ttlMs = Math.min(
                    maxTtlMs,
                    Math.max(minTtlMs, winner.check.minTtl * 1000),
                );
                const now = Date.now();
                responseCache.set(cacheKey, {
                    body: clampedBody,
                    upstream: winner.upstream,
                    expiresAt: now + ttlMs,
                    staleUntil: now + STALE_RETENTION_MS,
                });
            }
            return {
                status: 200,
                body: rewriteTransactionId(clampedBody, rawQuery),
                upstream: winner.upstream,
                cacheStatus: 'MISS',
            };
        }

        // Stale-while-error fallback: serve last known good answer instead of 502 retry storm
        if (cachedEntry && (cachedEntry.staleUntil || 0) > Date.now()) {
            runtimeStats.staleHits += 1;
            const staleBody = clampDnsResponseTtl(cachedEntry.body, 60, {
                fixed: true,
            });
            return {
                status: 200,
                body: rewriteTransactionId(staleBody, rawQuery),
                upstream: cachedEntry.upstream,
                cacheStatus: 'STALE',
            };
        }

        runtimeStats.errors += 1;
        return {
            status: 502,
            body: Buffer.from('All upstream DoH servers failed or cooling down'),
            upstream: null,
            cacheStatus: 'ERROR',
        };
    };

    if (!cacheKey) {
        return executeUpstreamLookup();
    }

    const promise = executeUpstreamLookup();
    inFlightQueries.set(cacheKey, promise);
    try {
        return await promise;
    } finally {
        inFlightQueries.delete(cacheKey);
    }
}
