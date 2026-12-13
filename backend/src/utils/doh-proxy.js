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

function isPublicDohUrl(urlStr) {
    try {
        const host = new URL(urlStr).hostname.toLowerCase();
        return PUBLIC_DOH_HOSTS.has(host);
    } catch {
        return false;
    }
}
const MAX_CACHE_ENTRIES = 1000;
const MIN_CACHE_TTL_MS = 15 * 1000;
const MAX_CACHE_TTL_MS = 120 * 1000;

const responseCache = new Map();
let preferredUpstream = null;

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
    // If the client connected over IPv6, do not fall through to X-Real-IP (which is Cloudflare's edge IPv4).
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

/**
 * Extracts https:// DoH URLs from `proxy-server-nameserver` in Clash/Mihomo YAML.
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
        if (inline) {
            for (const u of inline.match(/https:\/\/[^\s'",\]]+/g) || []) {
                urls.push(u);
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
                    urls.push(u);
                }
            }
        }
    }
    return [...new Set(urls)];
}

function getUpstreamsFilePath() {
    const path = getPath();
    const baseDir = readEnv('SUB_STORE_DATA_BASE_PATH') || '.';
    return path.join(baseDir, 'doh-upstreams.json');
}

export function loadDiscoveredUpstreams() {
    try {
        const fs = getFs();
        const filePath = getUpstreamsFilePath();
        if (!fs.existsSync(filePath)) return [];
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return Array.isArray(parsed)
            ? parsed.filter((u) => typeof u === 'string' && u.startsWith('https://'))
            : [];
    } catch {
        return [];
    }
}

export function recordDiscoveredUpstreams(urls = []) {
    const valid = urls.filter(
        (u) =>
            typeof u === 'string' &&
            u.startsWith('https://') &&
            !isPublicDohUrl(u),
    );
    if (valid.length === 0) return;

    try {
        const fs = getFs();
        const path = getPath();
        const filePath = getUpstreamsFilePath();
        const existing = loadDiscoveredUpstreams().filter(
            (u) => !isPublicDohUrl(u),
        );
        // Put freshly discovered private upstreams first while retaining prior ones as fallback
        const merged = [...new Set([...valid, ...existing])].slice(0, 32);
        fs.mkdirSync(path.dirname(filePath), { recursive: true });
        fs.writeFileSync(filePath, JSON.stringify(merged, null, 2), 'utf8');
    } catch {
        // Ignore persistence errors in non-Node or read-only runtimes
    }
}

export function getCandidateUpstreams({ selfHost = '', explicitUpstreams = [] } = {}) {
    const envRaw = readEnv('SUB_STORE_DOH_UPSTREAMS') || '';
    const envList = envRaw
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.startsWith('https://'));
    const discovered = loadDiscoveredUpstreams().filter(
        (u) => !isPublicDohUrl(u),
    );

    const privateUpstreams = [...explicitUpstreams, ...envList, ...discovered];
    // Never fall back to public DoH when private airport upstreams exist,
    // otherwise transient errors poison client caches with dummy public IPs.
    const combined =
        privateUpstreams.length > 0 ? privateUpstreams : DEFAULT_PUBLIC_UPSTREAMS;

    const normalizedSelfHost = (selfHost || '').toLowerCase().split(':')[0];
    return [...new Set(combined)].filter((u) => {
        try {
            const parsed = new URL(u);
            if (normalizedSelfHost && parsed.hostname.toLowerCase() === normalizedSelfHost) {
                return false;
            }
            return parsed.protocol === 'https:';
        } catch {
            return false;
        }
    });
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

function pruneCacheIfNeeded() {
    if (responseCache.size < MAX_CACHE_ENTRIES) return;
    const now = Date.now();
    for (const [k, v] of responseCache.entries()) {
        if (v.expiresAt <= now) responseCache.delete(k);
    }
    if (responseCache.size >= MAX_CACHE_ENTRIES) {
        const firstKey = responseCache.keys().next().value;
        if (firstKey) responseCache.delete(firstKey);
    }
}

export function clearDohRuntimeState() {
    responseCache.clear();
    preferredUpstream = null;
}

async function querySingleUpstream(upstream, b64Query, expectedQtype, timeoutMs, fetchImpl) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const resp = await fetchImpl(`${upstream}?dns=${b64Query}`, {
            method: 'GET',
            headers: { Accept: 'application/dns-message' },
            signal: controller.signal,
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

        const respBuf = Buffer.from(await resp.arrayBuffer());
        const check = inspectDnsResponse(respBuf, expectedQtype);
        if (!check.ok) throw new Error('Invalid or sinkholed DNS response');

        return { upstream, respBuf, check };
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
    const rawQuery = Buffer.from(dnsQueryBuf);
    const question = extractDnsQuestion(rawQuery);
    const expectedQtype = question?.qtype || 1;
    const cacheKey = getCacheKey(question, clientIp);

    if (cacheKey) {
        const cached = responseCache.get(cacheKey);
        if (cached && cached.expiresAt > Date.now()) {
            return {
                status: 200,
                body: rewriteTransactionId(cached.body, rawQuery),
                upstream: cached.upstream,
                cacheStatus: 'HIT',
            };
        }
    }

    const enrichedQuery = injectEcs(rawQuery, clientIp);
    const b64Query = base64UrlEncode(enrichedQuery);
    const candidates =
        Array.isArray(upstreams) && upstreams.length > 0
            ? upstreams
            : getCandidateUpstreams({ selfHost });

    let winner = null;

    // Fast path: try previously healthy upstream first
    if (preferredUpstream && candidates.includes(preferredUpstream)) {
        try {
            winner = await querySingleUpstream(
                preferredUpstream,
                b64Query,
                expectedQtype,
                timeoutMs,
                fetchImpl,
            );
        } catch {
            preferredUpstream = null;
        }
    }

    // Parallel probe across remaining candidates so dead upstreams never stall healthy ones
    if (!winner && candidates.length > 0) {
        try {
            winner = await Promise.any(
                candidates.map((u) =>
                    querySingleUpstream(u, b64Query, expectedQtype, timeoutMs, fetchImpl),
                ),
            );
        } catch {
            winner = null;
        }
    }

    if (winner) {
        preferredUpstream = winner.upstream;
        if (cacheKey) {
            pruneCacheIfNeeded();
            const ttlMs = Math.min(
                MAX_CACHE_TTL_MS,
                Math.max(MIN_CACHE_TTL_MS, winner.check.minTtl * 1000),
            );
            responseCache.set(cacheKey, {
                body: winner.respBuf,
                upstream: winner.upstream,
                expiresAt: Date.now() + ttlMs,
            });
        }
        return {
            status: 200,
            body: rewriteTransactionId(winner.respBuf, rawQuery),
            upstream: winner.upstream,
            cacheStatus: 'MISS',
        };
    }

    return {
        status: 502,
        body: Buffer.from('All upstream DoH servers failed'),
        upstream: null,
        cacheStatus: 'ERROR',
    };
}
