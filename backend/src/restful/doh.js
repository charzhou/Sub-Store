/* eslint-disable no-undef */
import $ from '@/core/app';
import { SETTINGS_KEY, SUBS_KEY } from '@/constants';
import { hex_md5 } from '@/vendor/md5';
import {
    base64UrlDecode,
    buildDnsAQuery,
    extractClientIpv4,
    flushDohCache,
    getCandidateUpstreams,
    getDohRuntimeStatus,
    inspectDnsResponse,
    loadDohRoutingStore,
    resolveDohQuery,
} from '@/utils/doh-proxy';
import {
    clearAllFallbackEntries,
    deleteFallbackEntry,
    isFallbackCacheEnabled,
    listFallbackEntries,
} from '@/utils/fallback-cache';

function extractDnsPacketFromReq(req) {
    if (req.method === 'GET') {
        const dnsParam = req.query?.dns;
        if (typeof dnsParam !== 'string' || !dnsParam.trim()) return null;
        return base64UrlDecode(dnsParam.trim());
    }
    if (req.method === 'POST') {
        const raw = Buffer.isBuffer(req.body)
            ? req.body
            : Buffer.isBuffer(req.rawBody)
            ? req.rawBody
            : null;
        return raw && raw.length > 0 ? raw : null;
    }
    return null;
}

function buildSubIdLookup() {
    const map = new Map();
    try {
        const settings = $.read(SETTINGS_KEY) || {};
        const defaultUa = settings.defaultUserAgent || 'clash.meta/v1.19.23';
        const subs = $.read(SUBS_KEY) || [];
        for (const sub of subs) {
            if (!sub || typeof sub.url !== 'string') continue;
            const ua = sub.ua || defaultUa;
            for (const rawLine of sub.url.split(/[\r\n]+/)) {
                const cleanUrl = rawLine.trim().split('#')[0];
                if (!cleanUrl) continue;
                const id = hex_md5(`${ua}${cleanUrl}`);
                map.set(id, {
                    subName: sub.displayName || sub.name,
                    subKey: sub.name,
                });
            }
        }
    } catch {
        // ignore lookup failures
    }
    return map;
}

async function handleDoh(req, res) {
    let queryBuf;
    try {
        queryBuf = extractDnsPacketFromReq(req);
    } catch {
        res.status(400).send('Invalid DNS query');
        return;
    }

    if (!queryBuf || queryBuf.length < 12) {
        res.status(400).send('Missing DNS query');
        return;
    }

    const queryEcs = typeof req.query?.ecs === 'string' ? req.query.ecs.trim() : '';
    const clientIp =
        queryEcs && extractClientIpv4({}, queryEcs, '')
            ? queryEcs
            : extractClientIpv4(
                  req.headers || {},
                  req.socket?.remoteAddress || req.ip || '',
              );
    const selfHost = req.headers?.host || '';

    const result = await resolveDohQuery(queryBuf, {
        clientIp,
        selfHost,
    });

    if (result.status !== 200) {
        $.error(`[DOH] all upstream DoH servers failed (clientIp=${clientIp || 'none'})`);
        res.status(result.status).send(result.body.toString('utf8'));
        return;
    }

    let upstreamHost = '';
    if (result.upstream) {
        try {
            upstreamHost = new URL(result.upstream).hostname;
        } catch {
            upstreamHost = '';
        }
    }

    res.set({
        'Content-Type': 'application/dns-message',
        'Cache-Control': 'max-age=60',
        'X-DoH-Cache': result.cacheStatus,
        ...(upstreamHost ? { 'X-DoH-Upstream': upstreamHost } : {}),
        ...(clientIp ? { 'X-DoH-ECS': `${clientIp.split('.').slice(0, 3).join('.')}.0/24` } : {}),
    });
    res.status(200).send(result.body);
}

export default function register($app) {
    if (!$.env.isNode) return;

    $app.get('/dns-query', handleDoh);
    $app.post('/dns-query', handleDoh);

    $app.get('/api/utils/doh-upstreams', (req, res) => {
        const store = loadDohRoutingStore();
        res.json({
            status: 'success',
            data: {
                defaultUpstreams: getCandidateUpstreams({
                    selfHost: req.headers?.host || '',
                }),
                domainCount: Object.keys(store.domainUpstreams).length,
                domainUpstreams: store.domainUpstreams,
            },
        });
    });

    $app.get('/api/utils/doh-status', (req, res) => {
        const selfHost = req.headers?.host || '';
        const doh = getDohRuntimeStatus({ selfHost });
        const subLookup = buildSubIdLookup();
        const fallbackEntries = listFallbackEntries().map((item) => {
            const match = subLookup.get(item.id);
            return {
                ...item,
                subName: match?.subName || '',
                subKey: match?.subKey || '',
            };
        });
        const clientIp = extractClientIpv4(
            req.headers || {},
            req.socket?.remoteAddress || req.ip || '',
        );

        res.json({
            status: 'success',
            data: {
                clientIp: clientIp || '',
                doh,
                fallbackCache: {
                    enabled: isFallbackCacheEnabled(),
                    count: fallbackEntries.length,
                    entries: fallbackEntries,
                },
            },
        });
    });

    $app.post('/api/utils/doh-cache/flush', (req, res) => {
        const cleared = flushDohCache();
        $.info(`[DOH] flushed in-memory cache (${cleared} entries)`);
        res.json({
            status: 'success',
            data: { cleared },
        });
    });

    $app.post('/api/utils/doh-test', async (req, res) => {
        const domain = typeof req.body?.domain === 'string' ? req.body.domain.trim() : '';
        const ecs = typeof req.body?.ecs === 'string' ? req.body.ecs.trim() : '';
        const queryBuf = buildDnsAQuery(domain);
        if (!queryBuf) {
            res.status(400).json({
                status: 'failed',
                message: 'Invalid domain name',
            });
            return;
        }

        const clientIp =
            ecs && extractClientIpv4({}, ecs, '')
                ? ecs
                : extractClientIpv4(
                      req.headers || {},
                      req.socket?.remoteAddress || req.ip || '',
                  );
        const start = Date.now();
        const result = await resolveDohQuery(queryBuf, {
            clientIp,
            selfHost: req.headers?.host || '',
        });
        const latencyMs = Date.now() - start;

        if (result.status !== 200) {
            res.json({
                status: 'failed',
                data: {
                    domain,
                    ecs: clientIp ? `${clientIp.split('.').slice(0, 3).join('.')}.0/24` : '',
                    latencyMs,
                    error: result.body.toString('utf8'),
                },
            });
            return;
        }

        const parsed = inspectDnsResponse(result.body, 1);
        res.json({
            status: 'success',
            data: {
                domain,
                ecs: clientIp ? `${clientIp.split('.').slice(0, 3).join('.')}.0/24` : '',
                upstream: result.upstream,
                cacheStatus: result.cacheStatus,
                aRecords: parsed.aRecords,
                minTtl: parsed.minTtl,
                latencyMs,
            },
        });
    });

    $app.delete('/api/utils/fallback-cache/:id', (req, res) => {
        const id = req.params?.id || '';
        const deleted = deleteFallbackEntry(id);
        res.json({
            status: 'success',
            data: { id, deleted },
        });
    });

    $app.delete('/api/utils/fallback-cache', (req, res) => {
        const removed = clearAllFallbackEntries();
        res.json({
            status: 'success',
            data: { removed },
        });
    });
}
