/* eslint-disable no-undef */
import $ from '@/core/app';
import {
    base64UrlDecode,
    extractClientIpv4,
    getCandidateUpstreams,
    loadDohRoutingStore,
    resolveDohQuery,
} from '@/utils/doh-proxy';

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
}
