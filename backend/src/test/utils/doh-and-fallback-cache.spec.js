import { expect } from 'chai';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, it } from 'mocha';

import {
    buildDnsAQuery,
    clampDnsResponseTtl,
    clearDohRuntimeState,
    extractClientIpv4,
    extractProxyServerNameserversFromYaml,
    extractProxyServersFromYaml,
    flushDohCache,
    getCandidateUpstreams,
    getDohRuntimeStatus,
    injectEcs,
    inspectDnsResponse,
    recordDiscoveredUpstreams,
    recordSubscriptionDohMapping,
    resolveDohQuery,
} from '@/utils/doh-proxy';
import {
    clearAllFallbackEntries,
    deleteFallbackEntry,
    listFallbackEntries,
    readFallbackEntry,
    saveFallbackEntry,
} from '@/utils/fallback-cache';

function makePlainQuery(txId = 0x1234, domain = 'example.com') {
    const labels = [];
    for (const part of domain.split('.')) {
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

function makeAResponse(txId, domain, ipv4, ttl = 60) {
    const query = makePlainQuery(txId, domain);
    const header = Buffer.from(query.subarray(0, 12));
    header[2] = 0x81;
    header[3] = 0x80;
    header.writeUInt16BE(1, 6); // ANCOUNT = 1
    const question = query.subarray(12);
    const ipBytes = Buffer.from(ipv4.split('.').map(Number));
    const answer = Buffer.alloc(16);
    answer.writeUInt16BE(0xc00c, 0); // pointer to QNAME at offset 12
    answer.writeUInt16BE(1, 2); // A
    answer.writeUInt16BE(1, 4); // IN
    answer.writeUInt32BE(ttl, 6);
    answer.writeUInt16BE(4, 10);
    ipBytes.copy(answer, 12);
    return Buffer.concat([header, question, answer]);
}

describe('Built-in ECS DoH proxy & persistent fallback cache', function () {
    let tmpDir;
    let origDataBasePath;
    let origFallbackEnv;

    beforeEach(function () {
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sub-store-doh-test-'));
        origDataBasePath = process.env.SUB_STORE_DATA_BASE_PATH;
        origFallbackEnv = process.env.SUB_STORE_DOWNLOAD_STALE_FALLBACK;
        process.env.SUB_STORE_DATA_BASE_PATH = tmpDir;
        delete process.env.SUB_STORE_DOWNLOAD_STALE_FALLBACK;
        clearDohRuntimeState();
    });

    afterEach(function () {
        if (origDataBasePath === undefined) {
            delete process.env.SUB_STORE_DATA_BASE_PATH;
        } else {
            process.env.SUB_STORE_DATA_BASE_PATH = origDataBasePath;
        }
        if (origFallbackEnv === undefined) {
            delete process.env.SUB_STORE_DOWNLOAD_STALE_FALLBACK;
        } else {
            process.env.SUB_STORE_DOWNLOAD_STALE_FALLBACK = origFallbackEnv;
        }
        clearDohRuntimeState();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('extracts public client IPv4 with header priority and falls back when private', function () {
        expect(
            extractClientIpv4(
                {
                    'cf-connecting-ip': '61.241.212.202',
                    'x-real-ip': '127.0.0.1',
                },
                '127.0.0.1',
            ),
        ).to.equal('61.241.212.202');

        expect(
            extractClientIpv4(
                { 'x-forwarded-for': '192.168.1.5, 222.79.122.41' },
                '127.0.0.1',
            ),
        ).to.equal('222.79.122.41');

        expect(
            extractClientIpv4(
                { 'x-real-ip': '10.0.0.5' },
                '127.0.0.1',
                '223.5.5.0',
            ),
        ).to.equal('223.5.5.0');

        // IPv6 CF-Connecting-IP must NOT leak Cloudflare edge IPv4 from X-Real-IP
        expect(
            extractClientIpv4(
                {
                    'cf-connecting-ip': '240e:390:1234::1',
                    'x-real-ip': '104.22.193.5',
                    'x-forwarded-for': '240e:390:1234::1, 104.22.193.5',
                },
                '127.0.0.1',
                '223.5.5.0',
            ),
        ).to.equal('223.5.5.0');
    });

    it('injects /24 ECS into plain and existing-OPT DNS packets without duplicating', function () {
        const plain = makePlainQuery(0x1111, 'node.example.com');
        const withEcs = injectEcs(plain, '61.241.212.202');
        expect(withEcs.readUInt16BE(10)).to.equal(1);
        expect([...withEcs.subarray(-3)]).to.deep.equal([61, 241, 212]);

        // Existing empty OPT record
        const emptyOpt = Buffer.from([0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        const withOpt = Buffer.concat([plain, emptyOpt]);
        withOpt.writeUInt16BE(1, 10);
        const enriched = injectEcs(withOpt, '223.5.5.5');
        expect(enriched.readUInt16BE(10)).to.equal(1);
        expect(enriched.readUInt16BE(plain.length + 9)).to.equal(11);
        expect([...enriched.subarray(-3)]).to.deep.equal([223, 5, 5]);

        // Already has ECS -> untouched
        const twice = injectEcs(enriched, '8.8.8.8');
        expect(twice.equals(enriched)).to.equal(true);
    });

    it('rejects 127.0.0.1 sinkhole A responses and accepts real IPs', function () {
        const bad = makeAResponse(0x1234, 'a.test', '127.0.0.1');
        expect(inspectDnsResponse(bad, 1).ok).to.equal(false);

        const good = makeAResponse(0x1234, 'a.test', '222.79.122.41', 45);
        const info = inspectDnsResponse(good, 1);
        expect(info.ok).to.equal(true);
        expect(info.minTtl).to.equal(45);
        expect(info.aRecords).to.deep.equal(['222.79.122.41']);
    });

    it('extracts proxy-server-nameserver URLs from inline and multi-line Clash YAML', function () {
        const inlineYaml = `dns:\n  proxy-server-nameserver: ['https://a.test/dns-query', 'https://b.test/dns-query']\n`;
        expect(extractProxyServerNameserversFromYaml(inlineYaml)).to.deep.equal([
            'https://a.test/dns-query',
            'https://b.test/dns-query',
        ]);

        const multiYaml = `dns:\n  proxy-server-nameserver:\n    - https://c.test/dns-query\n    - https://d.test/dns-query\n  nameserver:\n    - 223.5.5.5\n`;
        expect(extractProxyServerNameserversFromYaml(multiYaml)).to.deep.equal([
            'https://c.test/dns-query',
            'https://d.test/dns-query',
        ]);

        const anchoredYaml = `dns:\n  proxy-server-nameserver: &private_doh\n    - 'https://e.test/dns-query#DIRECT'\n    - 'https://f.test/dns-query#DIRECT&h3=true'\n  nameserver-policy:\n    node.test: *private_doh\n`;
        expect(extractProxyServerNameserversFromYaml(anchoredYaml)).to.deep.equal([
            'https://e.test/dns-query',
            'https://f.test/dns-query',
        ]);
    });

    it('fails over from dead/sinkholed upstream to healthy upstream and caches by ECS prefix', async function () {
        const calls = [];
        const mockFetch = async (url) => {
            calls.push(url);
            if (url.startsWith('https://dead.test')) {
                return { ok: false, status: 401 };
            }
            if (url.startsWith('https://sinkhole.test')) {
                const body = makeAResponse(0x1234, 'node.test', '127.0.0.1');
                return { ok: true, status: 200, arrayBuffer: async () => body };
            }
            const body = makeAResponse(0x1234, 'node.test', '222.79.122.41', 60);
            return { ok: true, status: 200, arrayBuffer: async () => body };
        };

        const q1 = makePlainQuery(0xaaaa, 'node.test');
        const r1 = await resolveDohQuery(q1, {
            clientIp: '61.241.212.10',
            upstreams: [
                'https://dead.test/dns-query',
                'https://sinkhole.test/dns-query',
                'https://good.test/dns-query',
            ],
            fetchImpl: mockFetch,
        });
        expect(r1.status).to.equal(200);
        expect(r1.cacheStatus).to.equal('MISS');
        expect(r1.upstream).to.equal('https://good.test/dns-query');
        expect(r1.body.readUInt16BE(0)).to.equal(0xaaaa);
        expect(calls.length).to.equal(3);

        // Same /24 ECS with different TX ID -> cache HIT without hitting network
        const q2 = makePlainQuery(0xbbbb, 'node.test');
        const r2 = await resolveDohQuery(q2, {
            clientIp: '61.241.212.99',
            upstreams: ['https://dead.test/dns-query', 'https://good.test/dns-query'],
            fetchImpl: mockFetch,
        });
        expect(r2.status).to.equal(200);
        expect(r2.cacheStatus).to.equal('HIT');
        expect(r2.body.readUInt16BE(0)).to.equal(0xbbbb);
        expect(calls.length).to.equal(3);
    });

    it('does not mix public DoH into candidate list when private upstreams exist', function () {
        expect(getCandidateUpstreams()).to.include('https://dns.alidns.com/dns-query');

        recordDiscoveredUpstreams([
            'https://doh.pub/dns-query',
            'https://dns.alidns.com/dns-query',
            'https://private-doh.test/dns-query',
        ]);
        const list = getCandidateUpstreams({ selfHost: 'self.test' });
        expect(list).to.deep.equal(['https://private-doh.test/dns-query']);
    });

    it('extracts proxy server hostnames and routes each domain to its own subscription DoH', async function () {
        const ranchoYaml = `dns:
  proxy-server-nameserver: ['https://private-rancho.test/dns-query']
proxies:
  - { name: 'HK 01', type: anytls, server: node-a.rancho.test, port: 443 }
  - { name: 'Raw IP', type: ss, server: 1.2.3.4, port: 443 }
proxy-groups:
  - name: Proxy
    type: select
`;
        const cnixYaml = `dns:
  proxy-server-nameserver:
    - https://doh.pub/dns-query
    - https://dns.alidns.com/dns-query
proxies:
  - name: 'CNIX HK'
    type: trojan
    server: hk01.cnix.test
    port: 443
`;

        expect(extractProxyServersFromYaml(ranchoYaml)).to.deep.equal([
            'node-a.rancho.test',
        ]);
        expect(extractProxyServersFromYaml(cnixYaml)).to.deep.equal([
            'hk01.cnix.test',
        ]);

        recordSubscriptionDohMapping(ranchoYaml);
        recordSubscriptionDohMapping(cnixYaml);

        expect(
            getCandidateUpstreams({ qname: 'node-a.rancho.test' }),
        ).to.deep.equal(['https://private-rancho.test/dns-query']);
        expect(
            getCandidateUpstreams({ qname: 'hk01.cnix.test' }),
        ).to.deep.equal([
            'https://doh.pub/dns-query',
            'https://dns.alidns.com/dns-query',
        ]);
        // Unmapped domain falls back to public DoH
        expect(
            getCandidateUpstreams({ qname: 'unmapped.example.com' }),
        ).to.include('https://dns.alidns.com/dns-query');

        // Verify live routing per domain
        const seen = [];
        const mockFetch = async (url) => {
            seen.push(url);
            const ip = url.startsWith('https://private-rancho.test')
                ? '222.79.122.41'
                : '123.253.226.243';
            const body = makeAResponse(0x1234, 'x.test', ip, 60);
            return { ok: true, status: 200, arrayBuffer: async () => body };
        };

        const rRancho = await resolveDohQuery(
            makePlainQuery(0x1001, 'node-a.rancho.test'),
            { clientIp: '61.241.212.1', fetchImpl: mockFetch },
        );
        expect(rRancho.upstream).to.equal('https://private-rancho.test/dns-query');

        const rCnix = await resolveDohQuery(
            makePlainQuery(0x1002, 'hk01.cnix.test'),
            { clientIp: '61.241.212.1', fetchImpl: mockFetch },
        );
        expect([
            'https://doh.pub/dns-query',
            'https://dns.alidns.com/dns-query',
        ]).to.include(rCnix.upstream);
    });

    it('persists and reads fallback subscription cache entries atomically', function () {
        expect(readFallbackEntry('sub123')).to.equal(null);

        const ok = saveFallbackEntry('sub123', {
            body: 'proxies:\n  - {name: HK, type: ss}\n',
            flowInfo: 'upload=1; download=2; total=10',
            url: 'https://example.com/sub?token=secret123',
        });
        expect(ok).to.equal(true);

        const list = listFallbackEntries();
        expect(list.length).to.equal(1);
        expect(list[0].id).to.equal('sub123');
        expect(list[0].url).to.equal('https://example.com/sub?token=***');
        expect(list[0].hasFlowInfo).to.equal(true);

        const loaded = readFallbackEntry('sub123');
        expect(loaded).to.not.equal(null);
        expect(loaded.body).to.include('name: HK');
        expect(loaded.flowInfo).to.equal('upload=1; download=2; total=10');
        expect(loaded.updatedAt).to.be.a('string');

        expect(deleteFallbackEntry('sub123')).to.equal(true);
        expect(listFallbackEntries()).to.deep.equal([]);

        saveFallbackEntry('subA', { body: 'proxies: []' });
        saveFallbackEntry('subB', { body: 'proxies: []' });
        expect(clearAllFallbackEntries()).to.equal(2);

        process.env.SUB_STORE_DOWNLOAD_STALE_FALLBACK = 'false';
        expect(readFallbackEntry('sub123')).to.equal(null);
    });

    it('tracks DoH runtime status, upstream health, and flushes cache cleanly', async function () {
        const q = buildDnsAQuery('node.example.com');
        expect(q).to.not.equal(null);

        const mockFetch = async () => ({
            ok: true,
            status: 200,
            arrayBuffer: async () => makeAResponse(0x1234, 'node.example.com', '222.79.122.41', 60),
        });
        await resolveDohQuery(q, {
            clientIp: '61.241.212.1',
            upstreams: ['https://healthy.test/dns-query'],
            fetchImpl: mockFetch,
        });

        const status = getDohRuntimeStatus();
        expect(status.stats.totalQueries).to.equal(1);
        expect(status.stats.cacheMisses).to.equal(1);
        expect(status.cacheEntries).to.equal(1);
        expect(status.upstreamHealth['https://healthy.test/dns-query'].okCount).to.equal(1);

        expect(flushDohCache()).to.equal(1);
        expect(getDohRuntimeStatus().cacheEntries).to.equal(0);
    });

    it('clamps short DNS TTLs, coalesces concurrent queries, and cools down failed upstreams', async function () {
        // 1. TTL clamping
        const shortResp = makeAResponse(0x1234, 'ttl.test', '222.79.122.41', 5);
        const clamped = clampDnsResponseTtl(shortResp, 300);
        expect(inspectDnsResponse(clamped, 1).minTtl).to.equal(300);

        const longResp = makeAResponse(0x1234, 'ttl.test', '222.79.122.41', 900);
        expect(inspectDnsResponse(clampDnsResponseTtl(longResp, 300), 1).minTtl).to.equal(900);

        // 2. Singleflight coalescing: 5 concurrent requests -> 1 upstream fetch
        let fetchCalls = 0;
        const slowFetch = async () => {
            fetchCalls += 1;
            await new Promise((r) => setTimeout(r, 30));
            return {
                ok: true,
                status: 200,
                arrayBuffer: async () =>
                    makeAResponse(0x1234, 'burst.test', '222.79.122.41', 5),
            };
        };

        const results = await Promise.all(
            [0x0001, 0x0002, 0x0003, 0x0004, 0x0005].map((tx) =>
                resolveDohQuery(makePlainQuery(tx, 'burst.test'), {
                    clientIp: '61.241.212.1',
                    upstreams: ['https://singleflight.test/dns-query'],
                    fetchImpl: slowFetch,
                }),
            ),
        );
        expect(fetchCalls).to.equal(1);
        expect(results.map((r) => r.body.readUInt16BE(0))).to.deep.equal([
            0x0001, 0x0002, 0x0003, 0x0004, 0x0005,
        ]);
        expect(inspectDnsResponse(results[0].body, 1).minTtl).to.equal(300);
        expect(getDohRuntimeStatus().stats.coalescedHits).to.equal(4);

        // 3. Cooldown backoff prevents hammering a failing/REFUSED upstream
        let failCalls = 0;
        const failFetch = async () => {
            failCalls += 1;
            return { ok: false, status: 403 };
        };
        const f1 = await resolveDohQuery(makePlainQuery(0x2001, 'down.test'), {
            clientIp: '61.241.212.1',
            upstreams: ['https://banned.test/dns-query'],
            fetchImpl: failFetch,
        });
        expect(f1.status).to.equal(502);
        expect(failCalls).to.equal(1);

        // Immediate retry must be short-circuited by cooldown (no new fetch)
        const f2 = await resolveDohQuery(makePlainQuery(0x2002, 'down.test'), {
            clientIp: '61.241.212.1',
            upstreams: ['https://banned.test/dns-query'],
            fetchImpl: failFetch,
        });
        expect(f2.status).to.equal(502);
        expect(failCalls).to.equal(1);
    });

    it('serves stale cached DNS answer when upstream starts failing', async function () {
        const origMinTtl = process.env.SUB_STORE_DOH_MIN_TTL_SEC;
        process.env.SUB_STORE_DOH_MIN_TTL_SEC = '0';
        try {
            let shouldFail = false;
            const flakyFetch = async () => {
                if (shouldFail) return { ok: false, status: 500 };
                return {
                    ok: true,
                    status: 200,
                    arrayBuffer: async () =>
                        makeAResponse(0x1234, 'stale.test', '222.79.122.41', 1),
                };
            };

            const r1 = await resolveDohQuery(makePlainQuery(0x3001, 'stale.test'), {
                clientIp: '61.241.212.1',
                upstreams: ['https://flaky.test/dns-query'],
                fetchImpl: flakyFetch,
            });
            expect(r1.status).to.equal(200);
            expect(r1.cacheStatus).to.equal('MISS');

            // Wait >1s for 1s cache TTL to expire, then make upstream fail
            await new Promise((r) => setTimeout(r, 1100));
            shouldFail = true;

            const r2 = await resolveDohQuery(makePlainQuery(0x3002, 'stale.test'), {
                clientIp: '61.241.212.1',
                upstreams: ['https://flaky.test/dns-query'],
                fetchImpl: flakyFetch,
            });
            expect(r2.status).to.equal(200);
            expect(r2.cacheStatus).to.equal('STALE');
            expect(r2.body.readUInt16BE(0)).to.equal(0x3002);
            expect(inspectDnsResponse(r2.body, 1).aRecords).to.deep.equal([
                '222.79.122.41',
            ]);
        } finally {
            if (origMinTtl === undefined) {
                delete process.env.SUB_STORE_DOH_MIN_TTL_SEC;
            } else {
                process.env.SUB_STORE_DOH_MIN_TTL_SEC = origMinTtl;
            }
        }
    });

    it('routes private DoH queries through SUB_STORE_DOH_RELAY_URL while keeping public DoH direct', async function () {
        const origRelay = process.env.SUB_STORE_DOH_RELAY_URL;
        process.env.SUB_STORE_DOH_RELAY_URL = 'http://172.20.225.164:18053/relay';
        try {
            const seenUrls = [];
            const mockFetch = async (url) => {
                seenUrls.push(url);
                return {
                    ok: true,
                    status: 200,
                    arrayBuffer: async () =>
                        makeAResponse(0x1234, 'relay.test', '222.79.122.41', 60),
                };
            };

            await resolveDohQuery(makePlainQuery(0x4001, 'priv.test'), {
                clientIp: '61.241.212.1',
                upstreams: ['https://private-doh.test/dns-query'],
                fetchImpl: mockFetch,
            });
            await resolveDohQuery(makePlainQuery(0x4002, 'pub.test'), {
                clientIp: '61.241.212.1',
                upstreams: ['https://doh.pub/dns-query'],
                fetchImpl: mockFetch,
            });

            expect(seenUrls[0]).to.include('http://172.20.225.164:18053/relay?url=https%3A%2F%2Fprivate-doh.test');
            expect(seenUrls[1]).to.match(/^https:\/\/doh\.pub\/dns-query\?dns=/);
        } finally {
            if (origRelay === undefined) {
                delete process.env.SUB_STORE_DOH_RELAY_URL;
            } else {
                process.env.SUB_STORE_DOH_RELAY_URL = origRelay;
            }
        }
    });
});
