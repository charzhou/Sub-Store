/* eslint-disable no-undef */
import getFs from '@/runtime/fs';
import getPath from '@/runtime/path';

const FALLBACK_DIR_NAME = 'fallback-cache';
const MAX_FALLBACK_BYTES = 10 * 1024 * 1024; // 10 MiB per subscription

function readEnv(name) {
    try {
        return eval('process.env')[name];
    } catch {
        return undefined;
    }
}

export function isFallbackCacheEnabled() {
    const val = readEnv('SUB_STORE_DOWNLOAD_STALE_FALLBACK');
    if (val === undefined || val === null || val === '') return true;
    return !['0', 'false', 'off', 'no'].includes(String(val).toLowerCase());
}

function getFallbackDir() {
    const path = getPath();
    const baseDir = readEnv('SUB_STORE_DATA_BASE_PATH') || '.';
    return path.join(baseDir, FALLBACK_DIR_NAME);
}

function getEntryPath(id) {
    const path = getPath();
    const safeId = String(id || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeId) return null;
    return path.join(getFallbackDir(), `${safeId}.json`);
}

function maskUrl(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl) return '';
    try {
        const u = new URL(rawUrl);
        for (const k of ['token', 'key', 'secret', 'password']) {
            if (u.searchParams.has(k)) u.searchParams.set(k, '***');
        }
        return u.toString();
    } catch {
        return rawUrl;
    }
}

/**
 * Persists the last known good remote resource body to an isolated file under
 * `${SUB_STORE_DATA_BASE_PATH}/fallback-cache/<id>.json` using atomic rename.
 */
export function saveFallbackEntry(id, { body, flowInfo = null, url = '' } = {}) {
    if (!isFallbackCacheEnabled()) return false;
    if (typeof body !== 'string' || body.length === 0) return false;
    const sizeBytes = Buffer.byteLength(body, 'utf8');
    if (sizeBytes > MAX_FALLBACK_BYTES) return false;

    const entryPath = getEntryPath(id);
    if (!entryPath) return false;

    try {
        const fs = getFs();
        const path = getPath();
        fs.mkdirSync(path.dirname(entryPath), { recursive: true });
        const payload = JSON.stringify({
            body,
            flowInfo: flowInfo || null,
            url: maskUrl(url),
            sizeBytes,
            updatedAt: new Date().toISOString(),
        });
        const tmpPath = `${entryPath}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(tmpPath, payload, 'utf8');
        fs.renameSync(tmpPath, entryPath);
        return true;
    } catch {
        return false;
    }
}

/**
 * Reads the persisted fallback entry for `id`, or null if absent/corrupt.
 */
export function readFallbackEntry(id) {
    if (!isFallbackCacheEnabled()) return null;
    const entryPath = getEntryPath(id);
    if (!entryPath) return null;

    try {
        const fs = getFs();
        if (!fs.existsSync(entryPath)) return null;
        const parsed = JSON.parse(fs.readFileSync(entryPath, 'utf8'));
        if (!parsed || typeof parsed.body !== 'string' || !parsed.body) {
            return null;
        }
        return parsed;
    } catch {
        return null;
    }
}

/**
 * Lists metadata for all persisted fallback cache entries without returning full bodies.
 */
export function listFallbackEntries() {
    const dir = getFallbackDir();
    try {
        const fs = getFs();
        const path = getPath();
        if (!fs.existsSync(dir)) return [];
        const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
        const items = [];
        for (const file of files) {
            const id = file.slice(0, -5);
            try {
                const parsed = JSON.parse(
                    fs.readFileSync(path.join(dir, file), 'utf8'),
                );
                if (!parsed || typeof parsed.body !== 'string') continue;
                items.push({
                    id,
                    url: parsed.url || '',
                    sizeBytes:
                        typeof parsed.sizeBytes === 'number'
                            ? parsed.sizeBytes
                            : Buffer.byteLength(parsed.body, 'utf8'),
                    hasFlowInfo: Boolean(parsed.flowInfo),
                    flowInfo: parsed.flowInfo || '',
                    updatedAt: parsed.updatedAt || null,
                });
            } catch {
                // Skip unreadable/corrupt file
            }
        }
        return items.sort((a, b) =>
            String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')),
        );
    } catch {
        return [];
    }
}

export function deleteFallbackEntry(id) {
    const entryPath = getEntryPath(id);
    if (!entryPath) return false;
    try {
        const fs = getFs();
        if (!fs.existsSync(entryPath)) return false;
        fs.unlinkSync(entryPath);
        return true;
    } catch {
        return false;
    }
}

export function clearAllFallbackEntries() {
    const dir = getFallbackDir();
    let removed = 0;
    try {
        const fs = getFs();
        const path = getPath();
        if (!fs.existsSync(dir)) return 0;
        for (const file of fs.readdirSync(dir)) {
            if (!file.endsWith('.json')) continue;
            try {
                fs.unlinkSync(path.join(dir, file));
                removed += 1;
            } catch {
                // ignore
            }
        }
    } catch {
        // ignore
    }
    return removed;
}
