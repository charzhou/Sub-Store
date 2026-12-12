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

/**
 * Persists the last known good remote resource body to an isolated file under
 * `${SUB_STORE_DATA_BASE_PATH}/fallback-cache/<id>.json` using atomic rename.
 */
export function saveFallbackEntry(id, { body, flowInfo = null } = {}) {
    if (!isFallbackCacheEnabled()) return false;
    if (typeof body !== 'string' || body.length === 0) return false;
    if (Buffer.byteLength(body, 'utf8') > MAX_FALLBACK_BYTES) return false;

    const entryPath = getEntryPath(id);
    if (!entryPath) return false;

    try {
        const fs = getFs();
        const path = getPath();
        fs.mkdirSync(path.dirname(entryPath), { recursive: true });
        const payload = JSON.stringify({
            body,
            flowInfo: flowInfo || null,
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
