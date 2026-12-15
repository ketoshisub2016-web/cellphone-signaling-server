// 変更日時：2026年12月15日 15時08分
// ============================================================================
// GitHub (https://github.com/ketoshisub2016-web/cellphone-signaling-server/edit/main/server.js)
// 単一ファイル貼り付け用バンドル (server/server_single_for_github.js)
// ※ server/server.js または server/modules/*.js 変更時に自動上書き生成されます
// ============================================================================
const __internalModules = {};
function __requireModule(name) { return __internalModules[name]; }

// ==================== [Module: ./modules/stateStore.js] ====================
__internalModules['./modules/stateStore'] = (function(module, exports) {
// 変更日時：2026年12月07日 12時30分
// [サーバーモジュール] セッション・オフラインキュー・FCMトークン・レート制限・非同期デバウンス暗号化ストア

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// 単一バンドル(server_single_for_github.js)と分割配置の両方で正しいルートを動的解決
const IS_MODULE_LAYOUT = path.basename(__dirname) === 'modules' && fs.existsSync(path.join(__dirname, 'stateStore.js'));
const SERVER_DIR = IS_MODULE_LAYOUT ? path.join(__dirname, '..') : __dirname;
const DATA_DIR = path.join(SERVER_DIR, 'data');

// UID形式の共通検証ヘルパー (bot_* は ALLOW_BOT_PEER 設定を反映: VULN-33是正)
function isValidUserUidFormat(uid)
{
    return typeof uid === 'string' && /^u_[a-zA-Z0-9]{8,40}$/.test(uid);
}

function isValidUidFormat(uid)
{
    return isValidUserUidFormat(uid) || isAllowedBotTargetUid(uid);
}

// 許可されたGoogleアカウントのSHA-256ハッシュリスト (小文字Hex)
const ALLOWED_EMAIL_HASHES = new Set([
    '6838c7018bdd3e8d610196e5eeead1841bbba1f577d1a241aca19a0517edd5ac',
    '64ade2628e31414cfd703856b95d20762039f9eb7a252bd4f82ad30654f827c0',
    'cc62be47a00bd185613ae382f18ff5e162a525d01a36b72032e1efa086000597',
    '410e4631c35534c6c02708636b43e7b9313c262d866d01815632996faab9cccb'
]);

// KareXカレンダー・位置共有の許可アカウントハッシュ (SEC-14)
const KAREX_ALLOWED_EMAIL_HASHES = new Set([
    '6838c7018bdd3e8d610196e5eeead1841bbba1f577d1a241aca19a0517edd5ac',
    'cc62be47a00bd185613ae382f18ff5e162a525d01a36b72032e1efa086000597'
]);

// 相互承認ルーティングマップ (環境変数 APPROVAL_ROUTING_JSON から読込)
function loadApprovalRouting()
{
    const rawEnv = (process.env.APPROVAL_ROUTING_JSON || '').trim();
    if (!rawEnv)
    {
        console.warn('[Security Warning] 環境変数 APPROVAL_ROUTING_JSON が未設定のため承認ルーティングはデフォルト動作です');
        return {};
    }
    try
    {
        const parsed = JSON.parse(rawEnv);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) { return {}; }
        const normalized = {};
        for (const [k, v] of Object.entries(parsed))
        {
            if (typeof k === 'string' && typeof v === 'string')
            {
                normalized[k.trim().toLowerCase()] = v.trim().toLowerCase();
            }
        }
        return normalized;
    }
    catch (e)
    {
        console.warn('[Security] APPROVAL_ROUTING_JSON パース失敗:', e.message);
        return {};
    }
}
const APPROVAL_ROUTING = loadApprovalRouting();

// KareX用のUID・ルームID解決 (環境変数 KAREX_PAIR_CONFIG_JSON 優先、未設定時はハッシュ照合)
function resolveKarexPairMapping(emailHash)
{
    const cleanHash = (emailHash || '').trim().toLowerCase();
    if (!KAREX_ALLOWED_EMAIL_HASHES.has(cleanHash)) { return null; }

    const rawEnv = (process.env.KAREX_PAIR_CONFIG_JSON || '').trim();
    if (rawEnv)
    {
        try
        {
            const parsed = JSON.parse(rawEnv);
            const rec = parsed && typeof parsed === 'object' ? parsed[cleanHash] : null;
            if (rec && rec.uid && rec.roomId)
            {
                return {
                    uid: String(rec.uid).trim(),
                    partnerUid: String(rec.partnerUid || '').trim(),
                    roomId: String(rec.roomId).trim(),
                    myHomeLat: Number.isFinite(Number(rec.myHomeLat)) ? Number(rec.myHomeLat) : 0,
                    myHomeLng: Number.isFinite(Number(rec.myHomeLng)) ? Number(rec.myHomeLng) : 0,
                    partnerHomeLat: Number.isFinite(Number(rec.partnerHomeLat)) ? Number(rec.partnerHomeLat) : 0,
                    partnerHomeLng: Number.isFinite(Number(rec.partnerHomeLng)) ? Number(rec.partnerHomeLng) : 0
                };
            }
        }
        catch (e)
        {
            console.warn('[KareX Config] KAREX_PAIR_CONFIG_JSON パース失敗:', e.message);
        }
    }

    const defaultRoom = (process.env.KAREX_DEFAULT_ROOM_ID || '3A1BE5E3D48B').trim();
    if (cleanHash === '6838c7018bdd3e8d610196e5eeead1841bbba1f577d1a241aca19a0517edd5ac')
    {
        return { uid: 'G2N69YkCCGTVu2YQ66MCzt1LiTW2', partnerUid: 'tdeoFOfwm4fgE5JZBb2IBw7QJ853', roomId: defaultRoom };
    }
    if (cleanHash === 'cc62be47a00bd185613ae382f18ff5e162a525d01a36b72032e1efa086000597')
    {
        return { uid: 'tdeoFOfwm4fgE5JZBb2IBw7QJ853', partnerUid: 'G2N69YkCCGTVu2YQ66MCzt1LiTW2', roomId: defaultRoom };
    }
    return null;
}

const SESSION_DURATION_MS = 3 * 24 * 60 * 60 * 1000;
const MAX_ABSOLUTE_SESSION_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;

// 永続化ファイルパス
const SECRET_KEY_FILE = path.join(DATA_DIR, 'hmac_secret.key');
const REVOKED_TOKENS_FILE = path.join(DATA_DIR, 'revoked_tokens.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
const LEGACY_SESSIONS_FILE = path.join(SERVER_DIR, 'sessions.json');
const QUEUE_FILE_PATH = path.join(DATA_DIR, 'offline_queue.json');
const FCM_TOKENS_FILE = path.join(DATA_DIR, 'fcm_tokens.json');
const LEGACY_FCM_TOKENS_FILE = path.join(SERVER_DIR, 'fcm_tokens.json');
const OFFLINE_READS_FILE = path.join(DATA_DIR, 'offline_reads.json');
const LEGACY_OFFLINE_READS_FILE = path.join(SERVER_DIR, 'offline_reads.json');
const ATTACHMENT_ACLS_FILE = path.join(DATA_DIR, 'attachment_acls.json');
const PROFILES_FILE = path.join(DATA_DIR, 'profiles.json');
const PHONE_STORE_FILE = path.join(DATA_DIR, 'phone_store.json');
const VAULT_SECRETS_FILE = path.join(DATA_DIR, 'vault_secrets.json');
const VAULT_STORE_FILE = path.join(DATA_DIR, 'vault_store.json');
const CHAT_CHUNKS_FILE = path.join(DATA_DIR, 'chat_chunks_store.json');
const AUTH_NONCES_FILE = path.join(DATA_DIR, 'auth_nonces.json');

const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
const SUPABASE_SERVICE_ROLE_KEY = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();

function loadOrCreateServerHmacSecret()
{
    const envSecret = (process.env.SESSION_HMAC_SECRET || '').trim();
    if (envSecret.length >= 32)
    {
        console.log('[Security] 環境変数 SESSION_HMAC_SECRET からHMACキーを設定しました');
        return envSecret;
    }
    if (process.env.RENDER)
    {
        console.warn('[Security Warning] 本番Render環境で SESSION_HMAC_SECRET が未設定です。揮発時リセットを防ぐため環境変数を設定してください');
    }
    try
    {
        if (!fs.existsSync(DATA_DIR)) { fs.mkdirSync(DATA_DIR, { recursive: true }); }
        if (fs.existsSync(SECRET_KEY_FILE))
        {
            const savedKey = fs.readFileSync(SECRET_KEY_FILE, 'utf8').trim();
            if (savedKey.length >= 32)
            {
                console.log('[Security] 保存済みキーファイルからHMACキーを復元しました');
                return savedKey;
            }
        }
        const generatedKey = crypto.randomBytes(32).toString('hex');
        fs.writeFileSync(SECRET_KEY_FILE, generatedKey, { mode: 0o600 });
        console.log('[Security] 新規ランダムHMAC署名キーを生成・保存しました');
        return generatedKey;
    }
    catch (err)
    {
        console.error('[Security Error] HMACキー保存失敗、メモリ内動的生成キーを使用:', err);
        return crypto.randomBytes(32).toString('hex');
    }
}

const SERVER_HMAC_SECRET = loadOrCreateServerHmacSecret();
const DERIVED_LEGACY_STATE_KEY = crypto.createHash('sha256').update(`STATE_AES_GCM:${SERVER_HMAC_SECRET}`).digest();
const EXPLICIT_STATE_SECRET = (process.env.STATE_ENC_SECRET || '').trim();
if (EXPLICIT_STATE_SECRET && EXPLICIT_STATE_SECRET.length >= 16)
{
    console.log('[Security] 環境変数 STATE_ENC_SECRET から状態暗号化キーを分離設定しました');
}
else if (process.env.RENDER)
{
    console.warn('[Security Warning] 本番Render環境で STATE_ENC_SECRET が未設定（または16文字未満）のため、HMACキー派生鍵にフォールバックしています。独立した高エントロピー鍵の設定を推奨します');
}
const STATE_ENC_KEY = (EXPLICIT_STATE_SECRET && EXPLICIT_STATE_SECRET.length >= 16)
    ? crypto.createHash('sha256').update(`STATE_ENC_V2:${EXPLICIT_STATE_SECRET}`).digest()
    : DERIVED_LEGACY_STATE_KEY;

const PREV_HMAC_SECRET = (() =>
{
    const prev = (process.env.SESSION_HMAC_SECRET_PREV || '').trim();
    if (prev.length >= 32 && prev !== SERVER_HMAC_SECRET)
    {
        console.log('[Security] デュアルキー移行モード有効: SESSION_HMAC_SECRET_PREV をフォールバック検証に使用します');
        return prev;
    }
    return '';
})();

const FALLBACK_STATE_ENC_KEYS = [];
if (EXPLICIT_STATE_SECRET && EXPLICIT_STATE_SECRET.length >= 16)
{
    FALLBACK_STATE_ENC_KEYS.push(DERIVED_LEGACY_STATE_KEY);
}
if (PREV_HMAC_SECRET)
{
    FALLBACK_STATE_ENC_KEYS.push(crypto.createHash('sha256').update(`STATE_AES_GCM:${PREV_HMAC_SECRET}`).digest());
}

// 各種インメモリストア
const fcmTokenStore = new Map();
const ipConnectionTracker = new Map();
const otpStore = new Map();
const activeSessions = new Map();
const revokedTokens = new Map();
const refreshedTokens = new Map();
const seenAuthNonces = new Map();
const seenCallInviteNonces = new Set();
const emailOtpCooldownTracker = new Map();
const chatSendRateLimitMap = new Map();
const offlineMessageQueue = new Map();
const offlineReadQueue = new Map();
const attachmentAclStore = new Map();
const profileStore = new Map();
const vaultSecretsStore = new Map();
const vaultDataStore = new Map();
const chatChunkFallbackStore = new Map();
const phoneStore = new Map();
const recentChatPacketIds = new Map();
const rooms = new Map();
const users = new Map();
const wsIpConnectionCount = new Map();

const logoutHooks = [];
let remoteLoadPromise = null;
let remoteLoadDone = false;

function registerLogoutHook(fn)
{
    if (typeof fn === 'function') { logoutHooks.push(fn); }
}

function runLogoutHooks(sessionInfo)
{
    for (const fn of logoutHooks)
    {
        try { Promise.resolve(fn(sessionInfo)).catch(() => {}); } catch (e) {}
    }
}

function maskEmail(addr)
{
    if (!addr || !addr.includes('@')) { return addr || ''; }
    const parts = addr.split('@');
    const name = parts[0];
    const visible = name.length > 3 ? name.slice(0, 3) : name.slice(0, 1);
    return `${visible}***@${parts[1]}`;
}

function sha256(text)
{
    return crypto.createHash('sha256').update(String(text || '').toLowerCase().trim()).digest('hex');
}

function sha256Raw(text)
{
    return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

function enforceMapSizeCap(map, maxEntries = 5000)
{
    while (map.size > maxEntries)
    {
        const oldestKey = map.keys().next().value;
        if (oldestKey === undefined) { break; }
        map.delete(oldestKey);
    }
}

// 永続化オブジェクト用AES-256-GCM暗号化・復号ヘルパー
function encryptStatePayload(obj)
{
    try
    {
        const plain = JSON.stringify(obj);
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', STATE_ENC_KEY, iv);
        const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
        const tag = cipher.getAuthTag();
        return `ENC_STATE_V1:${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
    }
    catch (e)
    {
        console.error('[Encrypted Store] 暗号化エラー:', e.message);
        return '';
    }
}

function decryptStatePayloadWithKey(raw, keyBuf)
{
    const parts = raw.split(':');
    if (parts.length !== 4) { return null; }
    const iv = Buffer.from(parts[1], 'hex');
    const tag = Buffer.from(parts[2], 'hex');
    const enc = Buffer.from(parts[3], 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
    decipher.setAuthTag(tag);
    const decStr = Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
    return JSON.parse(decStr);
}

function decryptStatePayloadDetailed(rawText)
{
    const raw = (rawText || '').trim();
    if (!raw) { return { data: null, usedPrevKey: false }; }
    if (raw.startsWith('ENC_STATE_V1:'))
    {
        try
        {
            return { data: decryptStatePayloadWithKey(raw, STATE_ENC_KEY), usedPrevKey: false };
        }
        catch (primaryErr)
        {
            for (const fbKey of FALLBACK_STATE_ENC_KEYS)
            {
                try { return { data: decryptStatePayloadWithKey(raw, fbKey), usedPrevKey: true }; }
                catch (prevErr) {}
            }
            console.warn('[Encrypted Store] 復号エラー:', primaryErr.message);
            return { data: null, usedPrevKey: false };
        }
    }
    // VULN-32是正: 非暗号化(平文JSON)ストアへのダウングレード読込を既定禁止(Fail-Closed)
    if (process.env.ALLOW_PLAINTEXT_STATE !== 'true')
    {
        console.warn('[Encrypted Store] 未暗号化(非ENC_STATE_V1)ペイロードの読み込みを拒否しました');
        return { data: null, usedPrevKey: false };
    }
    try
    {
        return { data: JSON.parse(raw), usedPrevKey: false };
    }
    catch (e)
    {
        console.warn('[Encrypted Store] JSONパースエラー:', e.message);
        return { data: null, usedPrevKey: false };
    }
}

function writeEncryptedJsonFileSync(filePath, obj)
{
    try
    {
        const dir = path.dirname(filePath);
        if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
        const payload = encryptStatePayload(obj);
        if (!payload) { return ''; }
        fs.writeFileSync(filePath, payload, { encoding: 'utf8', mode: 0o600 });
        return payload;
    }
    catch (e)
    {
        console.error(`[Encrypted Store] 保存エラー (${path.basename(filePath)}):`, e.message);
        return '';
    }
}

const asyncFileWriteQueues = new Map();
let asyncTmpWriteSeq = 0;

function writeEncryptedJsonFileAsync(filePath, obj)
{
    const prev = asyncFileWriteQueues.get(filePath) || Promise.resolve();
    const run = async () =>
    {
        const seq = ++asyncTmpWriteSeq;
        const tmpPath = `${filePath}.${process.pid}.${seq}.tmp`;
        try
        {
            const dir = path.dirname(filePath);
            await fs.promises.mkdir(dir, { recursive: true });
            const payload = encryptStatePayload(obj);
            if (!payload) { return ''; }
            await fs.promises.writeFile(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
            await fs.promises.rename(tmpPath, filePath);
            return payload;
        }
        catch (e)
        {
            try { await fs.promises.unlink(tmpPath); } catch (_) {}
            console.error(`[Encrypted Store Async] 保存エラー (${path.basename(filePath)}):`, e.message);
            return '';
        }
    };
    const next = prev.then(run, run);
    const tail = next.then(() => {}, () => {});
    asyncFileWriteQueues.set(filePath, tail);
    tail.finally(() =>
    {
        if (asyncFileWriteQueues.get(filePath) === tail)
        {
            asyncFileWriteQueues.delete(filePath);
        }
    });
    return next;
}

function readEncryptedJsonFile(filePath, legacyPath = null)
{
    if (fs.existsSync(filePath))
    {
        return decryptStatePayloadDetailed(fs.readFileSync(filePath, 'utf8')).data;
    }
    if (legacyPath && legacyPath !== filePath && fs.existsSync(legacyPath))
    {
        return decryptStatePayloadDetailed(fs.readFileSync(legacyPath, 'utf8')).data;
    }
    return null;
}

// Supabaseサービスロール永続化ヘルパー
function isSupabaseServiceReady()
{
    return Boolean(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY);
}

async function supabaseServiceUpsert(recordId, tagNickname, payloadStr)
{
    if (!isSupabaseServiceReady() || !recordId || !payloadStr) { return false; }
    try
    {
        const resp = await fetch(`${SUPABASE_URL}/rest/v1/users`, {
            method: 'POST',
            headers: {
                'apikey': SUPABASE_SERVICE_ROLE_KEY,
                'Authorization': `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`,
                'Content-Type': 'application/json',
                'Prefer': 'resolution=merge-duplicates'
            },
            body: JSON.stringify({ id: recordId, nickname: tagNickname, photoUrl: payloadStr }),
            signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(10000) : undefined
        });
        if (!resp.ok)
        {
            console.warn(`[Supabase Mirror] HTTP保存失敗 ${resp.status} (${recordId})`);
        }
        return resp.ok;
    }
    catch (e)
    {
        console.warn(`[Supabase Mirror] 保存スキップ (${recordId}):`, e.message);
        return false;
    }
}

async function supabaseServiceSelectWithStatus(recordId)
{
    if (!isSupabaseServiceReady() || !recordId) { return { ok: false, value: null }; }
    try
    {
        const url = `${SUPABASE_URL}/rest/v1/users?id=eq.${encodeURIComponent(recordId)}&select=photoUrl`;
        const resp = await fetch(url, {
            method: 'GET',
            headers: {
                'apikey': SUPABASE_SERVICE_ROLE_KEY,
                'Authorization': `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`
            },
            signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(10000) : undefined
        });
        if (!resp.ok)
        {
            console.warn(`[Supabase Mirror] 取得HTTPエラー ${resp.status} (${recordId})`);
            return { ok: false, value: null };
        }
        const arr = await resp.json();
        if (!Array.isArray(arr) || arr.length === 0) { return { ok: true, value: null }; }
        const val = arr[0] && typeof arr[0].photoUrl === 'string' ? arr[0].photoUrl : '';
        return { ok: true, value: val || null };
    }
    catch (e)
    {
        console.warn(`[Supabase Mirror] 取得スキップ (${recordId}):`, e.message);
        return { ok: false, value: null };
    }
}

async function supabaseServiceSelect(recordId)
{
    const res = await supabaseServiceSelectWithStatus(recordId);
    return res.value;
}

async function supabaseServiceScrub(recordId, safePlaceholder = '')
{
    if (!isSupabaseServiceReady() || !recordId) { return false; }
    try
    {
        if (!safePlaceholder)
        {
            const delUrl = `${SUPABASE_URL}/rest/v1/users?id=eq.${encodeURIComponent(recordId)}`;
            const resp = await fetch(delUrl, {
                method: 'DELETE',
                headers: {
                    'apikey': SUPABASE_SERVICE_ROLE_KEY,
                    'Authorization': `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`
                },
                signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(10000) : undefined
            });
            return resp.ok;
        }
        return await supabaseServiceUpsert(recordId, 'migrated_v4', safePlaceholder);
    }
    catch (e)
    {
        console.warn(`[Supabase Mirror] 消去スキップ (${recordId}):`, e.message);
        return false;
    }
}

// 汎用非同期デバウンス暗号化Mapストア管理基盤 (イベントループ非ブロック化 + SIGTERM同期フラッシュ両対応)
const managedStores = [];

function createEncryptedMapStore({
    label,
    map,
    filePath,
    legacyPath = null,
    debounceMs = 250,
    skipLoadWhen = null,
    skipSaveWhen = null,
    filterSaveEntry = null,
    acceptLoadEntry = null,
    supabaseMirror = null
})
{
    let timer = null;
    const pendingMirrors = new Set();
    let mirrorChain = Promise.resolve();

    const buildPlainObject = () =>
    {
        const obj = {};
        const now = Date.now();
        for (const [k, v] of map.entries())
        {
            if (!filterSaveEntry || filterSaveEntry(k, v, now))
            {
                obj[k] = v;
            }
        }
        return obj;
    };

    const mirrorToSupabaseIfReady = (encPayload) =>
    {
        if (!supabaseMirror || !encPayload || !isSupabaseServiceReady() || !remoteLoadDone)
        {
            return null;
        }
        const p = mirrorChain.then(() =>
            supabaseServiceUpsert(supabaseMirror.recordId, supabaseMirror.tag, encPayload)
        ).catch((e) =>
        {
            console.warn(`[${label}] Supabaseミラー送信失敗:`, e && e.message ? e.message : e);
        }).finally(() =>
        {
            pendingMirrors.delete(p);
        });
        mirrorChain = p;
        pendingMirrors.add(p);
        return p;
    };

    const save = () =>
    {
        if (skipSaveWhen && skipSaveWhen(map)) { return; }
        if (timer) { clearTimeout(timer); }
        timer = setTimeout(async () =>
        {
            timer = null;
            const obj = buildPlainObject();
            const encPayload = await writeEncryptedJsonFileAsync(filePath, obj);
            mirrorToSupabaseIfReady(encPayload);
        }, debounceMs);
    };

    const flushSync = () =>
    {
        if (timer)
        {
            clearTimeout(timer);
            timer = null;
        }
        if (skipSaveWhen && skipSaveWhen(map)) { return null; }
        const obj = buildPlainObject();
        const encPayload = writeEncryptedJsonFileSync(filePath, obj);
        return mirrorToSupabaseIfReady(encPayload);
    };

    const awaitPendingMirrors = async () =>
    {
        if (pendingMirrors.size === 0) { return; }
        await Promise.allSettled(Array.from(pendingMirrors));
    };

    const flushAndMirrorAsync = async () =>
    {
        if (timer)
        {
            clearTimeout(timer);
            timer = null;
        }
        if (!skipSaveWhen || !skipSaveWhen(map))
        {
            const obj = buildPlainObject();
            const encPayload = await writeEncryptedJsonFileAsync(filePath, obj);
            mirrorToSupabaseIfReady(encPayload);
        }
        await awaitPendingMirrors();
    };

    const load = () =>
    {
        if (skipLoadWhen && skipLoadWhen()) { return; }
        try
        {
            const obj = readEncryptedJsonFile(filePath, legacyPath);
            if (!obj || typeof obj !== 'object') { return; }
            const now = Date.now();
            for (const [k, v] of Object.entries(obj))
            {
                if (!acceptLoadEntry || acceptLoadEntry(k, v, now))
                {
                    map.set(k, acceptLoadEntry && acceptLoadEntry.transform ? acceptLoadEntry.transform(v) : v);
                }
            }
            if (map.size > 0)
            {
                console.log(`[${label}] ${map.size} 件のエントリを復元完了`);
            }
        }
        catch (e)
        {
            console.error(`[${label}] 復元エラー:`, e.message);
        }
    };

    const handle = { save, flushSync, load, awaitPendingMirrors, flushAndMirrorAsync };
    managedStores.push(handle);
    return handle;
}

// 猶予期間付き失効エントリ(数値 or { after, until })の正規化共通ヘルパー
function normalizeRevokedEntry(val)
{
    if (typeof val === 'number' && Number.isFinite(val) && val > 0)
    {
        return val;
    }
    if (val && typeof val === 'object')
    {
        const after = Number(val.after);
        const until = Number(val.until);
        if (Number.isFinite(after) && Number.isFinite(until) && until > 0)
        {
            return { after, until };
        }
    }
    return null;
}

function getRevokedEntryBounds(val)
{
    if (typeof val === 'number' && Number.isFinite(val))
    {
        return { after: 0, until: val };
    }
    if (val && typeof val === 'object')
    {
        return { after: Number(val.after) || 0, until: Number(val.until) || 0 };
    }
    return { after: 0, until: 0 };
}

// 11種の永続ストア宣言
const revokedTokensPersistence = createEncryptedMapStore({
    label: 'Revoked Token Store',
    map: revokedTokens,
    filePath: REVOKED_TOKENS_FILE,
    filterSaveEntry: (k, entry, now) => getRevokedEntryBounds(entry).until > now,
    acceptLoadEntry: Object.assign(
        (k, entry, now) => getRevokedEntryBounds(entry).until > now,
        { transform: v => normalizeRevokedEntry(v) || 0 }
    ),
    supabaseMirror: { recordId: 'cp_srv_revoked_tokens_v1', tag: 'srv_revoked' }
});

const sessionsPersistence = createEncryptedMapStore({
    label: 'Session Store',
    map: activeSessions,
    filePath: SESSIONS_FILE,
    legacyPath: LEGACY_SESSIONS_FILE,
    acceptLoadEntry: (k, v, now) => Boolean(v && v.expiresAt > now && !isTokenRevoked(k, v.jti))
});

const offlineQueuePersistence = createEncryptedMapStore({
    label: 'Offline Queue',
    map: offlineMessageQueue,
    filePath: QUEUE_FILE_PATH,
    debounceMs: 200,
    filterSaveEntry: (k, messages) => Array.isArray(messages) && messages.length > 0,
    acceptLoadEntry: (k, messages) => Array.isArray(messages) && messages.length > 0
});

const fcmTokensPersistence = createEncryptedMapStore({
    label: 'FCM Store',
    map: fcmTokenStore,
    filePath: FCM_TOKENS_FILE,
    legacyPath: LEGACY_FCM_TOKENS_FILE
});

const OFFLINE_READ_TTL_MS = 14 * 24 * 60 * 60 * 1000;
const OFFLINE_READ_DELIVERED_GRACE_MS = 60 * 1000;

const offlineReadsPersistence = createEncryptedMapStore({
    label: 'Offline Read Store',
    map: offlineReadQueue,
    filePath: OFFLINE_READS_FILE,
    legacyPath: LEGACY_OFFLINE_READS_FILE,
    filterSaveEntry: (k, list, now) => Array.isArray(list) && list.some(r => r && (now - (r.timestamp || 0)) < OFFLINE_READ_TTL_MS),
    acceptLoadEntry: Object.assign(
        (k, list, now) => Array.isArray(list) && list.some(r => r && (now - (r.timestamp || 0)) < OFFLINE_READ_TTL_MS),
        {
            transform: (list) => Array.isArray(list) ? list.filter(r => r && Array.isArray(r.messageIds) && r.messageIds.length > 0) : []
        }
    ),
    supabaseMirror: { recordId: 'cp_srv_offline_reads_v1', tag: 'srv_reads' }
});

const attachmentAclsPersistence = createEncryptedMapStore({
    label: 'Attachment ACL Store',
    map: attachmentAclStore,
    filePath: ATTACHMENT_ACLS_FILE,
    acceptLoadEntry: (k, v) => Boolean(v && v.uploaderUid)
});

const profilesPersistence = createEncryptedMapStore({
    label: 'Profile Store',
    map: profileStore,
    filePath: PROFILES_FILE,
    supabaseMirror: { recordId: 'cp_srv_profiles_v1', tag: 'srv_prof' }
});

const authNoncesPersistence = createEncryptedMapStore({
    label: 'Auth Nonces Store',
    map: seenAuthNonces,
    filePath: AUTH_NONCES_FILE,
    filterSaveEntry: (k, exp, now) => Number.isFinite(exp) && exp > now,
    acceptLoadEntry: (k, exp, now) => Number.isFinite(exp) && exp > now,
    supabaseMirror: { recordId: 'cp_srv_auth_nonces_v1', tag: 'srv_nonces' }
});

const phoneStorePersistence = createEncryptedMapStore({
    label: 'Phone Store',
    map: phoneStore,
    filePath: PHONE_STORE_FILE,
    supabaseMirror: { recordId: 'cp_srv_phone_store_v1', tag: 'srv_phone' }
});

const vaultSecretsPersistence = createEncryptedMapStore({
    label: 'Vault Secrets',
    map: vaultSecretsStore,
    filePath: VAULT_SECRETS_FILE,
    supabaseMirror: { recordId: 'cp_srv_vault_secrets_v1', tag: 'srv_vsec' }
});

const vaultDataPersistence = createEncryptedMapStore({
    label: 'Vault Data Store',
    map: vaultDataStore,
    filePath: VAULT_STORE_FILE
});

const chatChunksPersistence = createEncryptedMapStore({
    label: 'Chat Chunks Fallback',
    map: chatChunkFallbackStore,
    filePath: CHAT_CHUNKS_FILE,
    skipLoadWhen: () => isSupabaseServiceReady(),
    skipSaveWhen: (m) => m.size === 0
});

// 公開保存・読込APIラッパー
const saveRevokedTokens = () => revokedTokensPersistence.save();
const saveSessions = () => sessionsPersistence.save();
const saveOfflineQueue = () => offlineQueuePersistence.save();
const saveFcmTokens = () => fcmTokensPersistence.save();
const saveOfflineReads = () => offlineReadsPersistence.save();
const saveAttachmentAcls = () => attachmentAclsPersistence.save();
const saveProfiles = () => profilesPersistence.save();
const loadProfiles = () => profilesPersistence.load();
const saveAuthNonces = () => authNoncesPersistence.save();
const savePhoneStore = () => phoneStorePersistence.save();
const loadPhoneStore = () => phoneStorePersistence.load();
const saveVaultSecrets = () => vaultSecretsPersistence.save();
const saveVaultDataStore = () => vaultDataPersistence.save();
const saveChatChunkFallbackStore = () => chatChunksPersistence.save();

// Render起動直後・揮発後のSupabase永続ストア復元 (通信失敗時は完了固定せず次回再試行)
function isRemoteStoresLoaded()
{
    return remoteLoadDone || !isSupabaseServiceReady();
}

async function ensureRemoteStoresLoaded()
{
    if (remoteLoadDone || !isSupabaseServiceReady()) { return true; }
    if (remoteLoadPromise) { return await remoteLoadPromise; }

    remoteLoadPromise = (async () =>
    {
        let allSucceeded = false;
        try
        {
            const [phoneRes, secretsRes, revokedRes, readsRes, profilesRes, noncesRes] = await Promise.all([
                supabaseServiceSelectWithStatus('cp_srv_phone_store_v1'),
                supabaseServiceSelectWithStatus('cp_srv_vault_secrets_v1'),
                supabaseServiceSelectWithStatus('cp_srv_revoked_tokens_v1'),
                supabaseServiceSelectWithStatus('cp_srv_offline_reads_v1'),
                supabaseServiceSelectWithStatus('cp_srv_profiles_v1'),
                supabaseServiceSelectWithStatus('cp_srv_auth_nonces_v1')
            ]);

            if (!phoneRes.ok || !secretsRes.ok || !revokedRes.ok)
            {
                console.warn('[Remote Store Sync] Supabase一時障害により復元未完了（空上書き防止のため次回再試行します）');
                return false;
            }

            const mergeRemoteEntries = (rawVal, targetMap, acceptFn, syncSaveFn, label) =>
            {
                if (!rawVal) { return false; }
                const decInfo = decryptStatePayloadDetailed(rawVal);
                if (!decInfo.data || typeof decInfo.data !== 'object') { return false; }
                let count = 0;
                for (const [k, v] of Object.entries(decInfo.data))
                {
                    if (!targetMap.has(k) && acceptFn(k, v))
                    {
                        const val = label === '失効トークン' ? (normalizeRevokedEntry(v) || 0) : v;
                        targetMap.set(k, val);
                        count++;
                    }
                }
                if (count > 0)
                {
                    if (syncSaveFn) { syncSaveFn(); }
                    console.log(`[Remote Store Sync] Supabaseから ${count} 件の${label}を復元しました`);
                }
                return decInfo.usedPrevKey;
            };

            const now = Date.now();
            const resavePhone = mergeRemoteEntries(phoneRes.value, phoneStore, (k, v) => Boolean(v), () => phoneStorePersistence.flushSync(), '端末登録');
            const resaveSecrets = mergeRemoteEntries(secretsRes.value, vaultSecretsStore, (k, v) => Boolean(v), () => vaultSecretsPersistence.flushSync(), 'Vaultシークレット');
            const resaveRevoked = mergeRemoteEntries(revokedRes.value, revokedTokens, (k, v) => getRevokedEntryBounds(v).until > now, null, '失効トークン');
            const resaveReads = readsRes.ok ? mergeRemoteEntries(
                readsRes.value,
                offlineReadQueue,
                (k, v) => Array.isArray(v) && v.some(r => r && (now - (r.timestamp || 0)) < OFFLINE_READ_TTL_MS),
                () => offlineReadsPersistence.flushSync(),
                '未配信既読'
            ) : false;
            const resaveProfiles = profilesRes.ok ? mergeRemoteEntries(
                profilesRes.value,
                profileStore,
                (k, v) => Boolean(v && typeof v === 'object' && v.userId),
                () => profilesPersistence.flushSync(),
                'プロフィール'
            ) : false;
            const resaveNonces = noncesRes.ok ? mergeRemoteEntries(
                noncesRes.value,
                seenAuthNonces,
                (k, exp) => Number.isFinite(exp) && exp > now,
                () => authNoncesPersistence.flushSync(),
                '認証Nonce'
            ) : false;

            allSucceeded = true;
            remoteLoadDone = true;

            if (resavePhone) { savePhoneStore(); }
            if (resaveSecrets) { saveVaultSecrets(); }
            if (resaveRevoked) { saveRevokedTokens(); }
            if (resaveReads) { saveOfflineReads(); }
            if (resaveProfiles) { saveProfiles(); }
            if (resaveNonces) { saveAuthNonces(); }
            return true;
        }
        catch (e)
        {
            console.warn('[Remote Store Sync] 復元警告:', e.message);
            return false;
        }
        finally
        {
            if (allSucceeded) { remoteLoadDone = true; }
            remoteLoadPromise = null;
        }
    })();

    return await remoteLoadPromise;
}

// 認証系API共通: Supabase有効時のリモート復元未完了は503でFail-Closed遮断 (VULN-17是正)
async function requireRemoteAuthStoresReady(res)
{
    const loaded = await ensureRemoteStoresLoaded();
    if (isSupabaseServiceReady() && !loaded)
    {
        sendJson(res, 503, { success: false, error: '認証ストアを一時復元中のため、少し待ってから再試行してください' });
        return false;
    }
    return true;
}

// ECDSA-SHA256 署名検証の共通ヘルパー
function verifyEcdsaSignature(rawPubKey, candidateMessages, signatureB64)
{
    try
    {
        const cleanPub = String(rawPubKey || '').trim().replace(/\s+/g, '');
        const cleanSig = String(signatureB64 || '').trim();
        if (!cleanPub || !cleanSig || cleanPub.length > 512 || cleanSig.length > 512) { return false; }
        if (!/^[A-Za-z0-9+/=]+$/.test(cleanPub) || !/^[A-Za-z0-9+/=]+$/.test(cleanSig)) { return false; }
        const keyObj = crypto.createPublicKey({
            key: Buffer.from(cleanPub, 'base64'),
            format: 'der',
            type: 'spki'
        });
        const curve = keyObj.asymmetricKeyDetails && keyObj.asymmetricKeyDetails.namedCurve;
        if (keyObj.asymmetricKeyType !== 'ec' || (curve !== 'prime256v1' && curve !== 'secp256r1'))
        {
            return false;
        }
        const sigBuf = Buffer.from(cleanSig, 'base64');
        if (sigBuf.length === 0 || sigBuf.length > 160) { return false; }
        const list = Array.isArray(candidateMessages) ? candidateMessages : [candidateMessages];
        return list.some(msg =>
        {
            const verifier = crypto.createVerify('SHA256');
            verifier.update(msg);
            return verifier.verify(keyObj, sigBuf);
        });
    }
    catch (e)
    {
        return false;
    }
}

const NONCE_FORMAT_REGEX = /^[A-Za-z0-9_-]{16,64}$/;
const AUTH_NONCE_TTL_MS = 130000;

function isFreshAuthTimestamp(timestamp)
{
    if (!Number.isFinite(timestamp) || timestamp <= 0) { return false; }
    const diff = Date.now() - timestamp;
    return diff >= -15000 && diff <= 60000;
}

function recordAuthNonce(nonce)
{
    if (!nonce) { return; }
    if (seenAuthNonces.size >= 10000)
    {
        const first = seenAuthNonces.keys().next().value;
        if (first !== undefined) { seenAuthNonces.delete(first); }
    }
    const expAt = Date.now() + AUTH_NONCE_TTL_MS;
    seenAuthNonces.set(nonce, expAt);
    saveAuthNonces();
    const timer = setTimeout(() => { seenAuthNonces.delete(nonce); }, AUTH_NONCE_TTL_MS);
    if (typeof timer.unref === 'function') { timer.unref(); }
}

function isVaultV5Cipher(payload)
{
    return typeof payload === 'string' && (payload.startsWith('ENC_BK_V5:') || payload.startsWith('ENC_BK_V5Z:'));
}

async function isAccountVaultV5Active(email)
{
    const cleanEmail = (email || '').trim().toLowerCase();
    if (!cleanEmail) { return false; }
    if (isVaultV5Purged(cleanEmail)) { return true; }
    const accId = `cp_v4_acc_${sha256(`CELLPHONE_ACC_RECORD_V1:${cleanEmail}`).slice(0, 40)}`;
    const localPayload = vaultDataStore.get(accId)?.payload || '';
    if (isVaultV5Cipher(localPayload)) { return true; }
    if (isSupabaseServiceReady())
    {
        const remotePayload = await supabaseServiceSelect(accId);
        return isVaultV5Cipher(remotePayload);
    }
    return false;
}

function isVaultV5Purged(email)
{
    const emailHash = sha256(email);
    const existing = vaultSecretsStore.get(emailHash);
    return Boolean(existing && existing.v5Purged === true);
}

async function getOrCreateVaultSecretB64(email)
{
    const loaded = await ensureRemoteStoresLoaded();
    const emailHash = sha256(email);
    const existing = vaultSecretsStore.get(emailHash);
    if (existing && existing.v5Purged === true)
    {
        throw new Error('V5移行済みアカウントのためサーバー側V4ラップ鍵は恒久削除されています');
    }
    if (existing && typeof existing.secretB64 === 'string' && existing.secretB64.length >= 32)
    {
        return existing.secretB64;
    }
    if (isSupabaseServiceReady() && !loaded)
    {
        throw new Error('Supabaseストア復元が一時失敗中のため新規Vault鍵発行を中断しました');
    }
    const newSecret = crypto.randomBytes(32).toString('base64');
    enforceMapSizeCap(vaultSecretsStore, 5000);
    vaultSecretsStore.set(emailHash, { secretB64: newSecret, createdAt: Date.now() });
    saveVaultSecrets();
    return newSecret;
}

// VULN-03 & VULN-22是正: ゼロ知識Vault V5移行完了後のサーバー保持V4ラップ秘密鍵完全削除と不可逆Tombstone記録
async function purgeVaultSecret(email)
{
    const loaded = await ensureRemoteStoresLoaded();
    if (isSupabaseServiceReady() && !loaded)
    {
        throw new Error('Supabaseストア復元待機中のため秘密鍵削除を中断しました');
    }
    const emailHash = sha256(email);
    vaultSecretsStore.set(emailHash, { v5Purged: true, purgedAt: Date.now() });
    saveVaultSecrets();
    await vaultSecretsPersistence.flushAndMirrorAsync();
    if (isSupabaseServiceReady())
    {
        await supabaseServiceScrub(`cp_srv_sec_${emailHash}`, '');
    }
    return true;
}

// セッショントークン検証・発行・失効管理
function extractTokenJti(token)
{
    if (!token || typeof token !== 'string' || !token.startsWith('st1.')) { return ''; }
    try
    {
        const parts = token.split('.');
        if (parts.length !== 3) { return ''; }
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        return payload && typeof payload.jti === 'string' ? payload.jti : '';
    }
    catch (e)
    {
        return '';
    }
}

function disconnectRevokedWebSockets(revokedToken, revokedJti = '')
{
    const targetHash = sha256(revokedToken);
    const matchesSocket = (wsToken, wsJti) =>
    {
        if (!wsToken) { return false; }
        if (sha256(wsToken) === targetHash) { return true; }
        return Boolean(revokedJti && wsJti && wsJti === revokedJti);
    };
    const closeSocket = (ws) =>
    {
        if (!ws || ws.readyState !== 1) { return; }
        try { ws.send(JSON.stringify({ type: 'auth_error', message: 'セッションが失効しました。再ログインしてください' })); } catch (e) {}
        try { ws.close(4001, 'Session revoked'); } catch (e) {}
    };

    for (const [uid, entry] of users.entries())
    {
        if (entry && matchesSocket(entry.token, entry.ws?.sessionJti))
        {
            users.delete(uid);
            closeSocket(entry.ws);
        }
    }
    for (const room of rooms.values())
    {
        for (const client of Array.from(room))
        {
            if (client?.ws && matchesSocket(client.ws.sessionToken, client.ws.sessionJti))
            {
                room.delete(client);
                closeSocket(client.ws);
            }
        }
    }
}

function verifyStatelessSignature(payloadB64, sig)
{
    if (!payloadB64 || !sig || typeof sig !== 'string') { return false; }
    const expectedPrimary = crypto.createHmac('sha256', SERVER_HMAC_SECRET).update(payloadB64).digest('hex');
    if (sig.length === expectedPrimary.length && crypto.timingSafeEqual(Buffer.from(sig, 'utf8'), Buffer.from(expectedPrimary, 'utf8')))
    {
        return true;
    }
    if (PREV_HMAC_SECRET)
    {
        const expectedPrev = crypto.createHmac('sha256', PREV_HMAC_SECRET).update(payloadB64).digest('hex');
        if (sig.length === expectedPrev.length && crypto.timingSafeEqual(Buffer.from(sig, 'utf8'), Buffer.from(expectedPrev, 'utf8')))
        {
            return true;
        }
    }
    return false;
}

function markTokenRefreshed(token, graceMs = 5 * 60 * 1000)
{
    if (!token || typeof token !== 'string') { return; }
    enforceMapSizeCap(refreshedTokens, 10000);
    refreshedTokens.set(sha256(token), Date.now() + Math.max(graceMs, 60000));
}

function isTokenAlreadyRefreshed(token)
{
    if (!token || typeof token !== 'string') { return false; }
    const now = Date.now();
    const tokenHash = sha256(token);
    const exp = refreshedTokens.get(tokenHash);
    if (exp && exp > now) { return true; }
    // 再起動後も5分猶予中・更新済みトークンの再回転を遮断 (VULN-18是正)
    const revEntry = revokedTokens.get(tokenHash);
    return Boolean(revEntry && getRevokedEntryBounds(revEntry).until > now);
}

function isRevokedEntryActive(entry, now)
{
    const bounds = getRevokedEntryBounds(entry);
    return bounds.until > now && now >= bounds.after;
}

function isTokenRevoked(token, jti = '')
{
    if (!token || typeof token !== 'string') { return true; }
    const now = Date.now();
    if (isRevokedEntryActive(revokedTokens.get(sha256(token)), now)) { return true; }
    if (jti && isRevokedEntryActive(revokedTokens.get(`jti:${jti}`), now)) { return true; }
    return false;
}

function pruneAndSaveRevokedTokens(nowTime)
{
    for (const [k, entry] of revokedTokens.entries())
    {
        if (getRevokedEntryBounds(entry).until < nowTime) { revokedTokens.delete(k); }
    }
    enforceMapSizeCap(revokedTokens, 20000);
    saveRevokedTokens();
    saveSessions();
}

function extractVerifiedSt1Payload(token)
{
    if (!token || typeof token !== 'string' || !token.startsWith('st1.')) { return null; }
    try
    {
        const parts = token.split('.');
        if (parts.length !== 3 || !verifyStatelessSignature(parts[1], parts[2])) { return null; }
        return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    }
    catch (e)
    {
        return null;
    }
}

function revokeSessionToken(token, graceMs = 0)
{
    if (!token || typeof token !== 'string') { return; }
    const nowTime = Date.now();
    const maxAllowedExp = nowTime + SESSION_DURATION_MS;
    const tokenHash = sha256(token);
    const payload = extractVerifiedSt1Payload(token);
    const revokedJti = (payload && typeof payload.jti === 'string' && payload.jti) ? payload.jti : '';
    const rawExp = payload ? Number(payload.exp) || maxAllowedExp : maxAllowedExp;
    const jtiExp = Math.min(Math.max(rawExp, nowTime + 60000), maxAllowedExp);

    if (graceMs > 0)
    {
        const graceExp = nowTime + graceMs;
        const s = activeSessions.get(token);
        if (s && s.expiresAt > graceExp) { s.expiresAt = graceExp; }
        const existingHash = revokedTokens.get(tokenHash);
        if (typeof existingHash !== 'number' || existingHash <= nowTime)
        {
            revokedTokens.set(tokenHash, { after: graceExp, until: maxAllowedExp });
        }
        if (revokedJti)
        {
            const existingJti = revokedTokens.get(`jti:${revokedJti}`);
            if (typeof existingJti !== 'number' || existingJti <= nowTime)
            {
                revokedTokens.set(`jti:${revokedJti}`, { after: graceExp, until: jtiExp });
            }
        }
        pruneAndSaveRevokedTokens(nowTime);
        const timer = setTimeout(() => { revokeSessionToken(token, 0); }, graceMs);
        if (typeof timer.unref === 'function') { timer.unref(); }
        return;
    }

    revokedTokens.set(tokenHash, maxAllowedExp);
    if (revokedJti)
    {
        revokedTokens.set(`jti:${revokedJti}`, jtiExp);
    }
    activeSessions.delete(token);
    disconnectRevokedWebSockets(token, revokedJti);
    pruneAndSaveRevokedTokens(nowTime);
}

function createStatelessSessionToken(email, deviceUid, expiresAt, originCreatedAt = 0)
{
    const cleanEmail = (email || '').trim().toLowerCase();
    const now = Date.now();
    const origIat = originCreatedAt > 0 && originCreatedAt <= now ? originCreatedAt : now;
    const payloadObj = {
        email: cleanEmail,
        emailHash: sha256(cleanEmail),
        uid: (deviceUid || '').trim(),
        jti: crypto.randomBytes(12).toString('hex'),
        iat: now,
        origIat: origIat,
        exp: expiresAt
    };
    const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', SERVER_HMAC_SECRET).update(payloadB64).digest('hex');
    return `st1.${payloadB64}.${sig}`;
}

function verifyAndRestoreStatelessToken(token)
{
    if (!token || typeof token !== 'string' || !token.startsWith('st1.')) { return null; }
    if (isTokenRevoked(token)) { return null; }
    const parts = token.split('.');
    if (parts.length !== 3 || !verifyStatelessSignature(parts[1], parts[2])) { return null; }

    try
    {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        const now = Date.now();
        if (!payload || !payload.uid || !payload.exp || payload.exp <= now) { return null; }
        if (isTokenRevoked(token, payload.jti || '')) { return null; }
        const createdAt = Number(payload.origIat) || Number(payload.iat) || now;
        if (now - createdAt > MAX_ABSOLUTE_SESSION_LIFETIME_MS) { return null; }

        const restored = {
            email: payload.email || '',
            emailHash: payload.emailHash || sha256(payload.email || ''),
            deviceUid: payload.uid,
            jti: payload.jti || '',
            createdAt: createdAt,
            expiresAt: payload.exp,
            lastExtendedAt: now
        };
        enforceMapSizeCap(activeSessions, 5000);
        activeSessions.set(token, restored);
        saveSessions();
        return restored;
    }
    catch (e)
    {
        return null;
    }
}

// トークンからアクティブセッションを取得（必要時にステートレストークン復元）
function resolveActiveSession(token)
{
    if (!token || typeof token !== 'string') { return null; }
    const existing = activeSessions.get(token);
    if (existing) { return existing; }
    return token.startsWith('st1.') ? verifyAndRestoreStatelessToken(token) : null;
}

function isValidSession(token, userId, slideExtension = true)
{
    if (!token || typeof token !== 'string') { return false; }
    if (isTokenRevoked(token))
    {
        activeSessions.delete(token);
        return false;
    }
    const session = resolveActiveSession(token);
    if (!session) { return false; }

    const now = Date.now();
    if (session.expiresAt <= now || isTokenRevoked(token, session.jti || ''))
    {
        activeSessions.delete(token);
        saveSessions();
        return false;
    }
    if (!isValidUidFormat(session.deviceUid))
    {
        console.warn('[Security Block] 不正なdeviceUidを含む無効セッションを遮断');
        return false;
    }
    if (userId !== undefined && (typeof userId !== 'string' || !userId || session.deviceUid !== userId))
    {
        console.warn(`[Security Block] 端末UID不一致または空UIDによるセッション遮断: 所持=${session.deviceUid}`);
        return false;
    }
    if (session.createdAt && (now - session.createdAt > MAX_ABSOLUTE_SESSION_LIFETIME_MS))
    {
        console.warn(`[Security Block] セッション絶対有効期限(30日)超過: uid=${session.deviceUid}`);
        activeSessions.delete(token);
        saveSessions();
        return false;
    }
    if (slideExtension && (now - (session.lastExtendedAt || 0) > 3600000))
    {
        session.expiresAt = now + SESSION_DURATION_MS;
        session.lastExtendedAt = now;
        saveSessions();
    }
    return true;
}

function extractBearerToken(req)
{
    const authHeader = req.headers['authorization'] || '';
    return authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
}

function resolveClientIp(req)
{
    const remoteIp = req && req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : 'unknown';
    const rawHops = process.env.TRUST_PROXY_HOPS !== undefined
        ? Number(process.env.TRUST_PROXY_HOPS)
        : (process.env.RENDER ? 1 : 0);
    const trustHops = Number.isInteger(rawHops) && rawHops > 0 ? rawHops : 0;
    if (trustHops <= 0) { return remoteIp; }

    const rawForwarded = req && req.headers ? req.headers['x-forwarded-for'] : '';
    const forwardedIps = rawForwarded ? String(rawForwarded).split(',').map(s => s.trim()).filter(Boolean) : [];
    if (forwardedIps.length === 0) { return remoteIp; }
    const idx = Math.max(0, forwardedIps.length - trustHops);
    return forwardedIps[idx] || remoteIp;
}

function isAllowedBotTargetUid(uid)
{
    if (process.env.ALLOW_BOT_PEER === 'false') { return false; }
    return typeof uid === 'string' && /^bot_[a-zA-Z0-9_]{3,30}$/.test(uid.trim());
}

function isKnownTargetUid(uid)
{
    if (!isValidUidFormat(uid)) { return false; }
    if (users.has(uid) || fcmTokenStore.has(uid) || profileStore.has(uid)) { return true; }
    for (const rec of phoneStore.values())
    {
        if (rec && rec.deviceUid === uid) { return true; }
    }
    for (const sess of activeSessions.values())
    {
        if (sess && sess.deviceUid === uid) { return true; }
    }
    return false;
}

function enqueueOfflineRead(fromUserId, targetUserId, messageIds)
{
    const cleanIds = Array.isArray(messageIds)
        ? messageIds.map(id => (typeof id === 'string' ? id.trim() : '')).filter(id => id.length > 0 && id.length <= 128).slice(0, 200)
        : [];
    const safeIds = Array.from(new Set(cleanIds));
    if (safeIds.length === 0) { return { queued: false, size: 0 }; }

    if (!offlineReadQueue.has(targetUserId))
    {
        enforceMapSizeCap(offlineReadQueue, 500);
        offlineReadQueue.set(targetUserId, []);
    }
    const rq = offlineReadQueue.get(targetUserId);
    const now = Date.now();

    // 同一送信元からの未配信バッチがあれば重複排除しつつ統合（WS+HTTP二重送信の膨張を防止）
    const existingBatch = rq.find(item => item && item.fromUserId === fromUserId && !item.deliveredAt);
    if (existingBatch && Array.isArray(existingBatch.messageIds))
    {
        const merged = new Set(existingBatch.messageIds);
        safeIds.forEach(id => merged.add(id));
        existingBatch.messageIds = Array.from(merged).slice(-500);
        existingBatch.timestamp = now;
        saveOfflineReads();
        return { queued: true, size: rq.length };
    }

    if (rq.length >= 300)
    {
        // 上限超過時は配信済みや最古エントリを押し出して最新の既読を優先保持
        const deliveredIdx = rq.findIndex(item => item && item.deliveredAt);
        rq.splice(deliveredIdx >= 0 ? deliveredIdx : 0, 1);
    }
    rq.push({
        fromUserId: fromUserId,
        targetUserId: targetUserId,
        messageIds: safeIds,
        timestamp: now
    });
    saveOfflineReads();
    return { queued: true, size: rq.length };
}

// WS再接続直後の即時破棄による欠落を防ぐため、60秒猶予付きで配信済みマークを付与
function markOfflineReadsDelivered(targetUserId)
{
    const rq = offlineReadQueue.get(targetUserId);
    if (!rq || rq.length === 0) { return; }
    const now = Date.now();
    for (const item of rq)
    {
        if (item && !item.deliveredAt)
        {
            item.deliveredAt = now;
        }
    }
    saveOfflineReads();
}

function buildChatDedupKey(fromUserId, targetUserId, data)
{
    if (!data || !data.messageId) { return ''; }
    const ivPart = typeof data.iv === 'string' && data.iv
        ? crypto.createHash('sha1').update(data.iv).digest('hex').slice(0, 12)
        : '';
    return ivPart ? `${fromUserId}:${targetUserId}:${data.messageId}:${ivPart}` : `${fromUserId}:${targetUserId}:${data.messageId}`;
}

function upsertOfflineChatPacket(targetUserId, packet, logPrefix = 'Chat Queue', onlyModifyExisting = false)
{
    const isBotTarget = typeof targetUserId === 'string' && targetUserId.startsWith('bot_');
    if (!offlineMessageQueue.has(targetUserId))
    {
        if (onlyModifyExisting) { return; }
        if (isBotTarget)
        {
            let botQueueCount = 0;
            for (const key of offlineMessageQueue.keys())
            {
                if (typeof key === 'string' && key.startsWith('bot_')) { botQueueCount++; }
            }
            if (botQueueCount >= 10)
            {
                console.warn(`[${logPrefix} Warning] Botキュー上限(10件)到達のため新規作成を遮断: target=${targetUserId}`);
                return;
            }
        }
        enforceMapSizeCap(offlineMessageQueue, 500);
        offlineMessageQueue.set(targetUserId, []);
    }
    const queue = offlineMessageQueue.get(targetUserId);
    let modifiedExisting = false;
    if (packet.subType === 'unsend' && packet.targetMessageId)
    {
        for (let i = queue.length - 1; i >= 0; i--)
        {
            if ((queue[i].messageId === packet.targetMessageId || queue[i].targetMessageId === packet.targetMessageId) && queue[i].fromUserId === packet.fromUserId)
            {
                queue.splice(i, 1);
                modifiedExisting = true;
            }
        }
    }
    else if (packet.subType === 'edit' && packet.targetMessageId)
    {
        for (let i = queue.length - 1; i >= 0; i--)
        {
            if (queue[i].subType === 'edit' && queue[i].targetMessageId === packet.targetMessageId && queue[i].fromUserId === packet.fromUserId)
            {
                queue.splice(i, 1);
                modifiedExisting = true;
            }
        }
    }

    if (onlyModifyExisting)
    {
        if (modifiedExisting)
        {
            if (queue.length === 0) { offlineMessageQueue.delete(targetUserId); }
            saveOfflineQueue();
        }
        return;
    }

    const existingIdx = packet.messageId
        ? queue.findIndex(m => m.messageId && m.messageId === packet.messageId && m.fromUserId === packet.fromUserId)
        : -1;
    if (existingIdx >= 0)
    {
        if (queue[existingIdx].iv !== packet.iv || queue[existingIdx].cipher !== packet.cipher)
        {
            queue[existingIdx] = packet;
            saveOfflineQueue();
        }
        return;
    }
    const perTargetCap = isBotTarget ? 15 : 100;
    if (queue.length >= perTargetCap)
    {
        console.warn(`[${logPrefix} Warning] キュー上限(${perTargetCap}件)到達のため新規追加を遮断: target=${targetUserId}`);
        return;
    }
    const MAX_OFFLINE_QUEUE_TOTAL_BYTES = 32 * 1024 * 1024;
    let totalBuffered = 0;
    let totalBytes = 0;
    for (const q of offlineMessageQueue.values())
    {
        if (!Array.isArray(q)) { continue; }
        totalBuffered += q.length;
        for (const item of q)
        {
            totalBytes += Buffer.byteLength(JSON.stringify(item), 'utf8');
        }
    }
    const packetBytes = Buffer.byteLength(JSON.stringify(packet), 'utf8');
    if (totalBuffered >= 3000 || (totalBytes + packetBytes) > MAX_OFFLINE_QUEUE_TOTAL_BYTES)
    {
        console.warn(`[${logPrefix} Warning] 全体保留キュー上限(3000件/32MB)到達のため新規追加を遮断: target=${targetUserId}`);
        return;
    }
    queue.push(packet);
    saveOfflineQueue();
    console.log(`[${logPrefix}] 相手(${targetUserId})宛てキュー保管完了 (subType=${packet.subType || 'normal'}, 保留計: ${queue.length}件)`);
}

function isChatSendRateLimited(fromUserId)
{
    const nowTime = Date.now();
    const rateRecord = chatSendRateLimitMap.get(fromUserId) || { count: 0, resetAt: nowTime + 1000 };
    if (nowTime > rateRecord.resetAt)
    {
        rateRecord.count = 1;
        rateRecord.resetAt = nowTime + 1000;
    }
    else
    {
        rateRecord.count++;
        if (rateRecord.count > 30) { return true; }
    }
    enforceMapSizeCap(chatSendRateLimitMap, 2000);
    chatSendRateLimitMap.set(fromUserId, rateRecord);
    return false;
}

function parseJsonBody(req, maxBytes = 5 * 1024 * 1024)
{
    return new Promise((resolve, reject) =>
    {
        const chunks = [];
        let received = 0;
        let aborted = false;
        req.on('data', chunk =>
        {
            if (aborted) { return; }
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            received += buf.length;
            if (received > maxBytes)
            {
                aborted = true;
                req.destroy();
                const err = new Error('Payload Too Large: JSONボディが上限を超過しました');
                err.statusCode = 413;
                return reject(err);
            }
            chunks.push(buf);
        });
        req.on('end', () =>
        {
            if (aborted) { return; }
            try
            {
                const body = chunks.length > 0 ? Buffer.concat(chunks).toString('utf8') : '';
                resolve(body ? JSON.parse(body) : {});
            }
            catch (err)
            {
                reject(err);
            }
        });
        req.on('error', err =>
        {
            if (!aborted) { reject(err); }
        });
    });
}

function flushAllStoresSync()
{
    try
    {
        for (const store of managedStores)
        {
            store.flushSync();
        }
        console.log('[Graceful Shutdown] 全永続化ストアの暗号化同期保存が完了しました');
    }
    catch (e)
    {
        console.error('[Graceful Shutdown Error]', e.message);
    }
}

// VULN-05是正: 終了シグナル時にローカル暗号化保存だけでなく進行中のSupabaseミラー通信完了まで待機
async function flushAllStoresAsync(timeoutMs = 4000)
{
    try
    {
        const pending = [];
        for (const store of managedStores)
        {
            const p = store.flushSync();
            if (p) { pending.push(p); }
            if (store.awaitPendingMirrors)
            {
                pending.push(store.awaitPendingMirrors());
            }
        }
        if (pending.length > 0)
        {
            let timerId = null;
            const timeoutPromise = new Promise((resolve) =>
            {
                timerId = setTimeout(resolve, timeoutMs);
            });
            await Promise.race([Promise.allSettled(pending), timeoutPromise]);
            if (timerId) { clearTimeout(timerId); }
        }
        console.log('[Graceful Shutdown] 全永続化ストアの暗号化保存およびSupabase同期待機が完了しました');
    }
    catch (e)
    {
        console.error('[Graceful Shutdown Async Error]', e.message);
    }
}

function sendJson(res, statusCode, payload)
{
    res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(payload));
    return true;
}

// 起動時ロードと定期クリーンアップ開始
for (const store of managedStores)
{
    store.load();
}
ensureRemoteStoresLoaded();

setInterval(() =>
{
    const now = Date.now();
    for (const [email, entry] of otpStore.entries())
    {
        if (entry.expiresAt < now) { otpStore.delete(email); }
    }
    let sessionsChanged = false;
    for (const [token, session] of activeSessions.entries())
    {
        if (!session || session.expiresAt <= now || isTokenRevoked(token, session.jti || ''))
        {
            activeSessions.delete(token);
            sessionsChanged = true;
        }
    }
    if (sessionsChanged) { saveSessions(); }

    let revokedChanged = false;
    for (const [k, exp] of revokedTokens.entries())
    {
        if (!exp || getRevokedEntryBounds(exp).until <= now)
        {
            revokedTokens.delete(k);
            revokedChanged = true;
        }
    }
    if (revokedChanged) { saveRevokedTokens(); }

    for (const [k, exp] of refreshedTokens.entries())
    {
        if (!exp || exp <= now) { refreshedTokens.delete(k); }
    }
    for (const [ip, rec] of ipConnectionTracker.entries())
    {
        if (!rec || rec.resetTime < now) { ipConnectionTracker.delete(ip); }
    }
    let noncesChanged = false;
    for (const [n, exp] of seenAuthNonces.entries())
    {
        if (!Number.isFinite(exp) || exp <= now)
        {
            seenAuthNonces.delete(n);
            noncesChanged = true;
        }
    }
    if (noncesChanged) { saveAuthNonces(); }
    for (const [pktKey, ts] of recentChatPacketIds.entries())
    {
        if (now - ts > 120000) { recentChatPacketIds.delete(pktKey); }
    }
    let readsChanged = false;
    for (const [uid, list] of offlineReadQueue.entries())
    {
        if (!Array.isArray(list) || list.length === 0)
        {
            offlineReadQueue.delete(uid);
            readsChanged = true;
            continue;
        }
        const filtered = list.filter(r =>
        {
            if (!r || !Array.isArray(r.messageIds) || r.messageIds.length === 0) { return false; }
            if (r.deliveredAt && (now - r.deliveredAt) > OFFLINE_READ_DELIVERED_GRACE_MS) { return false; }
            return (now - (r.timestamp || 0)) < OFFLINE_READ_TTL_MS;
        });
        if (filtered.length !== list.length)
        {
            if (filtered.length === 0)
            {
                offlineReadQueue.delete(uid);
            }
            else
            {
                offlineReadQueue.set(uid, filtered);
            }
            readsChanged = true;
        }
    }
    if (readsChanged) { saveOfflineReads(); }
}, 60000);

module.exports = {
    SERVER_DIR,
    ALLOWED_EMAIL_HASHES,
    KAREX_ALLOWED_EMAIL_HASHES,
    APPROVAL_ROUTING,
    resolveKarexPairMapping,
    SESSION_DURATION_MS,
    fcmTokenStore,
    ipConnectionTracker,
    otpStore,
    activeSessions,
    revokedTokens,
    seenAuthNonces,
    seenCallInviteNonces,
    emailOtpCooldownTracker,
    offlineMessageQueue,
    offlineReadQueue,
    attachmentAclStore,
    recentChatPacketIds,
    rooms,
    users,
    wsIpConnectionCount,
    enforceMapSizeCap,
    NONCE_FORMAT_REGEX,
    isFreshAuthTimestamp,
    recordAuthNonce,
    isValidUserUidFormat,
    isValidUidFormat,
    isAllowedBotTargetUid,
    isKnownTargetUid,
    resolveClientIp,
    maskEmail,
    sha256,
    sha256Raw,
    saveSessions,
    revokeSessionToken,
    registerLogoutHook,
    runLogoutHooks,
    markTokenRefreshed,
    isTokenAlreadyRefreshed,
    extractTokenJti,
    isTokenRevoked,
    createStatelessSessionToken,
    verifyAndRestoreStatelessToken,
    resolveActiveSession,
    isValidSession,
    extractBearerToken,
    saveOfflineQueue,
    saveFcmTokens,
    saveOfflineReads,
    enqueueOfflineRead,
    markOfflineReadsDelivered,
    buildChatDedupKey,
    upsertOfflineChatPacket,
    isChatSendRateLimited,
    saveAttachmentAcls,
    profileStore,
    saveProfiles,
    loadProfiles,
    phoneStore,
    deviceStore: phoneStore,
    savePhoneStore,
    saveDeviceStore: savePhoneStore,
    loadPhoneStore,
    vaultSecretsStore,
    vaultDataStore,
    saveVaultDataStore,
    chatChunkFallbackStore,
    saveChatChunkFallbackStore,
    getOrCreateVaultSecretB64,
    isVaultV5Cipher,
    isAccountVaultV5Active,
    isVaultV5Purged,
    purgeVaultSecret,
    isRemoteStoresLoaded,
    ensureRemoteStoresLoaded,
    requireRemoteAuthStoresReady,
    verifyEcdsaSignature,
    isSupabaseServiceReady,
    supabaseServiceUpsert,
    supabaseServiceSelect,
    supabaseServiceScrub,
    parseJsonBody,
    sendJson,
    flushAllStoresSync,
    flushAllStoresAsync
};

return module.exports;
})({ exports: {} }, {});

// ==================== [Module: ./modules/pushAndMail.js] ====================
__internalModules['./modules/pushAndMail'] = (function(module, exports) {
// 変更日時：2026年11月27日 09時52分
// [サーバーモジュール] Firebase Admin FCMプッシュ送信 ＆ OTP認証メール送信 (GAS / SMTP)

const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { SERVER_DIR, enforceMapSizeCap } = __requireModule('./modules/stateStore');

const fcmPushRateMap = new Map();
const MAX_GAS_RESPONSE_BYTES = 64 * 1024;
const ALLOWED_GAS_HOSTS = new Set(['script.google.com', 'script.googleusercontent.com']);

function isFcmPushRateLimited(rateKey, maxPerWindow = 12, windowMs = 10000)
{
    if (!rateKey) { return false; }
    const now = Date.now();
    const rec = fcmPushRateMap.get(rateKey);
    if (!rec || now > rec.resetAt)
    {
        enforceMapSizeCap(fcmPushRateMap, 2000);
        fcmPushRateMap.set(rateKey, { count: 1, resetAt: now + windowMs });
        return false;
    }
    rec.count += 1;
    return rec.count > maxPerWindow;
}

function isAllowedGasUrl(rawUrl)
{
    try
    {
        const u = new URL(rawUrl);
        return u.protocol === 'https:' && ALLOWED_GAS_HOSTS.has(u.hostname.toLowerCase());
    }
    catch (e)
    {
        return false;
    }
}

let admin = null;
let firebaseApp = null;
try
{
    admin = require('firebase-admin');
    // VULN-38是正: ローカルファイル依存を完全撤廃し、環境変数 FIREBASE_SERVICE_ACCOUNT に一本化
    const serviceAccount = process.env.FIREBASE_SERVICE_ACCOUNT
        ? JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)
        : null;

    if (serviceAccount && admin)
    {
        firebaseApp = admin.initializeApp({
            credential: admin.credential.cert(serviceAccount)
        });
        console.log('[Firebase Admin] FCM プッシュ送信機能の初期化完了');
    }
}
catch (e)
{
    console.warn('[Firebase Admin Note] 初期化スキップまたは保留:', e.message);
}

let nodemailer = null;
try
{
    nodemailer = require('nodemailer');
}
catch (e)
{
    // nodemailer未導入時の安全フォールバック
}

// メールトランスポーターの初期化 (Gmail アプリパスワード連携)
function createMailTransporter()
{
    const user = process.env.GMAIL_USER;
    const pass = process.env.GMAIL_APP_PASS;
    if (!user || !pass || !nodemailer)
    {
        return null;
    }
    return nodemailer.createTransport({
        host: 'smtp.gmail.com',
        port: 465,
        secure: true,
        auth: { user, pass },
        family: 4,
        connectionTimeout: 8000,
        greetingTimeout: 5000,
        socketTimeout: 10000
    });
}

// GAS (Google Apps Script) WebHook 経由でのメール送信 (AUD-36是正: リダイレクト先検証・タイムアウト・応答上限)
function sendMailViaGas(gasUrl, mailData, redirectDepth = 0)
{
    return new Promise((resolve, reject) =>
    {
        if (!isAllowedGasUrl(gasUrl))
        {
            return reject(new Error('許可されていないGAS送信先URLです'));
        }
        const postData = JSON.stringify(mailData);
        const parsedUrl = new URL(gasUrl);
        const gasSecret = (process.env.GAS_WEBHOOK_SECRET || '').trim();
        const headers = {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(postData)
        };
        if (gasSecret) { headers['X-Webhook-Secret'] = gasSecret; }

        const isRedirectGet = redirectDepth > 0;
        const options = {
            hostname: parsedUrl.hostname,
            path: parsedUrl.pathname + parsedUrl.search,
            method: isRedirectGet ? 'GET' : 'POST',
            headers: isRedirectGet ? {} : headers,
            timeout: 15000
        };

        const req = https.request(options, (res) =>
        {
            if ([301, 302, 303, 307, 308].includes(res.statusCode))
            {
                const redirectUrl = res.headers.location;
                res.resume();
                if (redirectDepth >= 3)
                {
                    return reject(new Error('GASリダイレクト回数が上限を超えました'));
                }
                if (!redirectUrl || !isAllowedGasUrl(redirectUrl))
                {
                    return reject(new Error('許可されていないGASリダイレクト先URLです'));
                }
                sendMailViaGas(redirectUrl, mailData, redirectDepth + 1).then(resolve).catch(reject);
                return;
            }

            let body = '';
            let bytes = 0;
            res.on('data', chunk =>
            {
                bytes += chunk.length;
                if (bytes <= MAX_GAS_RESPONSE_BYTES) { body += chunk; }
            });
            res.on('end', () =>
            {
                const okStatus = res.statusCode >= 200 && res.statusCode < 300;
                try
                {
                    const parsed = JSON.parse(body);
                    if (!okStatus && parsed.success === undefined) { parsed.success = false; }
                    resolve(parsed);
                }
                catch (e)
                {
                    resolve({ success: okStatus, statusCode: res.statusCode, raw: body.slice(0, 512) });
                }
            });
        });

        req.on('timeout', () =>
        {
            req.destroy();
            reject(new Error('GASメール送信接続タイムアウト'));
        });

        req.on('error', reject);
        if (!isRedirectGet)
        {
            req.write(postData);
        }
        req.end();
    });
}

// FCM高優先度着信データプッシュ送信
async function sendIncomingCallPush(targetFcmToken, callData)
{
    if (!firebaseApp || !admin)
    {
        console.warn('[FCM Push Warning] Firebase Admin未初期化のため着信プッシュをスキップ');
        return false;
    }
    if (!targetFcmToken)
    {
        console.warn('[FCM Push Warning] 宛先FCMトークン未登録のため着信プッシュ送信不可');
        return false;
    }
    if (isFcmPushRateLimited(`call:${callData.fromUserId || ''}:${targetFcmToken.slice(0, 16)}`, 6, 15000))
    {
        console.warn('[FCM Push RateLimit] 着信プッシュ過剰送信を制限しました');
        return false;
    }
    try
    {
        const message = {
            token: targetFcmToken,
            data: {
                type: 'incoming_call',
                fromUserId: String(callData.fromUserId || ''),
                fromName: String(callData.fromName || '通話相手'),
                roomId: String(callData.roomId || ''),
                isVideo: String(callData.isVideo ? 'true' : 'false'),
                timestamp: String(Date.now()),
                nonce: crypto.randomBytes(8).toString('hex')
            },
            android: {
                priority: 'high',
                ttl: 60 * 1000
            }
        };

        const response = await admin.messaging().send(message);
        console.log(`[FCM Push] 着信データプッシュ送信完了 (${callData.fromName} -> Token: ${targetFcmToken.slice(0, 15)}...): ${response}`);
        return true;
    }
    catch (err)
    {
        console.error('[FCM Push Error] プッシュ送信失敗:', err.message);
        return false;
    }
}

// FCMチャット送信用の共通ペイロード構築ヘルパー (AUD-25是正: 平文text/fileName/fileUrlをFCMへ露出しない)
function buildChatFcmPayload(senderName, fromUserId, data)
{
    return {
        subType: data.subType || '',
        targetMessageId: data.targetMessageId || '',
        fromUserId: fromUserId,
        fromName: String(senderName || '友だち').slice(0, 64),
        messageId: data.messageId || '',
        text: '',
        iv: data.iv || '',
        cipher: data.cipher || '',
        hasImage: data.imageBase64 ? 'true' : '',
        fileUrl: '',
        fileKey: '',
        fileName: '',
        fileSize: '0',
        senderPubKey: data.senderPubKey || '',
        senderPubSig: data.senderPubSig || '',
        pfsCapable: (data.pfsCapable === true || data.pfsCapable === 'true') ? 'true' : '',
        pfsCapSig: data.pfsCapSig || '',
        aadCapable: (data.aadCapable === true || data.aadCapable === 'true') ? 'true' : '',
        aadCapSig: data.aadCapSig || '',
        aadVer: data.aadVer ? String(data.aadVer) : '',
        pfsVer: data.pfsVer ? String(data.pfsVer) : '',
        ephemPub: data.ephemPub || '',
        ephemSig: data.ephemSig || '',
        recvPreKeyId: data.recvPreKeyId || '',
        timestamp: data.timestamp || Date.now()
    };
}

function estimateFcmDataBytes(dataMap)
{
    let total = 0;
    for (const [k, v] of Object.entries(dataMap))
    {
        total += Buffer.byteLength(k, 'utf8') + Buffer.byteLength(String(v), 'utf8');
    }
    return total;
}

// FCM新着チャットプッシュ送信 (dataメッセージ統一・暗号化本文＆PFS情報を完全伝送)
async function sendChatMessagePush(targetFcmToken, chatData)
{
    if (!firebaseApp || !admin)
    {
        console.warn('[FCM Chat Push Warning] Firebase Admin未初期化のためチャットプッシュをスキップ');
        return false;
    }
    if (!targetFcmToken)
    {
        console.warn('[FCM Chat Push Warning] 宛先FCMトークン未登録のためチャットプッシュ送信不可');
        return false;
    }
    if (isFcmPushRateLimited(`chat:${chatData.fromUserId || ''}:${targetFcmToken.slice(0, 16)}`, 15, 10000))
    {
        console.warn('[FCM Chat Push RateLimit] チャットプッシュ過剰送信を制限しました');
        return false;
    }
    try
    {
        const dataPayload = {
            type: 'chat_message',
            subType: String(chatData.subType || ''),
            targetMessageId: String(chatData.targetMessageId || ''),
            fromUserId: String(chatData.fromUserId || ''),
            fromName: String(chatData.fromName || '友だち').slice(0, 64),
            messageId: String(chatData.messageId || ''),
            // AUD-25是正: 平文本文・添付メタ情報をFCM経由でGoogle側へ送信しない(すべてcipher内でE2EE伝送)
            text: '',
            iv: String(chatData.iv || ''),
            cipher: String(chatData.cipher || ''),
            hasImage: String(chatData.hasImage === 'true' || !!chatData.imageBase64 ? 'true' : 'false'),
            fileUrl: '',
            fileKey: '',
            fileName: '',
            fileSize: '0',
            senderPubKey: String(chatData.senderPubKey || ''),
            senderPubSig: String(chatData.senderPubSig || ''),
            pfsCapable: String(chatData.pfsCapable || ''),
            pfsCapSig: String(chatData.pfsCapSig || ''),
            aadCapable: String(chatData.aadCapable || ''),
            aadCapSig: String(chatData.aadCapSig || ''),
            aadVer: String(chatData.aadVer || ''),
            pfsVer: String(chatData.pfsVer || ''),
            ephemPub: String(chatData.ephemPub || ''),
            ephemSig: String(chatData.ephemSig || ''),
            recvPreKeyId: String(chatData.recvPreKeyId || ''),
            timestamp: String(chatData.timestamp || Date.now())
        };

        // 画像インライン暗号文等でFCM 4KB制限を超える場合はトリガ通知のみ送り、本体はPULL同期で取得させる
        if (estimateFcmDataBytes(dataPayload) > 3400)
        {
            dataPayload.cipher = '';
            dataPayload.iv = '';
            dataPayload.aadVer = '';
            dataPayload.pfsVer = '';
            dataPayload.ephemPub = '';
            dataPayload.ephemSig = '';
            dataPayload.recvPreKeyId = '';
            dataPayload.text = '';
            dataPayload.truncatedForSync = 'true';
        }

        const message = {
            token: targetFcmToken,
            data: dataPayload,
            android: {
                priority: 'high',
                ttl: 7 * 24 * 60 * 60 * 1000
            }
        };

        const response = await admin.messaging().send(message);
        console.log(`[FCM Chat Push] 新着チャットデータプッシュ送信完了 (${chatData.fromName} -> Token: ${targetFcmToken.slice(0, 15)}...): ${response}`);
        return true;
    }
    catch (err)
    {
        console.error('[FCM Chat Push Error] チャットプッシュ送信失敗:', err.message);
        return false;
    }
}

module.exports = {
    createMailTransporter,
    sendMailViaGas,
    sendIncomingCallPush,
    sendChatMessagePush,
    buildChatFcmPayload
};

return module.exports;
})({ exports: {} }, {});

// ==================== [Module: ./modules/chatRelayService.js] ====================
__internalModules['./modules/chatRelayService'] = (function(module, exports) {
// 変更日時：2026年11月30日 14時25分
// [サーバーモジュール] HTTP / WebSocket 共通のE2EEチャット中継・既読通知・復号エラー配送サービス

const {
    fcmTokenStore,
    recentChatPacketIds,
    users,
    enforceMapSizeCap,
    enqueueOfflineRead,
    buildChatDedupKey,
    upsertOfflineChatPacket
} = __requireModule('./modules/stateStore');
const { sendChatMessagePush, buildChatFcmPayload } = __requireModule('./modules/pushAndMail');

const WS_OPEN = 1;

// 許可済み暗号化添付ファイルURLの形式検証 (本番環境ではループバック許可を制限: VULN-45)
function isTrustedAttachmentUrl(rawUrl)
{
    if (typeof rawUrl !== 'string' || rawUrl.length > 512) { return false; }
    if (/^https:\/\/cellphone-signaling-server\.onrender\.com\/api\/file\/download\/enc_[a-f0-9]{32}$/.test(rawUrl))
    {
        return true;
    }
    const isProdEnv = process.env.NODE_ENV === 'production' || process.env.RENDER === 'true';
    const allowLocalhost = !isProdEnv || process.env.ALLOW_LOCALHOST_URLS === 'true';
    if (!allowLocalhost) { return false; }
    return /^https?:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?\/api\/file\/download\/enc_[a-f0-9]{32}$/.test(rawUrl);
}

// 受信チャットパケットの許可フィールド再構築・重複排除・WS即時中継・オフラインキュー保管・FCM通知
function relayEncryptedChatPacket({ fromUserId, targetUserId, pktType, rawData, queueLogPrefix })
{
    const targetEntry = users.get(targetUserId);
    const senderName = users.get(fromUserId)?.name || '友だち';
    const rawSub = typeof rawData.subType === 'string' ? rawData.subType : '';
    const cleanSubType = ['edit', 'unsend', 'normal', ''].includes(rawSub) ? rawSub : '';
    const cleanMessageId = typeof rawData.messageId === 'string' ? rawData.messageId.trim().slice(0, 128) : '';
    const cleanTargetMessageId = typeof rawData.targetMessageId === 'string' ? rawData.targetMessageId.trim().slice(0, 128) : '';
    const isMutation = (cleanSubType === 'unsend' || cleanSubType === 'edit');
    const isKeyPacket = (pktType === 'chat_key_ping' || pktType === 'chat_key_pong');

    const dedupKey = buildChatDedupKey(fromUserId, targetUserId, { messageId: cleanMessageId, iv: rawData.iv });
    const alreadyProcessed = dedupKey ? recentChatPacketIds.has(dedupKey) : false;
    if (dedupKey)
    {
        enforceMapSizeCap(recentChatPacketIds, 5000);
        recentChatPacketIds.set(dedupKey, Date.now());
    }

    const safePacket = {
        type: pktType,
        fromUserId: fromUserId,
        fromName: senderName,
        senderName: senderName,
        targetUserId: targetUserId,
        messageId: cleanMessageId,
        subType: cleanSubType,
        targetMessageId: cleanTargetMessageId,
        text: typeof rawData.text === 'string' ? rawData.text.slice(0, 5000) : '',
        iv: typeof rawData.iv === 'string' ? rawData.iv.slice(0, 128) : '',
        cipher: typeof rawData.cipher === 'string' ? rawData.cipher.slice(0, 512 * 1024) : '',
        senderPubKey: typeof rawData.senderPubKey === 'string' ? rawData.senderPubKey.slice(0, 512) : '',
        senderPubSig: typeof rawData.senderPubSig === 'string' ? rawData.senderPubSig.slice(0, 512) : '',
        timestamp: Number(rawData.timestamp) || Date.now()
    };

    if (rawData.pfsCapable === true || rawData.pfsCapable === 'true') { safePacket.pfsCapable = true; }
    if (typeof rawData.pfsCapSig === 'string' && rawData.pfsCapSig) { safePacket.pfsCapSig = rawData.pfsCapSig.slice(0, 512); }
    if (rawData.aadCapable === true || rawData.aadCapable === 'true') { safePacket.aadCapable = true; }
    if (typeof rawData.aadCapSig === 'string' && rawData.aadCapSig) { safePacket.aadCapSig = rawData.aadCapSig.slice(0, 512); }
    if (rawData.aadVer) { safePacket.aadVer = Number(rawData.aadVer) || 1; }
    if (rawData.pfsVer) { safePacket.pfsVer = Number(rawData.pfsVer) || 2; }
    if (typeof rawData.ephemPub === 'string' && rawData.ephemPub) { safePacket.ephemPub = rawData.ephemPub.slice(0, 512); }
    if (typeof rawData.ephemSig === 'string' && rawData.ephemSig) { safePacket.ephemSig = rawData.ephemSig.slice(0, 512); }
    if (typeof rawData.recvPreKeyId === 'string' && rawData.recvPreKeyId) { safePacket.recvPreKeyId = rawData.recvPreKeyId.trim().slice(0, 64); }
    if (typeof rawData.preKeyBundle === 'string' && rawData.preKeyBundle && rawData.preKeyBundle.length <= 8192)
    {
        safePacket.preKeyBundle = rawData.preKeyBundle;
    }
    if (rawData.imageBase64 && typeof rawData.imageBase64 === 'string' && rawData.imageBase64.length <= 512 * 1024)
    {
        safePacket.imageBase64 = rawData.imageBase64;
    }
    if (isTrustedAttachmentUrl(rawData.fileUrl))
    {
        safePacket.fileUrl = rawData.fileUrl;
        safePacket.fileName = typeof rawData.fileName === 'string' ? rawData.fileName.slice(0, 128) : '';
        safePacket.fileSize = Number(rawData.fileSize) || 0;
    }

    let sentViaWs = false;
    if (targetEntry && targetEntry.ws.readyState === WS_OPEN)
    {
        if (!alreadyProcessed)
        {
            targetEntry.ws.send(JSON.stringify(safePacket));
            console.log(`[${queueLogPrefix}] Forwarded message from ${fromUserId} to ${targetUserId} (subType=${cleanSubType || 'normal'})`);
        }
        sentViaWs = true;
    }

    if (!sentViaWs)
    {
        upsertOfflineChatPacket(targetUserId, safePacket, queueLogPrefix);
    }
    else if (isMutation)
    {
        upsertOfflineChatPacket(targetUserId, safePacket, queueLogPrefix, true);
    }

    if (!isKeyPacket && !alreadyProcessed)
    {
        const targetFcm = fcmTokenStore.get(targetUserId) || fcmTokenStore.get(targetUserId.trim());
        if (targetFcm && targetFcm.fcmToken)
        {
            sendChatMessagePush(targetFcm.fcmToken, buildChatFcmPayload(senderName, fromUserId, safePacket));
        }
    }

    return {
        sentViaWs,
        alreadyProcessed,
        cleanMessageId
    };
}

// 既読通知のサニタイズ・WS即時中継・オフライン既読キュー二重保持
function relayChatReadReceipt({ fromUserId, targetUserId, rawMessageIds, maxIdLen = 128, maxCount = 200, logPrefix = 'Chat Read' })
{
    const safeIds = Array.isArray(rawMessageIds)
        ? rawMessageIds.filter(id => typeof id === 'string' && id.trim().length > 0 && id.length <= maxIdLen).slice(0, maxCount)
        : [];
    if (safeIds.length === 0)
    {
        return { valid: false, forwarded: false, queuedSize: 0 };
    }

    const targetEntry = users.get(targetUserId);
    let forwarded = false;
    if (targetEntry && targetEntry.ws.readyState === WS_OPEN)
    {
        targetEntry.ws.send(JSON.stringify({
            type: 'chat_read',
            fromUserId: fromUserId,
            targetUserId: targetUserId,
            messageIds: safeIds
        }));
        forwarded = true;
    }

    const readRes = enqueueOfflineRead(fromUserId, targetUserId, safeIds);
    if (!readRes.queued)
    {
        console.warn(`[${logPrefix} Warning] 既読キュー上限(300件)到達のため新規追加を遮断: target=${targetUserId}`);
    }
    console.log(`[${logPrefix}] 相手(${targetUserId})宛て既読通知を保持 (保留計: ${readRes.size}件, WS即時=${forwarded})`);
    return { valid: true, forwarded, queuedSize: readRes.size };
}

// 復号失敗エラー通知のWS即時中継
function relayChatDecryptError(fromUserId, targetUserId, rawMessageId)
{
    const messageId = String(rawMessageId || '').trim().slice(0, 128);
    if (!fromUserId || !targetUserId || !messageId) { return false; }
    const targetEntry = users.get(targetUserId);
    if (targetEntry && targetEntry.ws.readyState === WS_OPEN)
    {
        targetEntry.ws.send(JSON.stringify({
            type: 'chat_decrypt_error',
            fromUserId: fromUserId,
            targetUserId: targetUserId,
            messageId: messageId,
            timestamp: Date.now()
        }));
        return true;
    }
    return false;
}

module.exports = {
    isTrustedAttachmentUrl,
    relayEncryptedChatPacket,
    relayChatReadReceipt,
    relayChatDecryptError
};

return module.exports;
})({ exports: {} }, {});

// ==================== [Module: ./modules/httpAuthRoutes.js] ====================
__internalModules['./modules/httpAuthRoutes'] = (function(module, exports) {
// 変更日時：2026年12月07日 12時32分
// [サーバーモジュール] 二段階認証OTP・端末鍵認証・セッション管理・FCMデバイストークン登録HTTPルート

const crypto = require('crypto');
const {
    ALLOWED_EMAIL_HASHES,
    APPROVAL_ROUTING,
    SESSION_DURATION_MS,
    phoneStore,
    savePhoneStore,
    ensureRemoteStoresLoaded,
    requireRemoteAuthStoresReady,
    verifyEcdsaSignature,
    isSupabaseServiceReady,
    fcmTokenStore,
    otpStore,
    activeSessions,
    seenAuthNonces,
    NONCE_FORMAT_REGEX,
    isFreshAuthTimestamp,
    recordAuthNonce,
    emailOtpCooldownTracker,
    enforceMapSizeCap,
    isValidUidFormat,
    maskEmail,
    sha256,
    saveSessions,
    revokeSessionToken,
    runLogoutHooks,
    markTokenRefreshed,
    isTokenAlreadyRefreshed,
    extractTokenJti,
    isTokenRevoked,
    createStatelessSessionToken,
    verifyAndRestoreStatelessToken,
    resolveActiveSession,
    isValidSession,
    extractBearerToken,
    saveFcmTokens,
    parseJsonBody,
    sendJson
} = __requireModule('./modules/stateStore');
const { createMailTransporter, sendMailViaGas } = __requireModule('./modules/pushAndMail');

const DEFAULT_FALLBACK_GOOGLE_CLIENT_ID = '450002782155-c9n0242g8rt89025gjjpvpleps61puo8.apps.googleusercontent.com';
const DEVICE_UID_STRICT_REGEX = /^u_[a-zA-Z0-9]{8,40}$/;

let warnedDefaultGoogleClientId = false;
let cachedGoogleJwks = null;
let cachedGoogleJwksExpiresAt = 0;
let lastForcedJwksFetchAt = 0;

function isDeviceUidOwnedByAnotherEmail(deviceUid, email)
{
    const cleanUid = (deviceUid || '').trim();
    const cleanEmail = (email || '').trim().toLowerCase();
    if (!cleanUid || !cleanEmail) { return false; }
    for (const [otherEmail, rec] of phoneStore.entries())
    {
        if (otherEmail !== cleanEmail && rec && rec.deviceUid === cleanUid)
        {
            return true;
        }
    }
    return false;
}

// セッショントークン発行・メモリ登録・保存の共通ヘルパー
function issueAndStoreSession(email, deviceUid, originCreatedAt = 0)
{
    const now = Date.now();
    const expiresAt = now + SESSION_DURATION_MS;
    const effOrigin = originCreatedAt > 0 ? originCreatedAt : now;
    const cleanEmail = (email || '').trim().toLowerCase();
    const sessionToken = createStatelessSessionToken(cleanEmail, deviceUid, expiresAt, effOrigin);
    enforceMapSizeCap(activeSessions, 5000);
    activeSessions.set(sessionToken, {
        email: cleanEmail,
        emailHash: sha256(cleanEmail),
        deviceUid,
        jti: extractTokenJti(sessionToken),
        createdAt: effOrigin,
        expiresAt,
        lastExtendedAt: now
    });
    saveSessions();
    return { sessionToken, expiresAt };
}

// 端末認証系APIの共通プレ検証 (UID形式・許可メール・タイムスタンプ鮮度・Nonce形式とリプレイ)
function validateSignedDeviceAuthEnvelope(res, { email, deviceUid, timestamp, nonce })
{
    if (!DEVICE_UID_STRICT_REGEX.test(deviceUid))
    {
        sendJson(res, 400, { success: false, error: '端末固有識別子(deviceUid)が不正です' });
        return null;
    }
    const emailHash = sha256(email);
    if (!ALLOWED_EMAIL_HASHES.has(emailHash))
    {
        sendJson(res, 403, { success: false, error: 'アクセスが許可されていないアカウントです' });
        return null;
    }
    if (!isFreshAuthTimestamp(timestamp))
    {
        sendJson(res, 401, { success: false, error: 'リクエストの有効期限が切れています' });
        return null;
    }
    if (!NONCE_FORMAT_REGEX.test(nonce))
    {
        sendJson(res, 400, { success: false, error: 'Nonce形式が不正です' });
        return null;
    }
    if (seenAuthNonces.has(nonce))
    {
        sendJson(res, 401, { success: false, error: 'リプレイ攻撃が検出されました' });
        return null;
    }
    return emailHash;
}

function getAllowedGoogleClientIds()
{
    const raw = (process.env.GOOGLE_WEB_CLIENT_IDS || process.env.GOOGLE_WEB_CLIENT_ID || '').trim();
    if (!raw)
    {
        if (!warnedDefaultGoogleClientId)
        {
            warnedDefaultGoogleClientId = true;
            if (process.env.RENDER)
            {
                console.warn('[Security Warning] 本番Render環境で GOOGLE_WEB_CLIENT_IDS が未設定のため既定クライアントIDへフォールバックしています');
            }
            else
            {
                console.warn('[Security Note] 環境変数 GOOGLE_WEB_CLIENT_IDS が未設定のため既定クライアントIDを使用します');
            }
        }
        return [DEFAULT_FALLBACK_GOOGLE_CLIENT_ID];
    }
    return raw.split(',').map(s => s.trim()).filter(Boolean);
}

async function fetchGoogleJwks(forceRefresh = false)
{
    const now = Date.now();
    if (!forceRefresh && cachedGoogleJwks && now < cachedGoogleJwksExpiresAt)
    {
        return cachedGoogleJwks;
    }
    if (forceRefresh && now - lastForcedJwksFetchAt < 60000)
    {
        return cachedGoogleJwks;
    }
    if (forceRefresh) { lastForcedJwksFetchAt = now; }
    const resp = await fetch('https://www.googleapis.com/oauth2/v3/certs', {
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(5000) : undefined
    });
    if (!resp.ok) { return null; }
    const data = await resp.json();
    if (!data || !Array.isArray(data.keys)) { return null; }
    cachedGoogleJwks = data.keys;
    cachedGoogleJwksExpiresAt = now + 60 * 60 * 1000;
    return cachedGoogleJwks;
}

function validateGoogleClaims(payload, expectedEmail, requireIssuer)
{
    if (!payload || typeof payload !== 'object') { return false; }
    const iss = String(payload.iss || '');
    if (requireIssuer && iss !== 'accounts.google.com' && iss !== 'https://accounts.google.com')
    {
        return false;
    }
    const expMs = Number(payload.exp || 0) * 1000;
    if (!expMs || expMs <= Date.now() - 30000) { return false; }
    const allowedIds = getAllowedGoogleClientIds();
    const aud = String(payload.aud || '').trim();
    if (!aud || !allowedIds.includes(aud)) { return false; }
    const verified = payload.email_verified === true || payload.email_verified === 'true';
    if (!verified) { return false; }
    const tokenEmail = String(payload.email || '').trim().toLowerCase();
    return Boolean(tokenEmail && tokenEmail === expectedEmail);
}

async function verifyGoogleIdToken(idToken, expectedEmail)
{
    const cleanToken = (idToken || '').trim();
    const cleanEmail = (expectedEmail || '').trim().toLowerCase();
    if (!cleanToken || !cleanEmail || cleanToken.length > 8192) { return false; }

    try
    {
        const parts = cleanToken.split('.');
        if (parts.length !== 3) { return false; }
        const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        if (!header || header.alg !== 'RS256' || !header.kid) { return false; }

        let keys = await fetchGoogleJwks(false);
        let jwk = keys ? keys.find(k => k.kid === header.kid) : null;
        if (!jwk)
        {
            keys = await fetchGoogleJwks(true);
            jwk = keys ? keys.find(k => k.kid === header.kid) : null;
        }
        if (jwk)
        {
            const pubKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
            const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
            const sigBuf = Buffer.from(parts[2], 'base64url');
            const sigOk = crypto.verify('RSA-SHA256', signingInput, pubKey, sigBuf);
            return sigOk && validateGoogleClaims(payload, cleanEmail, true);
        }
    }
    catch (jwksErr)
    {
        console.warn('[Google Auth] JWKS検証スキップ:', jwksErr.message);
    }

    try
    {
        const resp = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(cleanToken)}`, {
            signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(5000) : undefined
        });
        if (!resp.ok) { return false; }
        const info = await resp.json();
        return validateGoogleClaims(info, cleanEmail, true);
    }
    catch (infoErr)
    {
        console.warn('[Google Auth] tokeninfo検証失敗:', infoErr.message);
        return false;
    }
}

function hasValidEmailSession(sessionToken, deviceUid, emailHash)
{
    if (!sessionToken || !isValidSession(sessionToken, deviceUid, false)) { return false; }
    const sess = resolveActiveSession(sessionToken);
    if (!sess) { return false; }
    const sessEmailHash = sess.emailHash || sha256(sess.email || '');
    return Boolean(sessEmailHash && sessEmailHash === emailHash);
}

function verifyOtpKeyOwnershipProof(email, deviceUid, inputCode, body)
{
    const devicePubKey = (body.devicePubKey || '').trim();
    const signature = (body.devicePubSig || body.signature || '').trim();
    const timestamp = Number(body.timestamp) || 0;
    const nonce = (body.nonce || '').trim();

    if (!signature)
    {
        const requireOtpKeyProof = (process.env.REQUIRE_OTP_KEY_PROOF || 'true').trim().toLowerCase() !== 'false';
        if (requireOtpKeyProof)
        {
            return { ok: false, status: 400, error: '端末鍵の電子署名証明(signature)が必要です' };
        }
        return { ok: true, usedLegacyNoSig: true };
    }

    if (!devicePubKey || !isFreshAuthTimestamp(timestamp) || !NONCE_FORMAT_REGEX.test(nonce))
    {
        return { ok: false, status: 400, error: '端末鍵証明のタイムスタンプまたはNonce形式が不正です' };
    }
    if (seenAuthNonces.has(nonce))
    {
        return { ok: false, status: 401, error: 'リプレイ攻撃が検出されました' };
    }

    const expectedSigData = `OTP_KEY_AUTH:${email}:${deviceUid}:${inputCode}:${timestamp}:${nonce}`;
    if (!verifyEcdsaSignature(devicePubKey, expectedSigData, signature))
    {
        return { ok: false, status: 401, error: '端末暗号鍵の所持署名検証に失敗しました' };
    }
    recordAuthNonce(nonce);
    return { ok: true, usedLegacyNoSig: false };
}

function buildDynamicTurnCredentials(deviceUid)
{
    const rawUrls = (process.env.TURN_URLS || '').trim();
    const urls = rawUrls
        ? rawUrls.split(',').map(s => s.trim()).filter(u => u.startsWith('turn:') || u.startsWith('turns:'))
        : [];
    if (urls.length === 0)
    {
        return { urls: [], username: '', credential: '', ttlSeconds: 0 };
    }

    const sharedSecret = (process.env.TURN_SHARED_SECRET || '').trim();
    if (sharedSecret)
    {
        const ttlSeconds = 43200;
        const expiry = Math.floor(Date.now() / 1000) + ttlSeconds;
        const username = `${expiry}:${deviceUid}`;
        const credential = crypto.createHmac('sha1', sharedSecret).update(username).digest('base64');
        return { urls, username, credential, ttlSeconds };
    }

    const staticUser = (process.env.TURN_USERNAME || '').trim();
    const staticPass = (process.env.TURN_PASSWORD || '').trim();
    if (!staticUser || !staticPass)
    {
        return { urls: [], username: '', credential: '', ttlSeconds: 0 };
    }
    return { urls, username: staticUser, credential: staticPass, ttlSeconds: 3600 };
}

async function handleAuthRoutes(req, res, url)
{
    const pathname = url.split('?')[0];

    // [API 0] 動的TURN資格情報取得: GET /api/turn/credentials
    if (req.method === 'GET' && pathname === '/api/turn/credentials')
    {
        if (!(await requireRemoteAuthStoresReady(res))) { return true; }
        const token = extractBearerToken(req);
        const deviceUid = String(req.headers['x-device-uid'] || '').trim();
        if (!token || !isValidUidFormat(deviceUid) || !isValidSession(token, deviceUid, false))
        {
            return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
        }
        const turnInfo = buildDynamicTurnCredentials(deviceUid);
        return sendJson(res, 200, {
            success: true,
            urls: turnInfo.urls,
            username: turnInfo.username,
            credential: turnInfo.credential,
            ttlSeconds: turnInfo.ttlSeconds
        });
    }

    // [API 1] OTP送信: POST /api/auth/send-otp
    if (req.method === 'POST' && url === '/api/auth/send-otp')
    {
        let email = '';
        try
        {
            const body = await parseJsonBody(req, 32 * 1024);
            email = (body.email || '').trim().toLowerCase();
            if (!email)
            {
                return sendJson(res, 400, { success: false, error: 'メールアドレスが指定されていません' });
            }

            const emailHash = sha256(email);
            if (!ALLOWED_EMAIL_HASHES.has(emailHash))
            {
                console.warn(`[Auth Warning] 未許可メールアドレスのOTP要求を遮断: ${maskEmail(email)}`);
                return sendJson(res, 403, { success: false, error: 'このGoogleアカウントはアクセス許可リストに存在しません' });
            }

            const now = Date.now();
            const lastSent = emailOtpCooldownTracker.get(email) || 0;
            if (now - lastSent < 60000)
            {
                const remainSec = Math.ceil((60000 - (now - lastSent)) / 1000);
                return sendJson(res, 429, { success: false, error: `認証コードは送信済みです。再送信まであと ${remainSec} 秒お待ちください` });
            }
            enforceMapSizeCap(emailOtpCooldownTracker, 2000);
            emailOtpCooldownTracker.set(email, now);

            const code = crypto.randomInt(100000, 1000000).toString();
            const expiresAt = now + 5 * 60 * 1000;
            enforceMapSizeCap(otpStore, 2000);
            otpStore.set(email, { code, expiresAt, attempts: 0, lastSentAt: now });

            const targetEmail = APPROVAL_ROUTING[email] || email;
            const maskedTarget = maskEmail(targetEmail);
            console.log(`[Auth OTP] ログイン試行: ${maskEmail(email)} (相互承認) -> 送信先: ${maskedTarget} (******)`);

            const mailSubject = `【CellPhone App】${email} からのログイン承認要求`;
            const mailText = `CellPhone App にて「${email}」がログインを試行しています。\n\n心当たりがある場合は、以下の6桁の承認コードをLINE等で相手にお伝えください。\n\n承認コード: ${code}\n\n※このコードの有効期限は5分間です。\n※心当たりのない場合は絶対に他人にコードを教えないでください。`;
            const mailHtml = `
                <div style="font-family: sans-serif; max-width: 500px; padding: 20px; border: 1px solid #e0e0e0; border-radius: 8px;">
                    <h2 style="color: #3B82F6; margin-top: 0;">CellPhone App 相互承認要求</h2>
                    <p><strong>「${email}」</strong> がアプリへのサインインを試行しています。</p>
                    <p>ご本人からの連絡であることを確認した上で、以下の承認コードを<strong>LINE等</strong>でお伝えください。</p>
                    <div style="background-color: #EFF6FF; padding: 15px; border-radius: 6px; text-align: center; font-size: 28px; font-weight: bold; letter-spacing: 6px; color: #1D4ED8; margin: 20px 0; border: 1px dashed #93C5FD;">
                        ${code}
                    </div>
                    <p style="font-size: 13px; color: #6B7280;">※この承認コードの有効期限は<strong>5分間</strong>です。<br>※身に覚えのない場合は絶対にコードを伝えないでください。</p>
                </div>
            `;

            const gasUrl = process.env.GAS_MAIL_URL;
            let delivered = false;
            if (gasUrl)
            {
                try
                {
                    const gasRes = await sendMailViaGas(gasUrl, {
                        to: targetEmail,
                        subject: mailSubject,
                        text: mailText,
                        html: mailHtml
                    });
                    delivered = Boolean(gasRes && gasRes.success !== false);
                }
                catch (gasErr)
                {
                    console.warn('[GAS Mail Error] メール送信失敗:', gasErr.message);
                }
            }

            if (!delivered)
            {
                const transporter = createMailTransporter();
                if (transporter)
                {
                    try
                    {
                        await transporter.sendMail({
                            from: `"CellPhone App 相互承認" <${process.env.GMAIL_USER}>`,
                            to: targetEmail,
                            subject: mailSubject,
                            text: mailText,
                            html: mailHtml
                        });
                        delivered = true;
                        console.log(`[Cross-Auth OTP Email] SMTP送信完了: ${maskedTarget}`);
                    }
                    catch (smtpErr)
                    {
                        console.warn('[SMTP Mail Error] メール送信失敗:', smtpErr.message);
                    }
                }
            }

            if (delivered)
            {
                return sendJson(res, 200, {
                    success: true,
                    message: `承認コードを「${maskedTarget}」宛てに送信しました。\n相手の方からLINE等でコードを受け取ってください。`,
                    targetNotice: maskedTarget
                });
            }

            otpStore.delete(email);
            emailOtpCooldownTracker.delete(email);
            const statusCode = (gasUrl || createMailTransporter()) ? 502 : 500;
            const errMsg = statusCode === 502
                ? '承認コードメールの送信に失敗しました。しばらく待ってから再試行してください。'
                : 'メール送信設定が未構成のため認証コードを発行できません。管理者へお問い合わせください。';
            return sendJson(res, statusCode, { success: false, error: errMsg });
        }
        catch (err)
        {
            if (email)
            {
                otpStore.delete(email);
                emailOtpCooldownTracker.delete(email);
            }
            console.error('[OTP Send Error]', err);
            return sendJson(res, 500, { success: false, error: '認証コード送信中にエラーが発生しました' });
        }
    }

    // [API 2.2] 端末暗号鍵による自己完結・即時ログイン: POST /api/auth/verify-device-key
    if (req.method === 'POST' && url === '/api/auth/verify-device-key')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const body = await parseJsonBody(req, 32 * 1024);
            const email = (body.email || '').trim().toLowerCase();
            const deviceUid = (body.deviceUid || '').trim();
            const devicePubKey = (body.devicePubKey || '').trim();
            const signature = (body.signature || '').trim();
            const timestamp = Number(body.timestamp) || 0;
            const nonce = (body.nonce || '').trim();
            const idToken = (body.idToken || '').trim();
            const incomingSessionToken = extractBearerToken(req) || (body.sessionToken || '').trim();

            if (!email || !deviceUid || !devicePubKey || !signature || !timestamp || !nonce)
            {
                return sendJson(res, 400, { success: false, error: '認証パラメータが不足しています' });
            }

            const emailHash = validateSignedDeviceAuthEnvelope(res, { email, deviceUid, timestamp, nonce });
            if (!emailHash) { return true; }

            const sigData = `DEVICE_KEY_AUTH:${email}:${deviceUid}:${timestamp}:${nonce}`;
            if (!verifyEcdsaSignature(devicePubKey, sigData, signature))
            {
                return sendJson(res, 401, { success: false, error: '端末の暗号鍵署名が一致しません' });
            }

            if (isDeviceUidOwnedByAnotherEmail(deviceUid, email))
            {
                console.warn(`[Device Key Auth Blocked] 他アカウント所有UIDとの重複を遮断: ${maskEmail(email)} (UID: ${deviceUid})`);
                return sendJson(res, 409, { success: false, error: 'この端末識別子は別アカウントに紐づいています' });
            }

            const registeredRec = phoneStore.get(email);
            const incomingCleanPub = devicePubKey.replace(/\s+/g, '');
            const existingCleanPub = registeredRec?.devicePubKey ? registeredRec.devicePubKey.trim().replace(/\s+/g, '') : '';
            const isExactMatch = Boolean(existingCleanPub && existingCleanPub === incomingCleanPub && registeredRec?.deviceUid === deviceUid);

            if (!isExactMatch)
            {
                // VULN-02是正: 登録済み公開鍵がある場合のidToken単独上書きを即時遮断し、環境変数で初回未登録分もOTP必須へ移行可能にする
                const hasSessionProof = hasValidEmailSession(incomingSessionToken, deviceUid, emailHash);
                const requireOtpOnKeyChange = (process.env.REQUIRE_OTP_ON_KEY_CHANGE || '').trim().toLowerCase() === 'true';
                const allowIdTokenInitialBind = !existingCleanPub && !requireOtpOnKeyChange;
                const hasGoogleProof = !hasSessionProof && allowIdTokenInitialBind && idToken
                    ? await verifyGoogleIdToken(idToken, email)
                    : false;
                if (!hasSessionProof && !hasGoogleProof)
                {
                    const rejectCode = (existingCleanPub || requireOtpOnKeyChange) ? 'DEVICE_OTP_REQUIRED' : 'DEVICE_AUTH_REQUIRED';
                    console.warn(`[Device Key Auth Rejected] 未承認または鍵不一致の端末ログイン試行を遮断 (${rejectCode}): ${maskEmail(email)} (UID: ${deviceUid})`);
                    return sendJson(res, 401, {
                        success: false,
                        code: rejectCode,
                        error: rejectCode === 'DEVICE_OTP_REQUIRED'
                            ? '端末鍵が登録済みと一致しないか変更されたため、相互承認OTP認証が必要です'
                            : '端末鍵の登録・更新には有効なセッションまたはOTP承認が必要です'
                    });
                }
                if (!existingCleanPub)
                {
                    console.log(`[Device Key Auth] ${hasGoogleProof ? '初回Google IDToken' : '有効Session'}により端末公開鍵を安全に登録: ${maskEmail(email)} (UID: ${deviceUid})`);
                    phoneStore.set(email, { ...(registeredRec || {}), deviceUid, devicePubKey, linkedAt: Date.now() });
                    savePhoneStore();
                }
                else
                {
                    // VULN-31是正: 登録済み公開鍵がある場合のsessionToken単独による恒久上書きを禁止（稼働中端末の強制ログアウト防止のためセッション維持応答のみ返す）
                    console.warn(`[Device Key Auth] 既存公開鍵保護のためsessionToken単独での鍵上書きをスキップ: ${maskEmail(email)} (UID: ${deviceUid})`);
                }
            }

            recordAuthNonce(nonce);
            const { sessionToken, expiresAt } = issueAndStoreSession(email, deviceUid);
            const keyUpdateSkipped = Boolean(!isExactMatch && existingCleanPub);

            console.log(`[Device Key Auth Success] 端末暗号鍵による自己完結ログイン成功: ${maskEmail(email)} (UID: ${deviceUid})`);
            return sendJson(res, 200, {
                success: true,
                sessionToken,
                email,
                expiresAt,
                keyUpdateSkipped,
                vaultVersionSupported: 4,
                message: '端末の暗号鍵で本人確認が完了しました'
            });
        }
        catch (err)
        {
            console.error('[Device Key Auth Error]', err);
            return sendJson(res, 500, { success: false, error: '内部認証エラーが発生しました' });
        }
    }

    // [API 2] OTP検証: POST /api/auth/verify-otp
    if (req.method === 'POST' && url === '/api/auth/verify-otp')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const body = await parseJsonBody(req, 32 * 1024);
            const email = (body.email || '').trim().toLowerCase();
            const inputCode = (body.code || '').trim();

            const entry = otpStore.get(email);
            if (!entry)
            {
                return sendJson(res, 400, { success: false, error: '認証コードが発行されていないか、有効期限が切れています' });
            }
            if (entry.expiresAt < Date.now())
            {
                otpStore.delete(email);
                return sendJson(res, 400, { success: false, error: '認証コードの有効期限が切れました。再送信してください' });
            }

            entry.attempts++;
            if (entry.attempts > 5)
            {
                otpStore.delete(email);
                return sendJson(res, 429, { success: false, error: '認証試行回数の上限を超えました。コードを再発行してください' });
            }
            if (!/^\d{6}$/.test(inputCode) || !/^\d{6}$/.test(entry.code))
            {
                return sendJson(res, 400, { success: false, error: '認証コードは6桁の数字です' });
            }

            const codeMatch = crypto.timingSafeEqual(Buffer.from(entry.code, 'utf8'), Buffer.from(inputCode, 'utf8'));
            if (!codeMatch)
            {
                return sendJson(res, 400, { success: false, error: '認証コードが一致しません' });
            }

            const deviceUid = (body.deviceUid || '').trim();
            const devicePubKey = (body.devicePubKey || '').trim();
            if (!DEVICE_UID_STRICT_REGEX.test(deviceUid))
            {
                return sendJson(res, 400, { success: false, error: '端末固有識別子(deviceUid)が不正です' });
            }
            if (isDeviceUidOwnedByAnotherEmail(deviceUid, email))
            {
                return sendJson(res, 409, { success: false, error: 'この端末識別子は別アカウントに紐づいています' });
            }

            const existingRec = phoneStore.get(email) || {};
            const requireOtpKeyProof = (process.env.REQUIRE_OTP_KEY_PROOF || 'true').trim().toLowerCase() !== 'false';
            const isUidSwitchWithoutKey = Boolean(existingRec.deviceUid && existingRec.deviceUid !== deviceUid && !devicePubKey);
            if ((requireOtpKeyProof && !devicePubKey) || isUidSwitchWithoutKey)
            {
                return sendJson(res, 400, { success: false, error: '端末公開鍵(devicePubKey)と鍵所持証明が必要です' });
            }

            if (devicePubKey || requireOtpKeyProof)
            {
                const keyProof = verifyOtpKeyOwnershipProof(email, deviceUid, inputCode, body);
                if (!keyProof.ok)
                {
                    return sendJson(res, keyProof.status, { success: false, error: keyProof.error });
                }
                if (keyProof.usedLegacyNoSig)
                {
                    console.warn(`[OTP Auth Note] 署名なし旧クライアント互換による端末鍵登録: ${maskEmail(email)} (UID: ${deviceUid})`);
                }
            }

            otpStore.delete(email);

            if (devicePubKey)
            {
                const cleanExisting = (existingRec.devicePubKey || '').trim().replace(/\s+/g, '');
                if (cleanExisting && cleanExisting !== devicePubKey.replace(/\s+/g, ''))
                {
                    console.warn(`[Device Key Changed via OTP] 既存公開鍵をOTP承認により更新: ${maskEmail(email)} (UID: ${deviceUid})`);
                }
                phoneStore.set(email, { ...existingRec, deviceUid, devicePubKey, linkedAt: Date.now() });
                savePhoneStore();
                console.log(`[Device Registered via OTP] 端末情報(公開鍵)を自動紐づけ保存完了: ${maskEmail(email)} (UID: ${deviceUid})`);
            }

            const { sessionToken, expiresAt } = issueAndStoreSession(email, deviceUid);
            console.log(`[Auth Success] 認証完了: ${maskEmail(email)} (端末: ${deviceUid}) -> ステートレスHMACセッショントークン発行`);
            return sendJson(res, 200, {
                success: true,
                sessionToken,
                email,
                expiresAt,
                vaultVersionSupported: 4
            });
        }
        catch (err)
        {
            console.error('[OTP Verify Error]', err);
            return sendJson(res, 500, { success: false, error: '内部認証処理エラーが発生しました' });
        }
    }

    // [API 2.3] 端末とGoogleアカウントの紐づけ登録: POST /api/auth/link-device
    if (req.method === 'POST' && url === '/api/auth/link-device')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const body = await parseJsonBody(req, 32 * 1024);
            const email = (body.email || '').trim().toLowerCase();
            const deviceUid = (body.deviceUid || '').trim();
            const devicePubKey = (body.devicePubKey || '').trim();
            const signature = (body.signature || '').trim();
            const timestamp = Number(body.timestamp) || 0;
            const nonce = (body.nonce || '').trim();
            const idToken = (body.idToken || '').trim();
            const sessionToken = extractBearerToken(req) || (body.sessionToken || '').trim();

            if (!email || !deviceUid || !devicePubKey || !signature || !timestamp || !nonce)
            {
                return sendJson(res, 400, { success: false, error: '認証パラメータが不足しています' });
            }

            const emailHash = validateSignedDeviceAuthEnvelope(res, { email, deviceUid, timestamp, nonce });
            if (!emailHash) { return true; }

            const sigData = `DEVICE_LINK:${email}:${deviceUid}:${timestamp}:${nonce}`;
            if (!verifyEcdsaSignature(devicePubKey, sigData, signature))
            {
                return sendJson(res, 401, { success: false, error: '端末の電子署名検証に失敗しました' });
            }

            if (isDeviceUidOwnedByAnotherEmail(deviceUid, email))
            {
                return sendJson(res, 409, { success: false, error: 'この端末識別子は別アカウントに紐づいています' });
            }

            const registeredRec = phoneStore.get(email);
            const existingCleanPub = registeredRec?.devicePubKey ? registeredRec.devicePubKey.trim().replace(/\s+/g, '') : '';
            const incomingCleanPub = devicePubKey.replace(/\s+/g, '');
            const isExactMatch = Boolean(existingCleanPub && existingCleanPub === incomingCleanPub && registeredRec?.deviceUid === deviceUid);
            const hasValidSessionForEmail = hasValidEmailSession(sessionToken, deviceUid, emailHash);
            const requireOtpOnKeyChange = (process.env.REQUIRE_OTP_ON_KEY_CHANGE || '').trim().toLowerCase() === 'true';
            const allowIdTokenInitialBind = (!existingCleanPub && !requireOtpOnKeyChange) || isExactMatch;
            const hasValidGoogleIdToken = !hasValidSessionForEmail && allowIdTokenInitialBind && idToken
                ? await verifyGoogleIdToken(idToken, email)
                : false;
            if (!hasValidSessionForEmail && !hasValidGoogleIdToken)
            {
                const rejectCode = ((existingCleanPub && !isExactMatch) || requireOtpOnKeyChange) ? 'DEVICE_OTP_REQUIRED' : 'DEVICE_AUTH_REQUIRED';
                console.warn(`[Device Link Blocked] 未承認での端末鍵登録・更新試行を遮断 (${rejectCode}): ${maskEmail(email)} (UID: ${deviceUid})`);
                return sendJson(res, 401, {
                    success: false,
                    code: rejectCode,
                    error: rejectCode === 'DEVICE_OTP_REQUIRED'
                        ? '登録済み端末鍵の上書きには相互承認OTPによる本人確認が必要です'
                        : '端末の紐づけには有効なセッションまたはOTP承認が必要です'
                });
            }

            recordAuthNonce(nonce);
            const keyUpdateSkipped = Boolean(existingCleanPub && !isExactMatch);
            if (!keyUpdateSkipped)
            {
                phoneStore.set(email, { ...(registeredRec || {}), deviceUid, devicePubKey, linkedAt: Date.now() });
                savePhoneStore();
                console.log(`[Device Link Success] 端末とGoogleアカウントを正常に紐づけました: ${maskEmail(email)} (UID: ${deviceUid})`);
            }
            else
            {
                // VULN-31是正: 登録済み公開鍵がある場合のsessionToken単独での恒久上書きを防止（OTP承認時のみ更新）
                console.warn(`[Device Link] 既存公開鍵保護のためsessionToken単独での鍵上書きをスキップ: ${maskEmail(email)} (UID: ${deviceUid})`);
            }

            return sendJson(res, 200, {
                success: true,
                keyUpdateSkipped,
                vaultVersionSupported: 4,
                message: keyUpdateSkipped
                    ? '現在のセッションを確認しました（端末鍵の変更にはOTP承認が必要です）'
                    : '端末とGoogleアカウントを正常に紐づけました。次回からワンタップで即時ログインできます。'
            });
        }
        catch (e)
        {
            console.error('[Device Link Error]', e);
            return sendJson(res, 500, { success: false, error: '端末紐づけ処理中にサーバーエラーが発生しました' });
        }
    }

    // [API 2.5] ログアウト: POST /api/auth/logout
    if (req.method === 'POST' && url === '/api/auth/logout')
    {
        await ensureRemoteStoresLoaded();
        const token = extractBearerToken(req);
        if (token && isValidSession(token, undefined, false))
        {
            const sess = resolveActiveSession(token);
            if (sess && sess.deviceUid && fcmTokenStore.delete(sess.deviceUid))
            {
                saveFcmTokens();
            }
            revokeSessionToken(token);
            if (sess) { runLogoutHooks(sess); }
            console.log('[Auth Logout] セッショントークン・FCM登録を完全失効させました');
        }
        return sendJson(res, 200, { success: true, message: 'ログアウトしました' });
    }

    // [API 2.6] セッショントークン裏更新: POST /api/auth/refresh
    if (req.method === 'POST' && url === '/api/auth/refresh')
    {
        if (!(await requireRemoteAuthStoresReady(res))) { return true; }
        const token = extractBearerToken(req);
        const deviceUid = (req.headers['x-device-uid'] || '').trim();
        if (token && isTokenAlreadyRefreshed(token))
        {
            return sendJson(res, 401, { success: false, error: 'このトークンは既に更新済みです' });
        }
        if (token && isValidSession(token, deviceUid, true))
        {
            const session = resolveActiveSession(token);
            if (!session)
            {
                return sendJson(res, 401, { success: false, error: 'セッション情報の復元に失敗しました' });
            }

            const effUid = session.deviceUid || deviceUid;
            const originCreatedAt = session.createdAt || Date.now();
            markTokenRefreshed(token, 5 * 60 * 1000);
            revokeSessionToken(token, 5 * 60 * 1000);

            const { sessionToken: newToken, expiresAt: newExpiresAt } = issueAndStoreSession(session.email, effUid, originCreatedAt);
            return sendJson(res, 200, {
                success: true,
                message: 'セッションを3日間自動延長しました',
                sessionToken: newToken,
                expiresAt: newExpiresAt
            });
        }
        return sendJson(res, 401, { success: false, error: 'セッションが無効または失効しています' });
    }

    // [API 2.7] サーバー再起動・更新時の認証済みセッション自動復旧 ＆ 鍵交換: POST /api/auth/rebind-session, /api/auth/rekey
    if (req.method === 'POST' && (url === '/api/auth/rebind-session' || url === '/api/auth/rekey'))
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const body = await parseJsonBody(req, 32 * 1024);
            const email = (body.email || '').trim().toLowerCase();
            const deviceUid = (body.deviceUid || '').trim();
            const oldToken = extractBearerToken(req) || (body.sessionToken || '').trim();
            const devicePubKey = (body.devicePubKey || '').trim();
            const timestamp = Number(body.timestamp) || 0;
            const nonce = (body.nonce || '').trim();
            const signature = (body.signature || '').trim();

            if (!email || !DEVICE_UID_STRICT_REGEX.test(deviceUid))
            {
                return sendJson(res, 400, { success: false, error: 'パラメータが不正です' });
            }

            const emailHash = sha256(email);
            if (!ALLOWED_EMAIL_HASHES.has(emailHash))
            {
                return sendJson(res, 403, { success: false, error: '未許可アカウントです' });
            }

            if (isDeviceUidOwnedByAnotherEmail(deviceUid, email))
            {
                console.warn(`[Session Rebind Blocked] 他アカウント所有UIDへの再バインド試行を遮断: ${maskEmail(email)} (UID: ${deviceUid})`);
                return sendJson(res, 409, { success: false, error: 'この端末識別子は別アカウントに紐づいています' });
            }

            if ((devicePubKey || signature) && (!timestamp || !NONCE_FORMAT_REGEX.test(nonce)))
            {
                return sendJson(res, 400, { success: false, error: 'タイムスタンプまたはNonceが不正です' });
            }
            if (timestamp && !isFreshAuthTimestamp(timestamp))
            {
                console.warn(`[Security Block] セッション再バインドのTimestamp期限切れ: ${timestamp}`);
                return sendJson(res, 401, { success: false, error: 'リクエストの有効期限が切れています' });
            }
            if (nonce && seenAuthNonces.has(nonce))
            {
                console.warn(`[Security Block] セッション再バインドのNonceリプレイを遮断: ${nonce}`);
                return sendJson(res, 401, { success: false, error: 'リプレイ攻撃が検出されました' });
            }

            let signatureVerified = false;
            const incomingCleanPub = devicePubKey.replace(/\s+/g, '');
            if (devicePubKey && signature)
            {
                const sigData = `${email}:${deviceUid}:${oldToken}:${timestamp}:${nonce}`;
                if (!verifyEcdsaSignature(devicePubKey, sigData, signature))
                {
                    console.warn(`[Security Block] セッション再バインドの端末電子署名不一致: uid=${deviceUid}`);
                    return sendJson(res, 401, { success: false, error: '端末の電子署名検証に失敗しました' });
                }
                signatureVerified = true;
            }

            let ownerVerified = false;
            let existingSession = null;
            let oldTokenVerified = false;

            const registeredPhoneRec = phoneStore.get(email);
            const expectedCleanPub = registeredPhoneRec?.devicePubKey ? registeredPhoneRec.devicePubKey.trim().replace(/\s+/g, '') : '';
            if (signatureVerified && expectedCleanPub && expectedCleanPub === incomingCleanPub && registeredPhoneRec?.deviceUid === deviceUid)
            {
                ownerVerified = true;
                console.log(`[Session Auto-Heal] 登録端末のECDSA電子署名・UID一致によりセッション自己治癒更新を認可: ${maskEmail(email)} (UID: ${deviceUid})`);
            }

            if (oldToken && !isTokenRevoked(oldToken) && !isTokenAlreadyRefreshed(oldToken))
            {
                existingSession = isValidSession(oldToken, deviceUid, false)
                    ? activeSessions.get(oldToken)
                    : (oldToken.startsWith('st1.') ? verifyAndRestoreStatelessToken(oldToken) : null);

                if (existingSession)
                {
                    const existingEmailHash = existingSession.emailHash || sha256(existingSession.email || '');
                    if ((!existingEmailHash || existingEmailHash === emailHash) && existingSession.deviceUid === deviceUid)
                    {
                        ownerVerified = true;
                        oldTokenVerified = true;
                    }
                }
            }

            if (!ownerVerified)
            {
                console.warn(`[Security Block] 不正署名または所有者が異なるトークンでの再バインドを遮断: uid=${deviceUid}`);
                return sendJson(res, 401, { success: false, error: 'セッションの署名検証に失敗したか、所有者情報が一致しません。再ログインしてください' });
            }

            if (signatureVerified && nonce) { recordAuthNonce(nonce); }
            if (oldToken && oldTokenVerified)
            {
                markTokenRefreshed(oldToken, 5 * 60 * 1000);
                revokeSessionToken(oldToken, 5 * 60 * 1000);
            }

            const originCreatedAt = oldTokenVerified && existingSession?.createdAt ? existingSession.createdAt : Date.now();
            const { sessionToken: newToken, expiresAt } = issueAndStoreSession(email, deviceUid, originCreatedAt);

            console.log(`[Session Rebind] 認証済みセッションを安全に更新: ${maskEmail(email)} (UID: ${deviceUid})`);
            return sendJson(res, 200, {
                success: true,
                sessionToken: newToken,
                expiresAt
            });
        }
        catch (err)
        {
            console.error('[Session Rebind Error]', err);
            return sendJson(res, 500, { success: false, error: 'セッション再バインド中にサーバーエラーが発生しました' });
        }
    }

    // [API 3] FCMデバイストークン登録: POST /api/user/fcm-token
    if (req.method === 'POST' && url === '/api/user/fcm-token')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const body = await parseJsonBody(req, 32 * 1024);
            const userId = typeof body.userId === 'string' ? body.userId.trim() : '';
            const reqEmail = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
            const fcmToken = typeof body.fcmToken === 'string' ? body.fcmToken.trim() : '';
            const token = extractBearerToken(req) || (typeof body.token === 'string' ? body.token.trim() : '');

            if (!isValidUidFormat(userId) || fcmToken.length < 10 || fcmToken.length > 4096 || /[\r\n\0]/.test(fcmToken))
            {
                return sendJson(res, 400, { success: false, error: 'userIdまたはfcmTokenの形式が不正です' });
            }

            if (!token || !isValidSession(token, userId))
            {
                console.warn(`[Security Block] 未認証または不正トークンによるFCM登録を拒絶: ${userId}`);
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }

            const sess = resolveActiveSession(token);
            const sessEmail = (sess?.email || '').trim().toLowerCase();
            if (reqEmail && sessEmail && reqEmail !== sessEmail)
            {
                console.warn(`[Security Block] FCM登録のメールアドレス不一致を拒絶: uid=${userId}`);
                return sendJson(res, 403, { success: false, error: 'アカウント情報がセッションと一致しません' });
            }
            const effEmail = sessEmail || reqEmail;

            enforceMapSizeCap(fcmTokenStore, 5000);
            fcmTokenStore.set(userId, { fcmToken, email: effEmail, updatedAt: Date.now() });
            saveFcmTokens();
            console.log(`[FCM Token] 登録成功: ${userId} (${maskEmail(effEmail)}) -> ${fcmToken.slice(0, 15)}...`);

            return sendJson(res, 200, { success: true });
        }
        catch (err)
        {
            console.error('[FCM Token Error]', err);
            return sendJson(res, 500, { success: false, error: 'FCMトークン登録中にサーバーエラーが発生しました' });
        }
    }

    return false;
}

module.exports = {
    handleAuthRoutes
};

return module.exports;
})({ exports: {} }, {});

// ==================== [Module: ./modules/httpKarexAuthRoutes.js] ====================
__internalModules['./modules/httpKarexAuthRoutes'] = (function(module, exports) {
// 変更日時：2026年12月07日 12時30分
// [サーバーモジュール] KareX (second-onl) Firebase Custom Token ＆ Supabase User JWT 認証ブリッジAPI (SEC-14 / AUD-05 / AUD-09 / VULN-17)

const crypto = require('crypto');
const {
    KAREX_ALLOWED_EMAIL_HASHES,
    resolveKarexPairMapping,
    requireRemoteAuthStoresReady,
    isValidSession,
    resolveActiveSession,
    extractBearerToken,
    registerLogoutHook,
    sha256,
    parseJsonBody,
    sendJson
} = __requireModule('./modules/stateStore');

let karexAdminApp = null;

// second-onl Firebase Admin インスタンスの遅延初期化
function getKarexFirebaseAdminApp()
{
    if (karexAdminApp) { return karexAdminApp; }
    const rawJson = (process.env.KAREX_FIREBASE_SERVICE_ACCOUNT || '').trim();
    if (!rawJson) { return null; }

    try
    {
        const admin = require('firebase-admin');
        const appName = 'karex-second-onl';
        const existing = admin.apps.find(a => a && a.name === appName);
        if (existing)
        {
            karexAdminApp = existing;
            return karexAdminApp;
        }
        const sa = JSON.parse(rawJson);
        karexAdminApp = admin.initializeApp({ credential: admin.credential.cert(sa) }, appName);
        console.log('[KareX Auth] second-onl Firebase Admin 初期化完了');
        return karexAdminApp;
    }
    catch (err)
    {
        console.warn('[KareX Auth] second-onl Firebase Admin 初期化失敗:', err.message);
        return null;
    }
}

// Base64URL エンコードヘルパー
function toBase64Url(input)
{
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
    return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

// KareX UID から決定論的UUID文字列を生成 (Supabase auth.uid() の uuid キャスト互換)
function deriveDeterministicUuid(karexUid)
{
    const hex = sha256(`KAREX_SUPABASE_UUID_V1:${karexUid}`).slice(0, 32).split('');
    hex[12] = '4';
    const variantNibble = (parseInt(hex[16], 16) & 0x3) | 0x8;
    hex[16] = variantNibble.toString(16);
    const s = hex.join('');
    return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20, 32)}`;
}

// Supabase PostgREST / Realtime 互換の HS256 User JWT 発行
function signKarexSupabaseJwt(mapping, emailHash, expiresInSec = 3600)
{
    const secret = (process.env.KAREX_SUPABASE_JWT_SECRET || process.env.SUPABASE_JWT_SECRET || '').trim();
    if (!secret) { return ''; }

    const nowSec = Math.floor(Date.now() / 1000);
    const header = { alg: 'HS256', typ: 'JWT' };
    const payload = {
        aud: 'authenticated',
        role: 'authenticated',
        sub: deriveDeterministicUuid(mapping.uid),
        karex_uid: mapping.uid,
        partner_uid: mapping.partnerUid || '',
        room_id: mapping.roomId,
        email_hash: emailHash,
        iat: nowSec,
        exp: nowSec + expiresInSec
    };

    const headerPart = toBase64Url(JSON.stringify(header));
    const payloadPart = toBase64Url(JSON.stringify(payload));
    const unsignedToken = `${headerPart}.${payloadPart}`;
    const signature = crypto.createHmac('sha256', secret).update(unsignedToken).digest();
    return `${unsignedToken}.${toBase64Url(signature)}`;
}

// KareX 認証トークン配布ルート処理
async function handleKarexAuthRoutes(req, res, url)
{
    let pathname = '';
    try
    {
        pathname = new URL(url, 'http://localhost').pathname;
    }
    catch (e)
    {
        return false;
    }

    if (req.method !== 'POST' || pathname !== '/api/karex/auth-tokens')
    {
        return false;
    }

    try
    {
        if (!(await requireRemoteAuthStoresReady(res))) { return true; }
        // ボディ読み込み前にBearerトークンを先行検証し、未認証5MB読込DoSを遮断
        const token = extractBearerToken(req);
        if (!token || !isValidSession(token, undefined, false))
        {
            return sendJson(res, 401, { success: false, error: '有効な認証セッションが必要です' });
        }

        const body = await parseJsonBody(req, 64 * 1024);
        const deviceUid = (body.deviceUid || req.headers['x-device-uid'] || '').trim();

        if (!deviceUid || !isValidSession(token, deviceUid))
        {
            return sendJson(res, 401, { success: false, error: '有効な認証セッションが必要です' });
        }

        const sess = resolveActiveSession(token);
        const sessEmail = (sess?.email || '').trim().toLowerCase();
        const emailHash = sess?.emailHash || (sessEmail ? sha256(sessEmail) : '');
        if (!emailHash || !KAREX_ALLOWED_EMAIL_HASHES.has(emailHash))
        {
            return sendJson(res, 403, { success: false, error: 'KareX 利用権限がありません' });
        }

        const mapping = resolveKarexPairMapping(emailHash);
        if (!mapping)
        {
            return sendJson(res, 403, { success: false, error: 'KareX ペア情報が登録されていません' });
        }

        let firebaseCustomToken = '';
        const kApp = getKarexFirebaseAdminApp();
        if (kApp)
        {
            try
            {
                firebaseCustomToken = await kApp.auth().createCustomToken(mapping.uid, {
                    room_id: mapping.roomId,
                    email_hash: emailHash,
                    karex_role: 'member'
                });
            }
            catch (fbErr)
            {
                console.warn('[KareX Auth] Custom Token 発行失敗:', fbErr.message);
            }
        }

        const expiresInSec = 900;
        const supabaseJwt = signKarexSupabaseJwt(mapping, emailHash, expiresInSec);
        const rawReqCustom = (process.env.KAREX_REQUIRE_CUSTOM_TOKEN || '').trim().toLowerCase();
        const requireCustomToken = rawReqCustom ? ['1', 'true'].includes(rawReqCustom) : Boolean(kApp);

        if (requireCustomToken && !firebaseCustomToken)
        {
            return sendJson(res, 503, { success: false, requireCustomToken: true, error: 'Firebase Custom Token の発行に失敗しました。サーバー設定を確認してください' });
        }

        return sendJson(res, 200, {
            success: true,
            uid: mapping.uid,
            partnerUid: mapping.partnerUid,
            roomId: mapping.roomId,
            myHomeLat: mapping.myHomeLat || 0,
            myHomeLng: mapping.myHomeLng || 0,
            partnerHomeLat: mapping.partnerHomeLat || 0,
            partnerHomeLng: mapping.partnerHomeLng || 0,
            firebaseCustomToken,
            supabaseJwt,
            supabaseExpiresIn: expiresInSec,
            customTokenAvailable: Boolean(firebaseCustomToken),
            supabaseJwtAvailable: Boolean(supabaseJwt),
            requireCustomToken
        });
    }
    catch (err)
    {
        console.error('[KareX Auth Error]', err.message);
        const status = err && err.statusCode === 413 ? 413 : 500;
        return sendJson(res, status, { success: false, error: 'KareX認証トークン生成に失敗しました' });
    }
}

// AUD-15是正: SpecWaveログアウト時にKareX側Firebaseリフレッシュトークンも失効させるフック登録
registerLogoutHook(async (sess) =>
{
    const emailHash = sess?.emailHash || (sess?.email ? sha256(sess.email) : '');
    if (!emailHash || !KAREX_ALLOWED_EMAIL_HASHES.has(emailHash)) { return; }
    const mapping = resolveKarexPairMapping(emailHash);
    const kApp = getKarexFirebaseAdminApp();
    if (mapping && mapping.uid && kApp)
    {
        try
        {
            await kApp.auth().revokeRefreshTokens(mapping.uid);
            console.log('[KareX Auth] ログアウト連動でFirebaseリフレッシュトークンを失効しました');
        }
        catch (e)
        {
            console.warn('[KareX Auth] リフレッシュトークン失効スキップ:', e.message);
        }
    }
});

module.exports = { handleKarexAuthRoutes };

return module.exports;
})({ exports: {} }, {});

// ==================== [Module: ./modules/httpVaultRoutes.js] ====================
__internalModules['./modules/httpVaultRoutes'] = (function(module, exports) {
// 変更日時：2026年12月07日 12時30分
// [サーバーモジュール] 認証必須アカウントVaultプロキシ・チャット差分チャンク保管・鍵ラップシークレット配布HTTPルート

const {
    ALLOWED_EMAIL_HASHES,
    phoneStore,
    seenAuthNonces,
    NONCE_FORMAT_REGEX,
    isFreshAuthTimestamp,
    recordAuthNonce,
    verifyEcdsaSignature,
    vaultDataStore,
    saveVaultDataStore,
    chatChunkFallbackStore,
    saveChatChunkFallbackStore,
    getOrCreateVaultSecretB64,
    isVaultV5Cipher,
    isAccountVaultV5Active,
    isVaultV5Purged,
    purgeVaultSecret,
    requireRemoteAuthStoresReady,
    isSupabaseServiceReady,
    supabaseServiceUpsert,
    supabaseServiceSelect,
    supabaseServiceScrub,
    enforceMapSizeCap,
    isValidSession,
    resolveActiveSession,
    extractBearerToken,
    maskEmail,
    sha256,
    parseJsonBody,
    sendJson
} = __requireModule('./modules/stateStore');

const MAX_VAULT_PAYLOAD_BYTES = 10 * 1024 * 1024;
const MAX_CHUNK_PAYLOAD_BYTES = 5 * 1024 * 1024;
const MAX_CHUNK_INDEX_BYTES = 1 * 1024 * 1024;
const MAX_BATCH_CHUNK_COUNT = 24;
const MAX_BATCH_TOTAL_RESPONSE_BYTES = 20 * 1024 * 1024;
const CHUNK_ID_REGEX = /^20[2-9]\d-(?:0[1-9]|1[0-2])(?:_p[1-9]\d{0,2})?$/;
const chunkWriteRateMap = new Map();
const chunkBatchRateMap = new Map();

// AUD-09 & VULN-17是正: リモート失効ストア復元完了を確認した上でBearerトークンを先行検証
async function preAuthenticateBearer(req, res)
{
    if (!(await requireRemoteAuthStoresReady(res))) { return false; }
    const token = extractBearerToken(req);
    if (!token || !isValidSession(token, undefined, false))
    {
        sendJson(res, 401, { success: false, error: '有効な認証セッションが必要です' });
        return false;
    }
    return true;
}

// チャンクバッチ取得レートリミット (60秒間に最大20回まで)
function isChunkBatchRateLimited(emailHash)
{
    const now = Date.now();
    const rec = chunkBatchRateMap.get(emailHash);
    if (!rec || now - rec.windowStart > 60000)
    {
        enforceMapSizeCap(chunkBatchRateMap, 1000);
        chunkBatchRateMap.set(emailHash, { windowStart: now, count: 1 });
        return false;
    }
    rec.count += 1;
    return rec.count > 20;
}

// セッション保有者・端末UID・メールアドレスの一致を検証
const vaultSyncRateMap = new Map();

function isVaultSyncPreRateLimited(key)
{
    if (!key) { return false; }
    const now = Date.now();
    const rec = vaultSyncRateMap.get(key);
    if (!rec || now - rec.windowStart > 60000)
    {
        if (!vaultSyncRateMap.has(key) && vaultSyncRateMap.size >= 1000)
        {
            const oldest = vaultSyncRateMap.keys().next().value;
            if (oldest !== undefined) { vaultSyncRateMap.delete(oldest); }
        }
        vaultSyncRateMap.set(key, { windowStart: now, count: 1 });
        return false;
    }
    rec.count += 1;
    return rec.count > 60;
}

function authenticateVaultRequest(req, res, requestedEmail, requestedDeviceUid)
{
    const token = extractBearerToken(req);
    const cleanUid = (requestedDeviceUid || '').trim();
    const cleanEmail = (requestedEmail || '').trim().toLowerCase();

    if (!token || !cleanUid || !/^u_[a-zA-Z0-9]{8,40}$/.test(cleanUid))
    {
        sendJson(res, 401, { success: false, error: '有効な認証セッションと端末UIDが必要です' });
        return null;
    }

    if (!isValidSession(token, cleanUid))
    {
        sendJson(res, 401, { success: false, error: '認証セッションが無効または期限切れです' });
        return null;
    }

    const sess = resolveActiveSession(token);
    if (!sess)
    {
        sendJson(res, 401, { success: false, error: 'セッション情報を確認できませんでした' });
        return null;
    }

    const sessEmail = (sess.email || '').trim().toLowerCase();
    const emailToUse = cleanEmail || sessEmail;
    const emailHash = sha256(emailToUse);
    if (!emailToUse || !ALLOWED_EMAIL_HASHES.has(emailHash))
    {
        sendJson(res, 403, { success: false, error: 'アクセスが許可されていないアカウントです' });
        return null;
    }

    const sessEmailHash = sess.emailHash || sha256(sessEmail);
    if (!sessEmailHash || sessEmailHash !== emailHash)
    {
        console.warn(`[Vault Auth Block] 他アカウントへのVaultアクセス試行を遮断: tokenEmail=${sessEmailHash.slice(0, 8)}, reqEmail=${emailHash.slice(0, 8)}`);
        sendJson(res, 403, { success: false, error: '他アカウントのVaultにはアクセスできません' });
        return null;
    }

    return { email: emailToUse, emailHash, deviceUid: cleanUid };
}

// Vault種別とハッシュから安全な永続レコードIDを生成
function resolveVaultRecordIds(vaultType, email, deviceUid)
{
    const cleanEmail = email.trim().toLowerCase();
    if (vaultType === 'account')
    {
        const accHash = sha256(`CELLPHONE_ACC_RECORD_V1:${cleanEmail}`).slice(0, 40);
        return { v4Id: `cp_v4_acc_${accHash}`, legacyId: `cp_acc_${accHash}`, tag: 'acc_vault_v4' };
    }
    if (vaultType === 'chat')
    {
        const chatHash = sha256(`CELLPHONE_CHAT_BACKUP_V1:${cleanEmail}`).slice(0, 40);
        return { v4Id: `cp_v4_chat_${chatHash}`, legacyId: `cp_chat_${chatHash}`, tag: 'chat_vault_v4' };
    }
    if (vaultType === 'hardware')
    {
        const hwHash = sha256(`CELLPHONE_HW_DIRECT_V4:${cleanEmail}:${deviceUid}`).slice(0, 40);
        return { v4Id: `cp_v4_hw_${hwHash}`, legacyId: null, tag: 'hw_vault_v4' };
    }
    return null;
}

// Vault暗号文の形式検証 (SEC-08 & VULN-03対策: V4/V5許可、V3レガシーのV4/V5領域混入は完全禁止)
function isAllowedCipherFormat(vaultType, payload)
{
    if (typeof payload !== 'string' || !payload || payload.length > MAX_VAULT_PAYLOAD_BYTES)
    {
        return false;
    }
    if (vaultType === 'hardware')
    {
        return payload.startsWith('ENC_HW_V1:') || payload.startsWith('ENC_BK_V4:');
    }
    if (vaultType === 'chat')
    {
        return payload.startsWith('ENC_BK_V5Z:') || payload.startsWith('ENC_BK_V5:') ||
            payload.startsWith('ENC_BK_V4Z:') || payload.startsWith('ENC_BK_V4:');
    }
    return payload.startsWith('ENC_BK_V5:') || payload.startsWith('ENC_BK_V5Z:') ||
        payload.startsWith('ENC_BK_V4:');
}

function isV5Cipher(payload)
{
    return typeof payload === 'string' && (payload.startsWith('ENC_BK_V5:') || payload.startsWith('ENC_BK_V5Z:'));
}

function isV4Cipher(payload)
{
    return typeof payload === 'string' && (payload.startsWith('ENC_BK_V4:') || payload.startsWith('ENC_BK_V4Z:'));
}

// チャット差分チャンク暗号文検証 (GZIP+V5 / V5 / GZIP+V4 / V4 を許可)
function isAllowedChunkCipher(payload, maxBytes)
{
    if (typeof payload !== 'string' || !payload || payload.length > maxBytes)
    {
        return false;
    }
    return payload.startsWith('ENC_BK_V5Z:') || payload.startsWith('ENC_BK_V5:') ||
        payload.startsWith('ENC_BK_V4Z:') || payload.startsWith('ENC_BK_V4:');
}

// チャット差分チャンク用の決定論的レコードIDを解決
function resolveChatChunkRecordIds(email, chunkId)
{
    const cleanEmail = email.trim().toLowerCase();
    const accHash = sha256(`CELLPHONE_CHAT_CHUNK_V1:${cleanEmail}`).slice(0, 32);
    const indexId = `cp_v4_cidx_${accHash}`;
    if (!chunkId)
    {
        return { indexId, chunkRecordId: null };
    }
    const safeChunkKey = chunkId.replace(/-/g, '');
    return { indexId, chunkRecordId: `cp_v4_chk_${accHash}_${safeChunkKey}` };
}

// Supabase直接読み書き (Supabase未設定のローカル環境のみメモリ・暗号化ファイルへフォールバック)
async function readChunkRecord(recordId)
{
    if (isSupabaseServiceReady())
    {
        return await supabaseServiceSelect(recordId);
    }
    const localRec = chatChunkFallbackStore.get(recordId);
    return localRec ? localRec.payload : null;
}

async function writeChunkRecord(recordId, tag, payload)
{
    if (isSupabaseServiceReady())
    {
        const ok = await supabaseServiceUpsert(recordId, tag, payload);
        return { ok, remotePersisted: ok };
    }
    enforceMapSizeCap(chatChunkFallbackStore, 2000);
    chatChunkFallbackStore.set(recordId, { tag, payload, updatedAt: Date.now() });
    saveChatChunkFallbackStore();
    return { ok: true, remotePersisted: false };
}

// チャンク書込レートリミット (60秒間に最大90書込まで許可)
function isChunkWriteRateLimited(emailHash)
{
    const now = Date.now();
    const rec = chunkWriteRateMap.get(emailHash);
    if (!rec || now - rec.windowStart > 60000)
    {
        enforceMapSizeCap(chunkWriteRateMap, 1000);
        chunkWriteRateMap.set(emailHash, { windowStart: now, count: 1 });
        return false;
    }
    rec.count += 1;
    return rec.count > 90;
}

// レガシー単一ファイルバックアップ(cp_v4_chat_*/cp_srv_chat_*)を移行完了後に安全清掃
async function scrubDuplicateChatBlobs(email, deviceUid)
{
    const chatIds = resolveVaultRecordIds('chat', email, deviceUid);
    if (chatIds && chatIds.v4Id)
    {
        vaultDataStore.delete(chatIds.v4Id);
        saveVaultDataStore();
        await supabaseServiceScrub(chatIds.v4Id, '');
    }
    const safeUid = (deviceUid || '').replace(/[^a-zA-Z0-9_-]/g, '_');
    if (safeUid)
    {
        await supabaseServiceScrub(`cp_srv_chat_${safeUid}`, '');
    }
}

// チャットチャンクIndex取得: GET /api/vault/chat-chunks/index
async function handleChatChunkIndexGet(req, res, parsedUrl)
{
    try
    {
        if (!(await requireRemoteAuthStoresReady(res))) { return; }
        const reqEmail = parsedUrl.searchParams.get('email') || '';
        const reqDeviceUid = String(req.headers['x-device-uid'] || parsedUrl.searchParams.get('deviceUid') || '');
        const auth = authenticateVaultRequest(req, res, reqEmail, reqDeviceUid);
        if (!auth) { return; }

        const ids = resolveChatChunkRecordIds(auth.email, null);
        const indexPayload = await readChunkRecord(ids.indexId);
        sendJson(res, 200, { success: true, recordId: ids.indexId, indexPayload: indexPayload || null });
    }
    catch (err)
    {
        console.error('[Chat Chunk Index GET Error]', err.message);
        sendJson(res, 500, { success: false, error: 'チャンクインデックス取得に失敗しました' });
    }
}

// チャットチャンク単体保存: POST /api/vault/chat-chunks
async function handleChatChunkPost(req, res)
{
    try
    {
        if (!(await preAuthenticateBearer(req, res))) { return; }
        const body = await parseJsonBody(req, MAX_CHUNK_PAYLOAD_BYTES + MAX_CHUNK_INDEX_BYTES + 16384);
        const auth = authenticateVaultRequest(req, res, body.email, body.deviceUid);
        if (!auth) { return; }
        if (isChunkWriteRateLimited(auth.emailHash))
        {
            sendJson(res, 429, { success: false, error: 'チャンク保存要求が一時的に集中しています' });
            return;
        }

        const chunkId = typeof body.chunkId === 'string' ? body.chunkId.trim() : '';
        const encryptedPayload = typeof body.encryptedPayload === 'string' ? body.encryptedPayload.trim() : '';
        const indexPayload = typeof body.indexPayload === 'string' ? body.indexPayload.trim() : '';
        if (!CHUNK_ID_REGEX.test(chunkId) || !isAllowedChunkCipher(encryptedPayload, MAX_CHUNK_PAYLOAD_BYTES))
        {
            sendJson(res, 400, { success: false, error: 'チャンクIDまたは暗号文形式が不正です' });
            return;
        }
        if (indexPayload && !isAllowedChunkCipher(indexPayload, MAX_CHUNK_INDEX_BYTES))
        {
            sendJson(res, 400, { success: false, error: 'インデックス暗号文形式が不正です' });
            return;
        }

        const ids = resolveChatChunkRecordIds(auth.email, chunkId);
        if (isV4Cipher(encryptedPayload) || (indexPayload && isV4Cipher(indexPayload)))
        {
            const v5AccountActive = await isAccountVaultV5Active(auth.email);
            const curIndex = (isVaultV5Purged(auth.email) || v5AccountActive) ? null : await readChunkRecord(ids.indexId);
            if (isVaultV5Purged(auth.email) || v5AccountActive || isV5Cipher(curIndex))
            {
                sendJson(res, 409, { success: false, error: 'V5移行済みアカウントへV4チャンクを書き込むことはできません' });
                return;
            }
        }
        const chunkWrite = await writeChunkRecord(ids.chunkRecordId, 'chat_chunk_v4', encryptedPayload);
        if (!chunkWrite.ok)
        {
            sendJson(res, 502, { success: false, error: 'クラウドへのチャンク保存に失敗しました' });
            return;
        }
        if (indexPayload && !(await writeChunkRecord(ids.indexId, 'chat_cidx_v4', indexPayload)).ok)
        {
            sendJson(res, 502, { success: false, error: 'チャンクインデックス保存に失敗しました' });
            return;
        }
        if (body.scrubLegacyChat === true && isSupabaseServiceReady())
        {
            await scrubDuplicateChatBlobs(auth.email, auth.deviceUid);
        }

        console.log(`[Chat Chunk POST] ${chunkId} 保存完了: ${maskEmail(auth.email)} (chars=${encryptedPayload.length})`);
        sendJson(res, 200, { success: true, chunkId, recordId: ids.chunkRecordId, remotePersisted: chunkWrite.remotePersisted });
    }
    catch (err)
    {
        console.error('[Chat Chunk POST Error]', err.message);
        sendJson(res, 500, { success: false, error: 'チャンク保存処理に失敗しました' });
    }
}

// チャットチャンク一括取得: POST /api/vault/chat-chunks/batch
async function handleChatChunkBatchPost(req, res)
{
    try
    {
        if (!(await preAuthenticateBearer(req, res))) { return; }
        const body = await parseJsonBody(req, 256 * 1024);
        const auth = authenticateVaultRequest(req, res, body.email, body.deviceUid);
        if (!auth) { return; }
        if (isChunkBatchRateLimited(auth.emailHash))
        {
            sendJson(res, 429, { success: false, error: 'チャンク一括取得要求が一時的に集中しています' });
            return;
        }

        const rawIds = Array.isArray(body.chunkIds) ? body.chunkIds.slice(0, MAX_BATCH_CHUNK_COUNT) : [];
        const validIds = rawIds.map(v => (typeof v === 'string' ? v.trim() : '')).filter(v => CHUNK_ID_REGEX.test(v));
        const uniqueIds = [...new Set(validIds)];
        if (uniqueIds.length === 0)
        {
            sendJson(res, 200, { success: true, chunks: {} });
            return;
        }

        // AUD-09是正: 24件並列取得による120MB OOM増幅を防ぐため逐次取得＋累積20MB上限を適用
        const chunksObj = {};
        let totalBytes = 0;
        let truncated = false;
        for (const cid of uniqueIds)
        {
            const ids = resolveChatChunkRecordIds(auth.email, cid);
            const payload = await readChunkRecord(ids.chunkRecordId);
            if (!payload) { continue; }
            const payloadBytes = Buffer.byteLength(payload, 'utf8');
            if (totalBytes > 0 && totalBytes + payloadBytes > MAX_BATCH_TOTAL_RESPONSE_BYTES)
            {
                truncated = true;
                break;
            }
            chunksObj[cid] = payload;
            totalBytes += payloadBytes;
        }
        sendJson(res, 200, { success: true, chunks: chunksObj, truncated });
    }
    catch (err)
    {
        console.error('[Chat Chunk Batch Error]', err.message);
        const status = err && err.statusCode === 413 ? 413 : 500;
        sendJson(res, status, { success: false, error: 'チャンク一括取得に失敗しました' });
    }
}

// チャット差分チャンクHTTPルートディスパッチ
async function handleChatChunkRoutes(req, res, pathname, parsedUrl)
{
    if (req.method === 'GET' && pathname === '/api/vault/chat-chunks/index')
    {
        await handleChatChunkIndexGet(req, res, parsedUrl);
        return true;
    }
    if (req.method === 'POST' && pathname === '/api/vault/chat-chunks')
    {
        await handleChatChunkPost(req, res);
        return true;
    }
    if (req.method === 'POST' && pathname === '/api/vault/chat-chunks/batch')
    {
        await handleChatChunkBatchPost(req, res);
        return true;
    }
    return false;
}

// Vault・バックアッププロキシ系HTTPエンドポイントの処理
async function handleVaultRoutes(req, res, url)
{
    let parsedUrl;
    try
    {
        parsedUrl = new URL(url, 'http://localhost');
    }
    catch (e)
    {
        return false;
    }

    const pathname = parsedUrl.pathname;

    if (await handleChatChunkRoutes(req, res, pathname, parsedUrl))
    {
        return true;
    }

    // [API Vault 1] 認証済みクライアント向けアカウント固有ラップシークレット取得 (V5移行済みアカウントには新規鍵発行を抑止)
    if (req.method === 'POST' && pathname === '/api/vault/wrap-key')
    {
        try
        {
            if (!(await preAuthenticateBearer(req, res))) { return true; }
            const body = await parseJsonBody(req, 64 * 1024);
            const auth = authenticateVaultRequest(req, res, body.email, body.deviceUid);
            if (!auth) { return true; }

            if (isVaultV5Purged(auth.email))
            {
                sendJson(res, 200, {
                    success: true,
                    vaultSecretB64: '',
                    version: 5,
                    zeroKnowledge: true
                });
                return true;
            }
            const accIds = resolveVaultRecordIds('account', auth.email, auth.deviceUid);
            const accRec = accIds ? vaultDataStore.get(accIds.v4Id) : null;
            let accPayload = accRec ? accRec.payload : '';
            if (!accPayload && accIds && isSupabaseServiceReady())
            {
                accPayload = await supabaseServiceSelect(accIds.v4Id) || '';
            }
            if (isV5Cipher(accPayload))
            {
                sendJson(res, 200, {
                    success: true,
                    vaultSecretB64: '',
                    version: 5,
                    zeroKnowledge: true
                });
                return true;
            }

            const vaultSecretB64 = await getOrCreateVaultSecretB64(auth.email);
            sendJson(res, 200, {
                success: true,
                vaultSecretB64,
                version: 4
            });
            return true;
        }
        catch (err)
        {
            console.error('[Vault Wrap Key Error]', err.message);
            const status = err && err.message && err.message.includes('復元が一時失敗中') ? 503 : 500;
            sendJson(res, status, { success: false, error: 'ラップ鍵の取得に失敗しました' });
            return true;
        }
    }

    // [API Vault 1.5] VULN-03是正: ゼロ知識V5移行完了後にサーバー保管のV4ラップ秘密鍵を完全消去
    if (req.method === 'POST' && pathname === '/api/vault/v5-purge-server-secret')
    {
        try
        {
            if (!(await preAuthenticateBearer(req, res))) { return true; }
            const body = await parseJsonBody(req, 64 * 1024);
            const auth = authenticateVaultRequest(req, res, body.email, body.deviceUid);
            if (!auth) { return true; }

            // VULN-36是正: 不可逆なV4ラップ鍵消去に登録端末のECDSA署名(鮮度・Nonce付き)を必須化
            const timestamp = Number(body.timestamp) || 0;
            const nonce = typeof body.nonce === 'string' ? body.nonce.trim() : '';
            const signature = typeof body.signature === 'string' ? body.signature.trim() : '';
            if (!isFreshAuthTimestamp(timestamp) || !NONCE_FORMAT_REGEX.test(nonce) || !signature)
            {
                sendJson(res, 400, { success: false, error: 'V5鍵消去には有効な端末署名(timestamp/nonce/signature)が必要です' });
                return true;
            }
            if (seenAuthNonces.has(nonce))
            {
                sendJson(res, 401, { success: false, error: 'リプレイ攻撃が検出されました' });
                return true;
            }
            const regRec = phoneStore.get(auth.email);
            const regPub = regRec?.devicePubKey ? regRec.devicePubKey.trim().replace(/\s+/g, '') : '';
            const purgeSigData = `VAULT_V5_PURGE:${auth.email}:${auth.deviceUid}:${timestamp}:${nonce}`;
            if (!regPub || regRec?.deviceUid !== auth.deviceUid || !verifyEcdsaSignature(regPub, purgeSigData, signature))
            {
                sendJson(res, 401, { success: false, error: '登録端末の電子署名検証に失敗しました' });
                return true;
            }

            if (!(await isAccountVaultV5Active(auth.email)))
            {
                sendJson(res, 409, {
                    success: false,
                    error: 'Account VaultがまだV5形式へ再暗号化されていないためサーバー秘密鍵を保持しています'
                });
                return true;
            }
            const chatIds = resolveVaultRecordIds('chat', auth.email, auth.deviceUid);
            let chatPayload = chatIds ? (vaultDataStore.get(chatIds.v4Id)?.payload || '') : '';
            if (!chatPayload && chatIds && isSupabaseServiceReady())
            {
                chatPayload = await supabaseServiceSelect(chatIds.v4Id) || '';
            }
            const chunkIds = resolveChatChunkRecordIds(auth.email, null);
            const chunkIndexPayload = await readChunkRecord(chunkIds.indexId) || '';
            if ((chatPayload && !isVaultV5Cipher(chatPayload)) || (chunkIndexPayload && !isVaultV5Cipher(chunkIndexPayload)))
            {
                sendJson(res, 409, {
                    success: false,
                    error: 'チャットVaultまたはチャンクがまだV5形式へ再暗号化されていないためサーバー秘密鍵を保持しています'
                });
                return true;
            }

            recordAuthNonce(nonce);
            await purgeVaultSecret(auth.email);
            console.log(`[Vault V5 Purge] サーバー保持V4ラップ秘密鍵を完全消去しました: ${maskEmail(auth.email)}`);
            sendJson(res, 200, { success: true, purged: true, zeroKnowledge: true });
            return true;
        }
        catch (err)
        {
            console.error('[Vault V5 Purge Error]', err.message);
            sendJson(res, 500, { success: false, error: 'V5秘密鍵のサーバー消去処理に失敗しました' });
            return true;
        }
    }

    // [API Vault 2] 暗号化Vault(ENC_BK_V4 / ENC_HW_V1)の保存: POST /api/vault/sync
    if (req.method === 'POST' && pathname === '/api/vault/sync')
    {
        try
        {
            if (!(await preAuthenticateBearer(req, res))) { return true; }
            const preSess = resolveActiveSession(extractBearerToken(req));
            const preEmail = (preSess?.email || '').trim().toLowerCase();
            const preRateKey = preSess?.emailHash || (preEmail ? sha256(preEmail) : '');
            if (preRateKey && isVaultSyncPreRateLimited(preRateKey))
            {
                sendJson(res, 429, { success: false, error: 'Vault同期の要求頻度が高すぎます' });
                return true;
            }
            const body = await parseJsonBody(req, MAX_VAULT_PAYLOAD_BYTES + 8192);
            const auth = authenticateVaultRequest(req, res, body.email, body.deviceUid);
            if (!auth) { return true; }

            const vaultType = (body.vaultType || 'account').trim().toLowerCase();
            const ids = resolveVaultRecordIds(vaultType, auth.email, auth.deviceUid);
            if (!ids)
            {
                sendJson(res, 400, { success: false, error: '不正なvaultType指定です' });
                return true;
            }

            const encryptedPayload = typeof body.encryptedPayload === 'string' ? body.encryptedPayload.trim() : '';
            if (vaultType === 'hardware' && encryptedPayload.length > 64 * 1024)
            {
                sendJson(res, 413, { success: false, error: 'ハードウェアVaultのサイズが上限(64KB)を超えています' });
                return true;
            }
            if (!isAllowedCipherFormat(vaultType, encryptedPayload))
            {
                sendJson(res, 400, { success: false, error: '不正または旧形式のVault暗号文は保存できません' });
                return true;
            }
            if ((vaultType === 'account' || vaultType === 'chat') && isV4Cipher(encryptedPayload))
            {
                let v5AlreadyActive = await isAccountVaultV5Active(auth.email);
                if (!v5AlreadyActive && vaultType === 'chat')
                {
                    const existingLocal = vaultDataStore.get(ids.v4Id)?.payload;
                    v5AlreadyActive = isV5Cipher(existingLocal);
                    if (!v5AlreadyActive && isSupabaseServiceReady())
                    {
                        const existingRemote = await supabaseServiceSelect(ids.v4Id);
                        v5AlreadyActive = isV5Cipher(existingRemote);
                    }
                }
                if (v5AlreadyActive)
                {
                    sendJson(res, 409, { success: false, error: 'V5移行済みアカウントへV4形式で上書きすることはできません' });
                    return true;
                }
            }

            enforceMapSizeCap(vaultDataStore, 5000);
            vaultDataStore.set(ids.v4Id, {
                tag: ids.tag,
                payload: encryptedPayload,
                updatedAt: Date.now()
            });
            saveVaultDataStore();

            let remoteSaved = false;
            if (isSupabaseServiceReady())
            {
                remoteSaved = await supabaseServiceUpsert(ids.v4Id, ids.tag, encryptedPayload);
            }

            console.log(`[Vault Sync POST] ${vaultType}保存完了: ${maskEmail(auth.email)} (remote=${remoteSaved})`);
            sendJson(res, 200, {
                success: true,
                recordId: ids.v4Id,
                remotePersisted: remoteSaved
            });
            return true;
        }
        catch (err)
        {
            console.error('[Vault Sync POST Error]', err.message);
            sendJson(res, 500, { success: false, error: 'Vault保存処理に失敗しました' });
            return true;
        }
    }

    // [API Vault 3] 暗号化Vault取得 (必要時は未移行レガシーV3も返す): GET /api/vault/sync
    if (req.method === 'GET' && pathname === '/api/vault/sync')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const reqEmail = parsedUrl.searchParams.get('email') || '';
            const reqDeviceUid = String(req.headers['x-device-uid'] || parsedUrl.searchParams.get('deviceUid') || '');
            const vaultType = (parsedUrl.searchParams.get('vaultType') || 'account').trim().toLowerCase();
            const includeLegacy = parsedUrl.searchParams.get('includeLegacy') === '1';

            const auth = authenticateVaultRequest(req, res, reqEmail, reqDeviceUid);
            if (!auth) { return true; }

            const ids = resolveVaultRecordIds(vaultType, auth.email, auth.deviceUid);
            if (!ids)
            {
                sendJson(res, 400, { success: false, error: '不正なvaultType指定です' });
                return true;
            }

            const localRec = vaultDataStore.get(ids.v4Id);
            let payload = localRec ? localRec.payload : null;
            if (!payload && isSupabaseServiceReady())
            {
                payload = await supabaseServiceSelect(ids.v4Id);
                if (payload)
                {
                    enforceMapSizeCap(vaultDataStore, 5000);
                    vaultDataStore.set(ids.v4Id, { tag: ids.tag, payload, updatedAt: Date.now() });
                    saveVaultDataStore();
                }
            }

            let legacyPayload = null;
            if (!payload && includeLegacy && ids.legacyId && isSupabaseServiceReady())
            {
                const candidate = await supabaseServiceSelect(ids.legacyId);
                if (candidate && candidate.startsWith('ENC_BK_'))
                {
                    legacyPayload = candidate;
                }
            }

            sendJson(res, 200, {
                success: true,
                recordId: ids.v4Id,
                payload: payload || null,
                legacyPayload: legacyPayload || null
            });
            return true;
        }
        catch (err)
        {
            console.error('[Vault Sync GET Error]', err.message);
            sendJson(res, 500, { success: false, error: 'Vault取得処理に失敗しました' });
            return true;
        }
    }

    // [API Vault 4] V4移行完了後の旧cp_acc_* / cp_chat_*レガシーデータ清掃
    if (req.method === 'POST' && pathname === '/api/vault/legacy-scrub')
    {
        try
        {
            if (!(await preAuthenticateBearer(req, res))) { return true; }
            const body = await parseJsonBody(req, 64 * 1024);
            const auth = authenticateVaultRequest(req, res, body.email, body.deviceUid);
            if (!auth) { return true; }

            if (!isSupabaseServiceReady())
            {
                sendJson(res, 200, { success: true, scrubFallbackOnClient: true });
                return true;
            }

            const accIds = resolveVaultRecordIds('account', auth.email, auth.deviceUid);
            const chatIds = resolveVaultRecordIds('chat', auth.email, auth.deviceUid);
            if (accIds && accIds.legacyId)
            {
                await supabaseServiceScrub(accIds.legacyId, '');
            }
            if (chatIds && chatIds.legacyId)
            {
                await supabaseServiceScrub(chatIds.legacyId, '');
            }

            console.log(`[Vault Scrub] レガシーV3データ清掃完了: ${maskEmail(auth.email)}`);
            sendJson(res, 200, { success: true, scrubFallbackOnClient: false });
            return true;
        }
        catch (err)
        {
            console.error('[Vault Scrub Error]', err.message);
            sendJson(res, 500, { success: false, error: 'レガシーVault清掃に失敗しました' });
            return true;
        }
    }

    return false;
}

module.exports = { handleVaultRoutes };


return module.exports;
})({ exports: {} }, {});

// ==================== [Module: ./modules/httpChatAndFileRoutes.js] ====================
__internalModules['./modules/httpChatAndFileRoutes'] = (function(module, exports) {
// 変更日時：2026年12月07日 12時32分
// [サーバーモジュール] チャット保留取得・既読・メッセージ送信・暗号化ファイル転送・プロフィールHTTPルート

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const {
    SERVER_DIR,
    offlineMessageQueue,
    offlineReadQueue,
    attachmentAclStore,
    enforceMapSizeCap,
    isValidUidFormat,
    isAllowedBotTargetUid,
    isKnownTargetUid,
    isValidSession,
    resolveActiveSession,
    extractBearerToken,
    saveOfflineQueue,
    saveOfflineReads,
    isChatSendRateLimited,
    saveAttachmentAcls,
    profileStore,
    saveProfiles,
    phoneStore,
    requireRemoteAuthStoresReady,
    verifyEcdsaSignature,
    sha256,
    sha256Raw,
    isVaultV5Cipher,
    isAccountVaultV5Active,
    isVaultV5Purged,
    isSupabaseServiceReady,
    supabaseServiceUpsert,
    supabaseServiceSelect,
    parseJsonBody,
    sendJson
} = __requireModule('./modules/stateStore');
const {
    relayEncryptedChatPacket,
    relayChatReadReceipt,
    relayChatDecryptError
} = __requireModule('./modules/chatRelayService');

const UPLOAD_DIR = path.join(SERVER_DIR, 'uploads');
const backupRateLimitMap = new Map();
const profileReadRateMap = new Map();
const inFlightUploadsByUid = new Map();
const chatPreParseRateMap = new Map();

function isPreParseRateLimited(key, windowMs, maxCount)
{
    if (!key) { return false; }
    const now = Date.now();
    const rec = chatPreParseRateMap.get(key);
    if (!rec || now - rec.windowStart > windowMs)
    {
        enforceMapSizeCap(chatPreParseRateMap, 2000);
        chatPreParseRateMap.set(key, { windowStart: now, count: 1 });
        return false;
    }
    rec.count += 1;
    return rec.count > maxCount;
}

function isProfileReadRateLimited(uid, maxPerMinute)
{
    if (!uid) { return true; }
    const now = Date.now();
    const rec = profileReadRateMap.get(uid);
    if (!rec || now - rec.windowStart > 60000)
    {
        enforceMapSizeCap(profileReadRateMap, 2000);
        profileReadRateMap.set(uid, { windowStart: now, count: 1 });
        return false;
    }
    rec.count += 1;
    return rec.count > maxPerMinute;
}

function verifyProfileUpdateSignatureOnServer(token, userId, name, avatarHash, timestamp, signature, signatureV2, requireV2 = false, appVersion = '', signatureV3 = '', requireV3 = false)
{
    const sess = resolveActiveSession(token);
    const sessEmail = (sess?.email || '').trim().toLowerCase();
    const regRec = sessEmail ? phoneStore.get(sessEmail) : null;
    const regPub = regRec?.devicePubKey ? regRec.devicePubKey.trim().replace(/\s+/g, '') : '';
    if (!regPub || regRec?.deviceUid !== userId)
    {
        return false;
    }
    const nameDigest = name ? sha256Raw(name) : '';
    if (signatureV3)
    {
        return verifyEcdsaSignature(regPub, `PROFILE_SIG_V3:${userId}:${nameDigest}:${avatarHash}:${appVersion}:${timestamp}`, signatureV3);
    }
    if (requireV3)
    {
        return false;
    }
    if (signatureV2)
    {
        return verifyEcdsaSignature(regPub, `PROFILE_SIG_V2:${userId}:${nameDigest}:${avatarHash}:${timestamp}`, signatureV2);
    }
    if (requireV2)
    {
        return false;
    }
    if (signature)
    {
        return verifyEcdsaSignature(regPub, `PROFILE_SIG:${userId}:${avatarHash}:${timestamp}`, signature);
    }
    return false;
}

function toPublicProfilePayload(prof, unchanged = null, requesterUid = '')
{
    const base = {
        userId: prof.userId,
        name: prof.name,
        avatarEnc: unchanged ? null : prof.avatarEnc,
        avatarHash: prof.avatarHash,
        timestamp: prof.timestamp,
        signature: prof.signature
    };
    if (prof.signatureV2) { base.signatureV2 = prof.signatureV2; }
    if (prof.signatureV3) { base.signatureV3 = prof.signatureV3; }
    if (prof.appVersion) { base.appVersion = prof.appVersion; }
    if (requesterUid && prof.sealedPayloads && Object.hasOwn(prof.sealedPayloads, requesterUid))
    {
        base.sealedPayload = unchanged ? null : prof.sealedPayloads[requesterUid];
    }
    if (unchanged !== null) { base.unchanged = unchanged; }
    return base;
}

// ACLマップ上限超過時に古いエントリおよび対応する暗号化実ファイルを同期削除 (VULN-45)
function evictOldAttachmentAcls(maxEntries = 2000)
{
    while (attachmentAclStore.size >= maxEntries)
    {
        const oldestKey = attachmentAclStore.keys().next().value;
        if (!oldestKey) { break; }
        attachmentAclStore.delete(oldestKey);
        if (/^enc_[a-f0-9]{32}$/.test(oldestKey))
        {
            const fp = path.join(UPLOAD_DIR, `${oldestKey}.bin`);
            try { if (fs.existsSync(fp)) { fs.unlinkSync(fp); } } catch (e) {}
        }
    }
}

function tryReserveUploadQuota(uploaderUid, contentLength = 0)
{
    if (!uploaderUid) { return true; }
    let userFileCount = 0;
    let userTotalBytes = 0;
    for (const meta of attachmentAclStore.values())
    {
        if (meta.uploaderUid === uploaderUid)
        {
            userFileCount++;
            userTotalBytes += (meta.size || 0);
        }
    }
    const flight = inFlightUploadsByUid.get(uploaderUid) || { count: 0, bytes: 0 };
    const safeContentLen = Number.isFinite(contentLength) && contentLength > 0 ? contentLength : 0;
    if (flight.count >= 5 || (userFileCount + flight.count) >= 30) { return false; }
    if ((userTotalBytes + flight.bytes + safeContentLen) > 300 * 1024 * 1024) { return false; }
    enforceMapSizeCap(inFlightUploadsByUid, 2000);
    inFlightUploadsByUid.set(uploaderUid, { count: flight.count + 1, bytes: flight.bytes });
    return true;
}

function releaseUploadQuota(uploaderUid, trackedBytes)
{
    if (!uploaderUid) { return; }
    const flight = inFlightUploadsByUid.get(uploaderUid);
    if (!flight) { return; }
    const nextCount = Math.max(0, flight.count - 1);
    const nextBytes = Math.max(0, flight.bytes - trackedBytes);
    if (nextCount === 0)
    {
        inFlightUploadsByUid.delete(uploaderUid);
        return;
    }
    inFlightUploadsByUid.set(uploaderUid, { count: nextCount, bytes: nextBytes });
}

function addInFlightUploadBytes(uploaderUid, deltaBytes)
{
    if (!uploaderUid) { return true; }
    const flight = inFlightUploadsByUid.get(uploaderUid);
    if (!flight) { return true; }
    let completedBytes = 0;
    for (const meta of attachmentAclStore.values())
    {
        if (meta.uploaderUid === uploaderUid) { completedBytes += (meta.size || 0); }
    }
    if ((completedBytes + flight.bytes + deltaBytes) > 300 * 1024 * 1024) { return false; }
    flight.bytes += deltaBytes;
    return true;
}

async function handleChatAndFileRoutes(req, res, url)
{
    let parsedReqUrl;
    try
    {
        parsedReqUrl = new URL(url, 'http://localhost');
    }
    catch (e)
    {
        return sendJson(res, 400, { success: false, error: '不正なURL形式です' });
    }

    // [API 4] 保留チャットメッセージ一括取得: GET /api/chat/pending
    if (req.method === 'GET' && parsedReqUrl.pathname === '/api/chat/pending')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const targetUserId = (parsedReqUrl.searchParams.get('userId') || '').trim();
            const token = extractBearerToken(req);

            if (!targetUserId)
            {
                return sendJson(res, 400, { success: false, error: 'userIdが指定されていません' });
            }
            if (!token || !isValidSession(token, targetUserId))
            {
                console.warn(`[Security Block] 未認証または不正トークンによる保留メッセージ取得を遮断: ${targetUserId}`);
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }

            const messages = offlineMessageQueue.get(targetUserId) || [];
            offlineMessageQueue.delete(targetUserId);
            saveOfflineQueue();

            const readReceipts = offlineReadQueue.get(targetUserId) || [];
            offlineReadQueue.delete(targetUserId);
            saveOfflineReads();

            console.log(`[Chat Pending API] ${targetUserId} へ保留メッセージ ${messages.length}件、既読通知 ${readReceipts.length}バッチを一括返却・クリア`);
            return sendJson(res, 200, {
                success: true,
                userId: targetUserId,
                count: messages.length,
                messages: messages,
                readReceipts: readReceipts
            });
        }
        catch (err)
        {
            console.error('[Chat Pending API Error]', err);
            return sendJson(res, 500, { success: false, error: '保留メッセージ取得中にエラーが発生しました' });
        }
    }

    // [API 5] 既読通知受信: POST /api/chat/read
    if (req.method === 'POST' && url === '/api/chat/read')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            // VULN-35是正: ボディ読み込み前にBearer認証を必須化し、未認証読込・前段レート制限迂回を遮断
            const token = extractBearerToken(req);
            if (!token || !isValidSession(token, undefined, false))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }
            const headerSess = resolveActiveSession(token);
            if (headerSess?.deviceUid && isPreParseRateLimited(`read:${headerSess.deviceUid}`, 60000, 180))
            {
                return sendJson(res, 429, { success: false, error: '既読通知の頻度が高すぎます' });
            }
            const body = await parseJsonBody(req, 64 * 1024);
            const fromUserId = typeof body.fromUserId === 'string' ? body.fromUserId.trim() : '';
            const targetUserId = typeof body.targetUserId === 'string' ? body.targetUserId.trim() : '';

            if (!fromUserId || !targetUserId)
            {
                return sendJson(res, 400, { success: false, error: '引数が不足しています' });
            }
            if (!token || !isValidSession(token, fromUserId))
            {
                console.warn(`[Security Block] 未認証または不正トークンによる既読送信を遮断: ${fromUserId}`);
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }
            if (isChatSendRateLimited(fromUserId))
            {
                return sendJson(res, 429, { success: false, error: '既読通知の送信頻度が高すぎます' });
            }
            // VULN-33是正: 既知宛先または許可Botのみ受理し、架空UIDによるキュー汚染・押し出しを遮断
            if (!isKnownTargetUid(targetUserId) && !isAllowedBotTargetUid(targetUserId))
            {
                return sendJson(res, 400, { success: false, error: '指定された宛先ユーザーが存在しません' });
            }

            const resRead = relayChatReadReceipt({
                fromUserId,
                targetUserId,
                rawMessageIds: body.messageIds,
                maxIdLen: 128,
                maxCount: 200,
                logPrefix: 'HTTP Chat Read'
            });
            if (!resRead.valid)
            {
                return sendJson(res, 400, { success: false, error: '引数が不足しています' });
            }
            return sendJson(res, 200, { success: true, forwarded: resRead.forwarded });
        }
        catch (err)
        {
            console.error('[HTTP Chat Read Error]', err);
            const code = err && err.statusCode === 413 ? 413 : 500;
            return sendJson(res, code, { success: false, error: '既読通知処理中にエラーが発生しました' });
        }
    }

    // [API 6] チャットメッセージ送信: POST /api/chat/send
    if (req.method === 'POST' && url === '/api/chat/send')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            // VULN-35是正: ボディ読み込み前にBearer認証を必須化し、未認証512KB読込・前段レート制限迂回を遮断
            const token = extractBearerToken(req);
            if (!token || !isValidSession(token, undefined, false))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }
            const headerSess = resolveActiveSession(token);
            if (headerSess?.deviceUid && isPreParseRateLimited(`send:${headerSess.deviceUid}`, 60000, 180))
            {
                return sendJson(res, 429, { success: false, error: 'メッセージ送信の頻度が高すぎます' });
            }
            const data = await parseJsonBody(req, 512 * 1024);
            const fromUserId = typeof data.fromUserId === 'string' ? data.fromUserId.trim() : '';
            const targetUserId = typeof (data.targetUserId || data.targetId) === 'string' ? (data.targetUserId || data.targetId).trim() : '';
            const pktType = data.type || 'chat_message';
            const isKeyPacket = (pktType === 'chat_key_ping' || pktType === 'chat_key_pong');

            if (!['chat_message', 'chat_key_ping', 'chat_key_pong', 'chat_decrypt_error'].includes(pktType))
            {
                return sendJson(res, 400, { success: false, error: '不正なメッセージタイプです' });
            }

            if (pktType === 'chat_decrypt_error')
            {
                if (!fromUserId || !targetUserId || !data.messageId)
                {
                    return sendJson(res, 400, { success: false, error: '引数が不足しています' });
                }
                if (!token || !isValidSession(token, fromUserId))
                {
                    return sendJson(res, 401, { success: false, error: '認証セッションが無効です' });
                }
                if (isChatSendRateLimited(fromUserId))
                {
                    return sendJson(res, 429, { success: false, error: '送信頻度が高すぎます' });
                }
                if (!isKnownTargetUid(targetUserId) && !isAllowedBotTargetUid(targetUserId))
                {
                    return sendJson(res, 400, { success: false, error: '指定された宛先ユーザーが存在しません' });
                }
                relayChatDecryptError(fromUserId, targetUserId, data.messageId);
                return sendJson(res, 200, { success: true });
            }

            if (!fromUserId || !targetUserId || (!isKeyPacket && !data.messageId))
            {
                return sendJson(res, 400, { success: false, error: '引数が不足しています' });
            }
            if (!token || !isValidSession(token, fromUserId))
            {
                console.warn(`[Security Block] 未認証または不正トークンによるメッセージ送信を遮断: ${fromUserId}`);
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }
            if (isChatSendRateLimited(fromUserId))
            {
                return sendJson(res, 429, { success: false, error: 'メッセージ送信頻度が高すぎます' });
            }
            if (!isKnownTargetUid(targetUserId) && !isAllowedBotTargetUid(targetUserId))
            {
                return sendJson(res, 400, { success: false, error: '指定された宛先ユーザーが存在しません' });
            }

            const relayRes = relayEncryptedChatPacket({
                fromUserId,
                targetUserId,
                pktType,
                rawData: data,
                queueLogPrefix: 'HTTP Chat Queue'
            });
            return sendJson(res, 200, { success: true, messageId: data.messageId, sentViaWs: relayRes.sentViaWs });
        }
        catch (err)
        {
            console.error('[HTTP Chat Send API Error]', err);
            return sendJson(res, 500, { success: false, error: 'メッセージ送信中にエラーが発生しました' });
        }
    }

    // [API 7] 暗号化ファイル直接アップロード: POST /api/file/upload
    if (req.method === 'POST' && url === '/api/file/upload')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const token = extractBearerToken(req);
            if (!token || !isValidSession(token))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }

            const session = resolveActiveSession(token);
            const uploaderUid = (session?.deviceUid || '').trim();
            const targetUid = (req.headers['x-target-uid'] || '').trim();

            if (!isKnownTargetUid(targetUid) && !isAllowedBotTargetUid(targetUid))
            {
                return sendJson(res, 400, { success: false, error: '送信先UID (X-Target-Uid) が未指定または不正な形式です' });
            }

            const expectedLen = Number(req.headers['content-length']) || 0;
            if (!tryReserveUploadQuota(uploaderUid, expectedLen))
            {
                return sendJson(res, 429, { success: false, error: '一時ファイル保持上限または同時アップロード上限に達しました' });
            }

            if (!fs.existsSync(UPLOAD_DIR)) { fs.mkdirSync(UPLOAD_DIR, { recursive: true }); }

            const fileId = 'enc_' + crypto.randomBytes(16).toString('hex');
            const savePath = path.join(UPLOAD_DIR, `${fileId}.bin`);
            const writeStream = fs.createWriteStream(savePath, { mode: 0o600 });

            let uploadedBytes = 0;
            let trackedInFlightBytes = 0;
            let quotaReleased = false;
            let isAborted = false;
            const maxLimit = 150 * 1024 * 1024;

            const releaseQuotaOnce = () =>
            {
                if (quotaReleased) { return; }
                quotaReleased = true;
                releaseUploadQuota(uploaderUid, trackedInFlightBytes);
            };

            const cleanupIncompleteFile = () =>
            {
                releaseQuotaOnce();
                if (isAborted) { return; }
                isAborted = true;
                req.unpipe(writeStream);
                const unlinkLater = () =>
                {
                    fs.promises.unlink(savePath).catch(() => {});
                };
                if (writeStream.closed)
                {
                    unlinkLater();
                }
                else
                {
                    writeStream.once('close', unlinkLater);
                }
                if (!writeStream.destroyed && !writeStream.writableEnded)
                {
                    writeStream.destroy();
                }
                console.warn(`[File Upload Aborted] クライアント切断による不完全ファイルを安全消去: ${fileId}`);
            };

            req.setTimeout(60000, () =>
            {
                cleanupIncompleteFile();
                if (!res.headersSent)
                {
                    sendJson(res, 408, { success: false, error: 'アップロードがタイムアウトしました' });
                }
                req.destroy();
            });

            req.on('close', () =>
            {
                if (!writeStream.writableFinished && !writeStream.writableEnded)
                {
                    cleanupIncompleteFile();
                }
            });
            req.on('aborted', cleanupIncompleteFile);
            req.on('error', () =>
            {
                cleanupIncompleteFile();
                if (!res.headersSent)
                {
                    sendJson(res, 400, { success: false, error: 'アップロード通信が中断されました' });
                }
            });

            req.on('data', (chunk) =>
            {
                if (isAborted) { return; }
                uploadedBytes += chunk.length;
                if (uploadedBytes > maxLimit || !addInFlightUploadBytes(uploaderUid, chunk.length))
                {
                    cleanupIncompleteFile();
                    if (!res.headersSent)
                    {
                        const code = uploadedBytes > maxLimit ? 413 : 429;
                        sendJson(res, code, { success: false, error: 'ファイルサイズまたは合計保持容量が上限を超えています' });
                    }
                    req.destroy();
                    return;
                }
                trackedInFlightBytes += chunk.length;
            });

            req.pipe(writeStream);

            writeStream.on('finish', () =>
            {
                releaseQuotaOnce();
                if (isAborted || res.headersSent) { return; }
                evictOldAttachmentAcls(2000);
                attachmentAclStore.set(fileId, {
                    uploaderUid,
                    targetUid,
                    size: uploadedBytes,
                    createdAt: Date.now()
                });
                saveAttachmentAcls();

                const rawHost = (req.headers['host'] || '').trim().toLowerCase();
                const isProdEnv = process.env.NODE_ENV === 'production' || process.env.RENDER === 'true';
                const allowLocalhost = !isProdEnv || process.env.ALLOW_LOCALHOST_URLS === 'true';
                const isTrustedHost = /^cellphone-signaling-server\.onrender\.com$/.test(rawHost) ||
                    (allowLocalhost && /^(localhost|127\.0\.0\.1)(:\d{1,5})?$/.test(rawHost));
                const safeHost = isTrustedHost ? rawHost : 'cellphone-signaling-server.onrender.com';
                const rawProto = (req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
                const protocol = (rawProto === 'https' || rawProto === 'http') ? rawProto : 'https';
                const downloadUrl = `${protocol}://${safeHost}/api/file/download/${fileId}`;
                console.log(`[File Upload] 暗号化ファイルを正常保管: ${fileId} (${uploadedBytes} bytes, from=${uploaderUid}, to=${targetUid})`);
                sendJson(res, 200, {
                    success: true,
                    fileId,
                    url: downloadUrl,
                    size: uploadedBytes
                });
            });

            writeStream.on('error', (err) =>
            {
                releaseQuotaOnce();
                if (isAborted || res.headersSent) { return; }
                isAborted = true;
                console.error('[File Upload Error]', err);
                try { if (fs.existsSync(savePath)) { fs.unlinkSync(savePath); } } catch (e) {}
                sendJson(res, 500, { success: false, error: 'ファイル書き込み中にエラーが発生しました' });
            });
            return true;
        }
        catch (err)
        {
            console.error('[File Upload Exception]', err);
            if (!res.headersSent)
            {
                sendJson(res, 500, { success: false, error: 'アップロード処理中にエラーが発生しました' });
            }
            return true;
        }
    }

    // [API 8] 暗号化ファイル直接ダウンロード: GET /api/file/download/:fileId
    if (req.method === 'GET' && url.startsWith('/api/file/download/'))
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const token = extractBearerToken(req);
            if (!token || !isValidSession(token))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }

            const fileId = path.basename(url.split('?')[0]);
            if (!/^enc_[a-f0-9]{32}$/.test(fileId))
            {
                return sendJson(res, 400, { success: false, error: '無効なファイル識別子です' });
            }

            const session = resolveActiveSession(token);
            const requesterUid = (session?.deviceUid || '').trim();
            const acl = attachmentAclStore.get(fileId);
            if (!acl)
            {
                console.warn(`[Security Block] ACL情報が存在しない添付ファイル(${fileId})へのダウンロード要求を遮断`);
                return sendJson(res, 403, { success: false, error: 'ファイルのアクセス権限が見つかりません' });
            }
            if (!requesterUid || (requesterUid !== acl.uploaderUid && requesterUid !== acl.targetUid))
            {
                console.warn(`[Security Block] 権限のないユーザー(${requesterUid})による添付ファイル(${fileId})取得を遮断`);
                return sendJson(res, 403, { success: false, error: 'このファイルへのアクセス権限がありません' });
            }

            const filePath = path.join(UPLOAD_DIR, `${fileId}.bin`);
            let stat;
            try
            {
                stat = await fs.promises.stat(filePath);
            }
            catch (statErr)
            {
                res.writeHead(404, { 'Content-Type': 'text/plain' });
                res.end('File not found or expired');
                return true;
            }

            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Content-Length': stat.size,
                'Content-Disposition': `attachment; filename="${fileId}.bin"`,
                'Cache-Control': 'no-cache'
            });
            const readStream = fs.createReadStream(filePath);
            readStream.on('error', (err) =>
            {
                console.error('[File Download Stream Error]', err);
                readStream.destroy();
                if (!res.headersSent)
                {
                    res.writeHead(500, { 'Content-Type': 'text/plain' });
                    res.end('Download error');
                }
            });
            req.on('close', () => { readStream.destroy(); });
            readStream.pipe(res);
            return true;
        }
        catch (err)
        {
            console.error('[File Download Error]', err);
            if (!res.headersSent)
            {
                sendJson(res, 500, { success: false, error: 'ファイル取得中にエラーが発生しました' });
            }
            return true;
        }
    }

    // [API 9] テキスト会話履歴バックアップ保存: POST /api/chat/backup
    if (req.method === 'POST' && url === '/api/chat/backup')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const token = extractBearerToken(req);
            if (!token || !isValidSession(token))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効または未指定です' });
            }
            const preSess = resolveActiveSession(token);
            const preBackupUid = preSess?.deviceUid || '';
            const preLastBackupTime = preBackupUid ? (backupRateLimitMap.get(preBackupUid) || 0) : 0;
            if (preLastBackupTime > 0 && Date.now() - preLastBackupTime < 30000)
            {
                return sendJson(res, 200, { success: true, timestamp: preLastBackupTime, rateLimited: true });
            }
            const contentLen = Number(req.headers['content-length']);
            if (Number.isFinite(contentLen) && contentLen > 25 * 1024 * 1024)
            {
                return sendJson(res, 413, { success: false, error: 'バックアップサイズが上限(25MB)を超えています' });
            }

            const data = await parseJsonBody(req, 25 * 1024 * 1024);
            const userId = (data.userId || '').trim();
            const backupData = data.backupData;

            if (!userId || typeof backupData !== 'string' || !backupData)
            {
                return sendJson(res, 400, { success: false, error: '引数が不足または型が不正です' });
            }
            const isAllowedFormat = backupData.startsWith('ENC_BK_V5:') || backupData.startsWith('ENC_BK_V5Z:') ||
                backupData.startsWith('ENC_BK_V4:') || backupData.startsWith('ENC_BK_V4Z:');
            if (!isAllowedFormat)
            {
                return sendJson(res, 400, { success: false, error: '暗号化V4/V5形式以外のバックアップは保存できません' });
            }
            if (!isValidSession(token, userId))
            {
                console.warn(`[Security Block] 未認証または不正トークンによるバックアップ保存要求を遮断: ${userId}`);
                return sendJson(res, 401, { success: false, error: '認証セッションが無効です' });
            }
            const sess = resolveActiveSession(token);
            const backupDir = path.join(SERVER_DIR, 'backups');
            const safeUserId = userId.replace(/[^a-zA-Z0-9_-]/g, '_');
            const targetFile = path.resolve(backupDir, `backup_${safeUserId}.enc`);
            if (!targetFile.startsWith(backupDir + path.sep))
            {
                return sendJson(res, 403, { success: false, error: '不正なパス指定です' });
            }
            const isIncomingV4 = backupData.startsWith('ENC_BK_V4:') || backupData.startsWith('ENC_BK_V4Z:');
            if (isIncomingV4)
            {
                let v5Active = Boolean(sess?.email && (isVaultV5Purged(sess.email) || await isAccountVaultV5Active(sess.email)));
                if (!v5Active && fs.existsSync(targetFile))
                {
                    v5Active = isVaultV5Cipher(await fs.promises.readFile(targetFile, 'utf8'));
                }
                if (!v5Active && isSupabaseServiceReady())
                {
                    v5Active = isVaultV5Cipher(await supabaseServiceSelect(`cp_srv_chat_${safeUserId}`));
                }
                if (v5Active)
                {
                    return sendJson(res, 409, { success: false, error: 'V5移行済みアカウントにV4形式のバックアップは上書きできません' });
                }
            }

            const nowTime = Date.now();
            const lastBackupTime = backupRateLimitMap.get(userId) || 0;
            if (nowTime - lastBackupTime < 30000)
            {
                return sendJson(res, 200, { success: true, timestamp: lastBackupTime, rateLimited: true });
            }
            enforceMapSizeCap(backupRateLimitMap, 1000);
            backupRateLimitMap.set(userId, nowTime);

            if (backupData.length > 25 * 1024 * 1024)
            {
                return sendJson(res, 413, { success: false, error: 'バックアップサイズが上限(25MB)を超えています' });
            }

            await fs.promises.mkdir(backupDir, { recursive: true });

            await fs.promises.writeFile(targetFile, backupData, 'utf8');
            if (isSupabaseServiceReady())
            {
                await supabaseServiceUpsert(`cp_srv_chat_${safeUserId}`, 'chat_backup_srv', backupData);
            }
            console.log(`[Chat Backup] 会話履歴バックアップ保存成功: ${userId} (サイズ: ${backupData.length} chars)`);
            return sendJson(res, 200, { success: true, timestamp: Date.now() });
        }
        catch (err)
        {
            console.error('[Chat Backup Error]', err);
            return sendJson(res, 500, { success: false, error: 'バックアップ保存中にエラーが発生しました' });
        }
    }

    // [API 9B] テキスト会話履歴バックアップ取得: GET /api/chat/backup
    if (req.method === 'GET' && parsedReqUrl.pathname === '/api/chat/backup')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const userId = (parsedReqUrl.searchParams.get('userId') || '').trim();
            const token = extractBearerToken(req);

            if (!userId)
            {
                return sendJson(res, 400, { success: false, error: 'userIdが指定されていません' });
            }
            if (!token || !isValidSession(token, userId))
            {
                console.warn(`[Security Block] 未認証または不正トークンによるバックアップ取得要求を遮断: ${userId}`);
                return sendJson(res, 401, { success: false, error: '認証セッションが無効です' });
            }

            const backupDir = path.join(SERVER_DIR, 'backups');
            const safeUserId = userId.replace(/[^a-zA-Z0-9_-]/g, '_');
            const targetFile = path.resolve(backupDir, `backup_${safeUserId}.enc`);
            if (!targetFile.startsWith(backupDir + path.sep))
            {
                return sendJson(res, 403, { success: false, error: '不正なパス指定です' });
            }

            let backupData = null;
            let timestamp = Date.now();
            if (fs.existsSync(targetFile))
            {
                backupData = await fs.promises.readFile(targetFile, 'utf8');
                const stat = await fs.promises.stat(targetFile);
                timestamp = stat.mtimeMs;
            }
            else if (isSupabaseServiceReady())
            {
                backupData = await supabaseServiceSelect(`cp_srv_chat_${safeUserId}`);
                if (backupData)
                {
                    await fs.promises.mkdir(backupDir, { recursive: true });
                    await fs.promises.writeFile(targetFile, backupData, 'utf8');
                }
            }

            if (!backupData)
            {
                return sendJson(res, 404, { success: false, error: 'バックアップが存在しません' });
            }
            return sendJson(res, 200, {
                success: true,
                userId,
                timestamp,
                backupData
            });
        }
        catch (err)
        {
            console.error('[Chat Restore Error]', err);
            return sendJson(res, 500, { success: false, error: 'バックアップ取得中にエラーが発生しました' });
        }
    }

    // [API 10] プロフィール更新: POST /api/profile/update
    if (req.method === 'POST' && parsedReqUrl.pathname === '/api/profile/update')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const token = extractBearerToken(req);
            if (!token || !isValidSession(token, undefined, false))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効です' });
            }
            const body = await parseJsonBody(req, 2 * 1024 * 1024);
            const userId = typeof body.userId === 'string' ? body.userId.trim() : '';
            const name = typeof body.name === 'string' ? body.name.trim().slice(0, 512) : '';
            const avatarEnc = typeof body.avatarEnc === 'string' ? body.avatarEnc.trim() : '';
            const avatarHash = typeof body.avatarHash === 'string' ? body.avatarHash.trim().slice(0, 128) : '';
            const appVersion = typeof body.appVersion === 'string'
                ? body.appVersion.trim().replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 32)
                : '';
            const timestamp = Number(body.timestamp);
            const signature = typeof body.signature === 'string' ? body.signature.trim().slice(0, 512) : '';
            const signatureV2 = typeof body.signatureV2 === 'string' ? body.signatureV2.trim().slice(0, 512) : '';
            const signatureV3 = typeof body.signatureV3 === 'string' ? body.signatureV3.trim().slice(0, 512) : '';
            const clearPublicFields = body.clearPublicFields === true;
            const rawSealed = (body.sealedPayloads && typeof body.sealedPayloads === 'object' && !Array.isArray(body.sealedPayloads))
                ? body.sealedPayloads
                : null;
            const sealedPayloads = {};
            if (rawSealed)
            {
                const entries = Object.entries(rawSealed).slice(0, 24);
                for (const [k, v] of entries)
                {
                    const targetUid = typeof k === 'string' ? k.trim() : '';
                    if (!isValidUidFormat(targetUid) || typeof v !== 'string') { continue; }
                    const val = v.trim();
                    if (!val.startsWith('ENC_PF3:') || val.length > 600 * 1024) { continue; }
                    sealedPayloads[targetUid] = val;
                }
            }
            const hasSealedPayloads = Object.keys(sealedPayloads).length > 0;

            if (!userId || !isValidSession(token, userId))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効です' });
            }

            const nowMs = Date.now();
            if (!Number.isFinite(timestamp) || timestamp <= 0 || timestamp > nowMs + 5 * 60 * 1000)
            {
                return sendJson(res, 400, { success: false, error: 'タイムスタンプが不正または未来時刻すぎます' });
            }
            const prevProfile = profileStore.get(userId);
            if (prevProfile && Number.isFinite(prevProfile.timestamp) && timestamp <= prevProfile.timestamp)
            {
                return sendJson(res, 400, { success: false, error: '過去または同一タイムスタンプによる上書きは許可されていません' });
            }
            if (avatarHash && !/^[a-fA-F0-9]{64}$/.test(avatarHash))
            {
                return sendJson(res, 400, { success: false, error: 'アバターハッシュ形式が不正です' });
            }
            if (avatarEnc && !avatarHash)
            {
                return sendJson(res, 400, { success: false, error: 'アバターハッシュが未指定です' });
            }
            if (!name && !avatarEnc && !avatarHash && !appVersion && !hasSealedPayloads)
            {
                return sendJson(res, 400, { success: false, error: '更新データがありません' });
            }
            if (avatarEnc && avatarEnc.length > 512 * 1024)
            {
                return sendJson(res, 413, { success: false, error: 'アバターデータサイズが上限(512KB)を超えています' });
            }
            const existing = prevProfile || {};
            const nextName = clearPublicFields ? name : (name || existing.name || '');
            const nextAvatarHash = avatarHash || existing.avatarHash || '';
            const nextAppVersion = appVersion || existing.appVersion || '';
            const requireV2 = Boolean(prevProfile && prevProfile.signatureV2);
            const requireV3 = Boolean(prevProfile && prevProfile.signatureV3);
            if (!verifyProfileUpdateSignatureOnServer(token, userId, nextName, nextAvatarHash, timestamp, signature, signatureV2, requireV2, nextAppVersion, signatureV3, requireV3))
            {
                console.warn(`[Security Block] プロフィール更新のECDSA署名不正または欠落を遮断: uid=${userId}`);
                return sendJson(res, 401, { success: false, error: 'プロフィール電子署名が不正または未付与です' });
            }

            const profileData = {
                userId,
                name: nextName,
                avatarEnc: clearPublicFields ? avatarEnc : (avatarEnc ? avatarEnc : (existing.avatarEnc || '')),
                avatarHash: nextAvatarHash,
                appVersion: nextAppVersion,
                timestamp,
                signature: signature || existing.signature || '',
                signatureV2: signatureV2 || (name || avatarEnc ? '' : (existing.signatureV2 || '')),
                signatureV3: signatureV3 || existing.signatureV3 || '',
                sealedPayloads: hasSealedPayloads ? sealedPayloads : (existing.sealedPayloads || {})
            };

            profileStore.set(userId, profileData);
            enforceMapSizeCap(profileStore, 10000);
            saveProfiles();
            return sendJson(res, 200, { success: true, timestamp });
        }
        catch (e)
        {
            console.error('[Profile Update Error]', e);
            return sendJson(res, 500, { success: false, error: 'プロフィール更新中にエラーが発生しました' });
        }
    }

    // [API 11] プロフィール一括取得: POST /api/profile/batch
    if (req.method === 'POST' && parsedReqUrl.pathname === '/api/profile/batch')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const token = extractBearerToken(req);
            if (!token || !isValidSession(token, undefined, false))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効です' });
            }
            const body = await parseJsonBody(req, 64 * 1024);
            const requesterUid = typeof body.requesterUid === 'string' ? body.requesterUid.trim() : '';
            const userIds = Array.isArray(body.userIds) ? body.userIds : [];
            const hasValidKnownObj = body.knownHashes && typeof body.knownHashes === 'object' && !Array.isArray(body.knownHashes);
            const knownHashes = hasValidKnownObj ? body.knownHashes : {};

            if (userIds.length > 100 || Object.keys(knownHashes).length > 200)
            {
                return sendJson(res, 400, { success: false, error: '一括取得件数が上限を超えています' });
            }
            if (!requesterUid || !isValidSession(token, requesterUid))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効です' });
            }
            if (isProfileReadRateLimited(`batch:${requesterUid}`, 20))
            {
                return sendJson(res, 429, { success: false, error: 'プロフィール一括取得頻度が高すぎます' });
            }

            const result = {};
            for (const uid of userIds)
            {
                if (typeof uid !== 'string') { continue; }
                const cleanUid = uid.trim();
                if (!isValidUidFormat(cleanUid)) { continue; }
                const prof = profileStore.get(cleanUid);
                if (!prof) { continue; }
                const rawClientHash = Object.hasOwn(knownHashes, cleanUid) ? knownHashes[cleanUid] : '';
                const clientHash = (typeof rawClientHash === 'string' && rawClientHash.length <= 128) ? rawClientHash : '';
                const isUnchanged = Boolean(clientHash && prof.avatarHash && clientHash === prof.avatarHash);
                result[cleanUid] = toPublicProfilePayload(prof, isUnchanged, requesterUid);
            }

            return sendJson(res, 200, { success: true, profiles: result });
        }
        catch (e)
        {
            console.error('[Profile Batch Error]', e);
            return sendJson(res, 500, { success: false, error: 'プロフィール一括取得中にエラーが発生しました' });
        }
    }

    // [API 12] 単一プロフィール取得: GET /api/profile/get
    if (req.method === 'GET' && parsedReqUrl.pathname === '/api/profile/get')
    {
        try
        {
            if (!(await requireRemoteAuthStoresReady(res))) { return true; }
            const token = extractBearerToken(req);
            const targetUid = (parsedReqUrl.searchParams.get('userId') || '').trim();
            const session = resolveActiveSession(token);
            const requesterUid = (session?.deviceUid || '').trim();

            if (!token || !requesterUid || !isValidSession(token, requesterUid))
            {
                return sendJson(res, 401, { success: false, error: '認証セッションが無効です' });
            }
            if (!isValidUidFormat(targetUid))
            {
                return sendJson(res, 400, { success: false, error: '無効なユーザーID指定です' });
            }
            if (isProfileReadRateLimited(`get:${requesterUid}`, 60))
            {
                return sendJson(res, 429, { success: false, error: 'プロフィール取得頻度が高すぎます' });
            }

            const prof = profileStore.get(targetUid);
            if (!prof)
            {
                return sendJson(res, 404, { success: false, error: 'プロフィールが見つかりません' });
            }

            return sendJson(res, 200, {
                success: true,
                profile: toPublicProfilePayload(prof, null, requesterUid)
            });
        }
        catch (e)
        {
            console.error('[Profile Get Error]', e);
            return sendJson(res, 500, { success: false, error: 'プロフィール取得中にエラーが発生しました' });
        }
    }

    return false;
}

// アップロードファイルの定期クリーンアップ (24時間超過した一時暗号化ファイルを自動消去)
setInterval(() =>
{
    try
    {
        if (!fs.existsSync(UPLOAD_DIR)) { return; }
        const now = Date.now();
        const TTL_MS = 24 * 60 * 60 * 1000;
        const files = fs.readdirSync(UPLOAD_DIR);
        let aclChanged = false;
        for (const f of files)
        {
            if (!f.startsWith('enc_') || !f.endsWith('.bin')) { continue; }
            try
            {
                const fp = path.join(UPLOAD_DIR, f);
                const stat = fs.statSync(fp);
                if (now - stat.mtimeMs > TTL_MS)
                {
                    fs.unlinkSync(fp);
                    attachmentAclStore.delete(f.slice(0, -4));
                    aclChanged = true;
                    console.log(`[File Cleanup] 期限切れ一時暗号化ファイルを自動消去: ${f}`);
                }
            }
            catch (fileErr)
            {
                console.error(`[File Cleanup Error] ${f} の消去に失敗:`, fileErr.message);
            }
        }
        if (aclChanged) { saveAttachmentAcls(); }
    }
    catch (e)
    {
        console.error('[File Cleanup Error]', e.message);
    }
}, 3600000);

module.exports = {
    handleChatAndFileRoutes
};

return module.exports;
})({ exports: {} }, {});

// ==================== [Module: ./modules/wsSignaling.js] ====================
__internalModules['./modules/wsSignaling'] = (function(module, exports) {
// 変更日時：2026年12月07日 12時30分
// [サーバーモジュール] WebSocket P2P通話シグナリング ＆ E2EEチャット・既読リアルタイム中継

const WebSocket = require('ws');
const {
    fcmTokenStore,
    seenCallInviteNonces,
    offlineMessageQueue,
    offlineReadQueue,
    rooms,
    users,
    wsIpConnectionCount,
    enforceMapSizeCap,
    isValidUidFormat,
    isAllowedBotTargetUid,
    isKnownTargetUid,
    resolveClientIp,
    extractTokenJti,
    isTokenRevoked,
    isValidSession,
    saveOfflineQueue,
    saveOfflineReads,
    markOfflineReadsDelivered,
    isRemoteStoresLoaded,
    ensureRemoteStoresLoaded,
    isSupabaseServiceReady,
    isChatSendRateLimited
} = __requireModule('./modules/stateStore');
const { sendIncomingCallPush } = __requireModule('./modules/pushAndMail');
const {
    relayEncryptedChatPacket,
    relayChatReadReceipt,
    relayChatDecryptError
} = __requireModule('./modules/chatRelayService');

const callInviteRateMap = new Map();
const callSignalRateMap = new Map();

function isCallSignalRateLimited(uid)
{
    if (!uid) { return true; }
    const nowTime = Date.now();
    const rec = callSignalRateMap.get(uid) || { count: 0, resetAt: nowTime + 1000 };
    if (nowTime > rec.resetAt)
    {
        rec.count = 1;
        rec.resetAt = nowTime + 1000;
    }
    else
    {
        rec.count += 1;
        if (rec.count > 40) { return true; }
    }
    enforceMapSizeCap(callSignalRateMap, 2000);
    callSignalRateMap.set(uid, rec);
    return false;
}

function sanitizeSignalForwardPacket(type, currentRoomId, currentUserId, data)
{
    const base = { type, roomId: currentRoomId, userId: currentUserId };
    if (type === 'offer' || type === 'answer')
    {
        if (typeof data.sdp_enc !== 'string' || !data.sdp_enc || data.sdp_enc.length > 64 * 1024) { return null; }
        base.sdp_enc = data.sdp_enc;
        return base;
    }
    if (type === 'candidate')
    {
        if (typeof data.candidate_enc !== 'string' || !data.candidate_enc || data.candidate_enc.length > 16 * 1024) { return null; }
        base.candidate_enc = data.candidate_enc;
        return base;
    }
    if (type === 'avatar_sync')
    {
        if (typeof data.avatar_enc !== 'string' || !data.avatar_enc || data.avatar_enc.length > 64 * 1024) { return null; }
        base.avatar_enc = data.avatar_enc;
        return base;
    }
    return null;
}

function isCallInviteRateLimited(callerUid)
{
    if (!callerUid) { return false; }
    const nowTime = Date.now();
    const rec = callInviteRateMap.get(callerUid) || { count: 0, resetAt: nowTime + 10000 };
    if (nowTime > rec.resetAt)
    {
        rec.count = 1;
        rec.resetAt = nowTime + 10000;
    }
    else
    {
        rec.count += 1;
        if (rec.count > 5) { return true; }
    }
    enforceMapSizeCap(callInviteRateMap, 2000);
    callInviteRateMap.set(callerUid, rec);
    return false;
}

function isAuthorizedCallRoomId(roomStr, requiredUidA, requiredUidB = '')
{
    if (!roomStr || !/^[a-zA-Z0-9_]{10,128}$/.test(roomStr)) { return false; }
    const extracted = roomStr.match(/(?:u_[a-zA-Z0-9]+|bot_(?:(?!_(?:u|bot)_)[a-zA-Z0-9_])+)/g) || [];
    const uniqueUids = new Set(extracted);
    if (uniqueUids.size === 0 || uniqueUids.size > 2) { return false; }
    if (!uniqueUids.has(requiredUidA)) { return false; }
    if (requiredUidB && !uniqueUids.has(requiredUidB)) { return false; }
    if (requiredUidB && requiredUidA !== requiredUidB && uniqueUids.size !== 2) { return false; }
    return true;
}

function isWsSessionStillValid(ws, expectedUid)
{
    if (!ws || !ws.sessionToken) { return true; }
    if (isTokenRevoked(ws.sessionToken, ws.sessionJti || '')) { return false; }
    if (!expectedUid) { return false; }
    return isValidSession(ws.sessionToken, expectedUid, false);
}

function disconnectUnauthorizedWs(ws, reason)
{
    if (!ws) { return; }
    if (ws.readyState === WebSocket.OPEN)
    {
        try { ws.send(JSON.stringify({ type: 'auth_error', message: '認証セッションが失効しました。再ログインしてください' })); } catch (e) {}
    }
    try { ws.close(4001, reason || 'Unauthorized'); } catch (e) {}
}

function removeClientFromRoom(ws, roomId, userId)
{
    if (!roomId || !rooms.has(roomId)) { return; }
    const room = rooms.get(roomId);
    let target = null;
    room.forEach((client) =>
    {
        if (client.ws === ws) { target = client; }
    });

    if (target)
    {
        room.delete(target);
        console.log(`[Leave] Room: ${roomId}, User: ${userId}, Remaining: ${room.size}`);
        room.forEach((client) =>
        {
            if (client.ws.readyState === WebSocket.OPEN)
            {
                client.ws.send(JSON.stringify({ type: 'left', peerId: userId }));
            }
        });
    }

    if (room.size === 0)
    {
        rooms.delete(roomId);
    }
}

function setupWebSocketServer(server)
{
    const wss = new WebSocket.Server({ server, maxPayload: 512 * 1024 });

    const heartbeatInterval = setInterval(() =>
    {
        wss.clients.forEach((ws) =>
        {
            if (ws.sessionToken && !isWsSessionStillValid(ws, ws.userId))
            {
                disconnectUnauthorizedWs(ws, 'Session revoked or expired');
                return;
            }
            if (ws.isAlive === false) { return ws.terminate(); }
            ws.isAlive = false;
            ws.ping();
        });
    }, 25000);

    wss.on('close', () => { clearInterval(heartbeatInterval); });

    wss.on('connection', (ws, req) =>
    {
        const wsClientIp = resolveClientIp(req);
        const currentIpConns = wsIpConnectionCount.get(wsClientIp) || 0;
        if (currentIpConns >= 100)
        {
            console.warn(`[WS DoS Block] 同一IPからの同時接続上限(100)超過を遮断: ${wsClientIp}`);
            ws.close(1008, 'Too many connections from this IP');
            return;
        }
        enforceMapSizeCap(wsIpConnectionCount, 5000);
        wsIpConnectionCount.set(wsClientIp, currentIpConns + 1);

        ws.isAlive = true;
        ws.on('pong', () => { ws.isAlive = true; });

        let currentRoomId = null;
        let currentUserId = null;

        const unauthTimeout = setTimeout(() =>
        {
            if (!currentUserId && ws.readyState === WebSocket.OPEN)
            {
                console.warn(`[WS Unauth Timeout] 15秒間未認証のソケットを強制切断: ${wsClientIp}`);
                ws.close(4001, 'Authentication timeout');
            }
        }, 15000);

        ws.rateLimitWindowStart = Date.now();
        ws.messageCountInWindow = 0;

        const handleWsMessage = async (message) =>
        {
            try
            {
                if (!isRemoteStoresLoaded())
                {
                    const loaded = await ensureRemoteStoresLoaded();
                    if (isSupabaseServiceReady() && !loaded)
                    {
                        console.warn('[Security Block] Supabase復元未完了のためWebSocket通信を保留切断(1013)');
                        ws.close(1013, 'Auth store syncing, try again');
                        return;
                    }
                }
                const maxMsgBytes = (currentUserId || ws.userId) ? (512 * 1024) : (16 * 1024);
                if (message.length > maxMsgBytes)
                {
                    console.warn(`[Security Block] 許容サイズ(${maxMsgBytes}B)超過のWebSocketパケットを遮断: size=${message.length}`);
                    ws.close(1009, 'Message too big');
                    return;
                }

                const now = Date.now();
                if (now - ws.rateLimitWindowStart > 1000)
                {
                    ws.rateLimitWindowStart = now;
                    ws.messageCountInWindow = 0;
                }
                ws.messageCountInWindow++;
                if (ws.messageCountInWindow > 60)
                {
                    console.warn(`[Rate Limit Exceeded] メッセージ過剰送信をドロップ: ${currentUserId || 'unknown'}`);
                    return;
                }

                const data = JSON.parse(message);
                const type = data.type;
                const roomId = data.roomId;
                const userId = data.userId;
                const token = data.token;

                if (type !== 'register' && type !== 'join' && ws.sessionToken && !isWsSessionStillValid(ws, currentUserId || ws.userId))
                {
                    console.warn(`[Security Block] 失効または期限切れWebSocketからの通信を遮断: uid=${currentUserId || ws.userId || 'unknown'}`);
                    disconnectUnauthorizedWs(ws, 'Session revoked or expired');
                    return;
                }

                // 1. 待受登録
                if (type === 'register')
                {
                    if (!isValidSession(token, userId))
                    {
                        console.warn(`[Security Block] 不正または未認証セッションによる待受登録を拒否: ${userId}`);
                        if (ws.readyState === WebSocket.OPEN)
                        {
                            ws.send(JSON.stringify({ type: 'auth_error', message: '認証セッションが無効です。再ログインしてください' }));
                        }
                        ws.close(4001, 'Unauthorized');
                        return;
                    }

                    const prevUserEntry = users.get(userId);
                    if (prevUserEntry && prevUserEntry.ws && prevUserEntry.ws !== ws && prevUserEntry.ws.readyState === WebSocket.OPEN)
                    {
                        try { prevUserEntry.ws.close(4002, 'Replaced by new standby connection'); } catch (e) {}
                    }
                    const safeDisplayName = typeof data.name === 'string'
                        ? data.name.replace(/[\r\n\t\x00-\x1F\x7F]/g, '').trim().slice(0, 64) || '友だち'
                        : '友だち';

                    currentUserId = userId;
                    ws.userId = userId;
                    ws.sessionToken = token;
                    ws.sessionJti = extractTokenJti(token);
                    users.set(userId, { ws, name: safeDisplayName, token });
                    console.log(`[Register] User standby: ${userId} (${safeDisplayName})`);
                    ws.send(JSON.stringify({ type: 'registered', userId }));

                    if (offlineMessageQueue.has(userId))
                    {
                        const queuedMessages = offlineMessageQueue.get(userId) || [];
                        if (queuedMessages.length > 0 && ws.readyState === WebSocket.OPEN)
                        {
                            console.log(`[Offline Queue] 待受復帰した ${userId} へ保留メッセージ ${queuedMessages.length}件を一括バッチ配信`);
                            ws.send(JSON.stringify({
                                type: 'chat_messages_batch',
                                targetUserId: userId,
                                messages: queuedMessages
                            }));
                        }
                        offlineMessageQueue.delete(userId);
                        saveOfflineQueue();
                    }

                    if (offlineReadQueue.has(userId))
                    {
                        const queuedReads = offlineReadQueue.get(userId) || [];
                        if (queuedReads.length > 0 && ws.readyState === WebSocket.OPEN)
                        {
                            console.log(`[Offline Read Queue] 待受復帰した ${userId} へ保留既読通知 ${queuedReads.length}件を一括配信`);
                            for (const r of queuedReads)
                            {
                                ws.send(JSON.stringify({
                                    type: 'chat_read',
                                    fromUserId: r.fromUserId,
                                    targetUserId: r.targetUserId,
                                    messageIds: r.messageIds
                                }));
                            }
                            markOfflineReadsDelivered(userId);
                        }
                    }
                    return;
                }

                // 2. 着信コール通知
                if (type === 'call_invite')
                {
                    const rawTarget = data.targetUserId || data.targetId;
                    const targetUserId = typeof rawTarget === 'string' ? rawTarget.trim() : '';
                    const fromUserId = typeof data.fromUserId === 'string' ? data.fromUserId.trim() : '';
                    const timestamp = Number(data.timestamp) || 0;
                    const nonce = typeof data.nonce === 'string' ? data.nonce.trim() : '';
                    const callerUid = ws.userId || currentUserId;

                    if (!callerUid || (fromUserId && callerUid !== fromUserId))
                    {
                        console.warn(`[Call Invite Rejected] 未認証またはUID不一致の着信要求: callerUid=${callerUid}, fromUserId=${fromUserId}`);
                        if (ws.readyState === WebSocket.OPEN)
                        {
                            ws.send(JSON.stringify({ type: 'auth_error', message: '未認証の接続から着信を発信することはできません' }));
                        }
                        return;
                    }

                    if (timestamp <= 0 || !nonce || nonce.length < 8 || nonce.length > 128)
                    {
                        console.warn(`[Call Invite Rejected] timestampまたはnonce未指定の不正パケットを遮断 from ${fromUserId}`);
                        return;
                    }
                    const signedDiff = now - timestamp;
                    if (signedDiff < -15000 || signedDiff > 35000)
                    {
                        console.warn(`[Call Invite Rejected] タイムスタンプ期限切れ (diff=${signedDiff}ms) from ${callerUid}`);
                        return;
                    }
                    if (isCallInviteRateLimited(callerUid) || seenCallInviteNonces.has(nonce))
                    {
                        console.warn(`[Call Invite Rejected] レート超過またはNonce重複リプレイ検知 from ${callerUid}`);
                        return;
                    }

                    if (seenCallInviteNonces.size >= 5000)
                    {
                        const firstItem = seenCallInviteNonces.values().next().value;
                        seenCallInviteNonces.delete(firstItem);
                    }
                    seenCallInviteNonces.add(nonce);
                    setTimeout(() => { seenCallInviteNonces.delete(nonce); }, 80000);

                    const cleanTargetId = typeof targetUserId === 'string' ? targetUserId.trim() : '';
                    const roomStr = typeof data.roomId === 'string' ? data.roomId.trim() : '';
                    if (!cleanTargetId || !isValidUidFormat(cleanTargetId) || !isAuthorizedCallRoomId(roomStr, callerUid, cleanTargetId))
                    {
                        console.warn(`[Call Invite Rejected] 不正なroomIdまたは宛先指定を遮断: caller=${callerUid}, target=${cleanTargetId}, room=${roomStr}`);
                        return;
                    }

                    const verifiedSenderName = users.get(callerUid)?.name || '友だち';
                    const isVideo = data.isVideo === true || data.isVideo === 'true';
                    const targetEntry = users.get(cleanTargetId);
                    let forwardedViaWs = false;

                    if (targetEntry && targetEntry.ws.readyState === WebSocket.OPEN)
                    {
                        targetEntry.ws.send(JSON.stringify({
                            type: 'incoming_call',
                            fromUserId: callerUid,
                            fromName: verifiedSenderName,
                            roomId: roomStr,
                            isVideo,
                            timestamp,
                            nonce
                        }));
                        console.log(`[Call Invite] Forwarded via WebSocket from ${callerUid} to ${cleanTargetId} (name=${verifiedSenderName})`);
                        forwardedViaWs = true;
                    }

                    const targetFcm = fcmTokenStore.get(cleanTargetId);
                    if (targetFcm && targetFcm.fcmToken)
                    {
                        console.log(`[Call Invite] Triggering FCM Push to target: ${cleanTargetId} (wsOnline=${forwardedViaWs})`);
                        sendIncomingCallPush(targetFcm.fcmToken, {
                            fromUserId: callerUid,
                            fromName: verifiedSenderName,
                            roomId: roomStr,
                            isVideo,
                            timestamp,
                            nonce
                        });
                    }
                    else if (!forwardedViaWs)
                    {
                        console.warn(`[Call Invite Offline] 相手(${cleanTargetId})はWebSocket切断かつFCMトークン未登録`);
                        ws.send(JSON.stringify({ type: 'call_user_offline', targetUserId: cleanTargetId }));
                    }
                    return;
                }

                // 3. 着信拒否・キャンセル
                if (type === 'call_cancel' || type === 'call_decline')
                {
                    const callerUid = ws.userId || currentUserId;
                    if (!callerUid || !data.fromUserId || callerUid !== data.fromUserId)
                    {
                        console.warn(`[Call Cancel Block] 未認証または送信元UID不一致の切断要求を破棄: auth=${callerUid}, packet=${data.fromUserId}`);
                        return;
                    }
                    const targetUserId = typeof (data.targetUserId || data.targetId) === 'string'
                        ? (data.targetUserId || data.targetId).trim()
                        : '';
                    if (!targetUserId) { return; }

                    const safeCancelPacket = { type, fromUserId: callerUid, targetUserId };
                    if (typeof data.roomId === 'string' && data.roomId.trim())
                    {
                        safeCancelPacket.roomId = data.roomId.trim().slice(0, 128);
                    }
                    const targetEntry = users.get(targetUserId);
                    if (targetEntry && targetEntry.ws.readyState === WebSocket.OPEN)
                    {
                        targetEntry.ws.send(JSON.stringify(safeCancelPacket));
                    }
                    return;
                }

                // 4. チャットメッセージ ＆ ECDH鍵交換パケット中継 (共通chatRelayService使用)
                if (['chat_message', 'chat_key_ping', 'chat_key_pong'].includes(type))
                {
                    if (!currentUserId || !data.fromUserId || data.fromUserId !== currentUserId)
                    {
                        console.warn(`[Security Block] 未認証またはチャット送信元UID偽装を遮断: registered=${currentUserId}, packet=${data.fromUserId}`);
                        return;
                    }
                    if (isChatSendRateLimited(currentUserId))
                    {
                        console.warn(`[Rate Limit Exceeded] WSチャット送信レート超過を遮断: ${currentUserId}`);
                        return;
                    }
                    const targetUserId = typeof (data.targetUserId || data.targetId) === 'string'
                        ? (data.targetUserId || data.targetId).trim()
                        : '';
                    if (!targetUserId || (!isKnownTargetUid(targetUserId) && !isAllowedBotTargetUid(targetUserId)))
                    {
                        console.warn(`[Security Block] 未登録または不正な宛先UIDへのWSチャットを遮断: target=${targetUserId}`);
                        return;
                    }

                    const relayRes = relayEncryptedChatPacket({
                        fromUserId: currentUserId,
                        targetUserId,
                        pktType: type,
                        rawData: data,
                        queueLogPrefix: 'E2EE Chat Queue'
                    });

                    if (type === 'chat_message' && !relayRes.alreadyProcessed && ws.readyState === WebSocket.OPEN)
                    {
                        ws.send(JSON.stringify({
                            type: 'chat_sent_ack',
                            messageId: relayRes.cleanMessageId,
                            timestamp: Date.now()
                        }));
                    }
                    return;
                }

                // 4.9. 暗号鍵不一致(復号失敗)エラー通知中継
                if (type === 'chat_decrypt_error')
                {
                    const regUid = typeof currentUserId === 'string' ? currentUserId.trim() : '';
                    if (!regUid || isChatSendRateLimited(regUid)) { return; }
                    const rawTarget = data.targetUserId || data.targetId;
                    const targetUserId = typeof rawTarget === 'string' ? rawTarget.trim() : '';
                    if (!targetUserId || (!isKnownTargetUid(targetUserId) && !isAllowedBotTargetUid(targetUserId)))
                    {
                        return;
                    }
                    const msgId = typeof data.messageId === 'string' ? data.messageId.trim().slice(0, 64) : '';
                    relayChatDecryptError(regUid, targetUserId, msgId);
                    return;
                }

                // 5. 既読通知中継
                if (type === 'chat_read')
                {
                    const regUid = typeof currentUserId === 'string' ? currentUserId.trim() : '';
                    const senderUid = typeof data.fromUserId === 'string' ? data.fromUserId.trim() : '';
                    if (!regUid || (senderUid && senderUid !== regUid))
                    {
                        console.warn(`[Security Block] 未認証または既読送信元UID不一致を遮断: registered=${regUid}, packet=${senderUid}`);
                        return;
                    }
                    if (isChatSendRateLimited(regUid)) { return; }
                    const targetUserId = typeof (data.targetUserId || data.targetId) === 'string' ? (data.targetUserId || data.targetId).trim() : '';
                    // VULN-33是正: 既知宛先または許可Botのみ受理し、架空UIDによるキュー汚染・押し出しを遮断
                    if (!targetUserId || (!isKnownTargetUid(targetUserId) && !isAllowedBotTargetUid(targetUserId))) { return; }

                    const rawIds = Array.isArray(data.messageIds) ? data.messageIds : (Array.isArray(data.ids) ? data.ids : []);
                    relayChatReadReceipt({
                        fromUserId: regUid,
                        targetUserId,
                        rawMessageIds: rawIds,
                        maxIdLen: 64,
                        maxCount: 100,
                        logPrefix: 'WS Chat Read'
                    });
                    return;
                }

                // 6. 通話ルームJoin
                if (type === 'join')
                {
                    if (!data.token || !isValidSession(data.token, userId))
                    {
                        console.warn(`[Security Block] 不正または無効なセッションのWebSocket参加要求を遮断: User=${userId}, Room=${roomId}`);
                        ws.send(JSON.stringify({ type: 'error', message: 'Unauthorized session' }));
                        ws.close(4001, 'Unauthorized session');
                        return;
                    }
                    if (currentUserId && currentUserId !== userId)
                    {
                        console.warn(`[Security Block] WebSocket識別子の切り替え試行を遮断: current=${currentUserId}, requested=${userId}`);
                        ws.send(JSON.stringify({ type: 'error', message: 'User identity mismatch on socket' }));
                        ws.close(4003, 'User identity mismatch');
                        return;
                    }

                    const roomStr = typeof roomId === 'string' ? roomId.trim() : '';
                    if (!isAuthorizedCallRoomId(roomStr, userId))
                    {
                        console.warn(`[Security Block] 権限のない通話ルームへの不正Joinを遮断: User=${userId}, Room=${roomStr}`);
                        ws.send(JSON.stringify({ type: 'error', message: 'Forbidden room access' }));
                        ws.close(4003, 'Forbidden room access');
                        return;
                    }

                    enforceMapSizeCap(rooms, 1000);
                    if (!rooms.has(roomStr)) { rooms.set(roomStr, new Set()); }
                    const room = rooms.get(roomStr);

                    if (currentRoomId && currentRoomId !== roomStr && rooms.has(currentRoomId))
                    {
                        const oldRoom = rooms.get(currentRoomId);
                        oldRoom.forEach((client) =>
                        {
                            if (client.ws === ws || client.userId === userId)
                            {
                                oldRoom.delete(client);
                            }
                            else if (client.ws && client.ws.readyState === WebSocket.OPEN)
                            {
                                try { client.ws.send(JSON.stringify({ type: 'left', peerId: userId })); } catch (e) {}
                            }
                        });
                        if (oldRoom.size === 0) { rooms.delete(currentRoomId); }
                    }

                    room.forEach((client) =>
                    {
                        if (client.ws === ws || client.userId === userId)
                        {
                            room.delete(client);
                            if (client.ws && client.ws !== ws && client.ws.readyState === WebSocket.OPEN)
                            {
                                try { client.ws.close(4002, 'Replaced by new call session'); } catch (e) {}
                            }
                        }
                    });
                    if (room.size >= 2)
                    {
                        console.warn(`[Security Block] 通話ルーム定員(2名)超過の参加要求を遮断: User=${userId}, Room=${roomStr}`);
                        ws.send(JSON.stringify({ type: 'error', message: 'Room is full' }));
                        return;
                    }

                    currentRoomId = roomStr;
                    currentUserId = userId;
                    ws.userId = userId;
                    ws.sessionToken = data.token;
                    ws.sessionJti = extractTokenJti(data.token);

                    const isCaller = Boolean(data.isCaller);
                    const sigVer = (Number.isInteger(data.sigVer) && data.sigVer >= 1 && data.sigVer <= 10) ? data.sigVer : 1;
                    const sigNonce = (typeof data.sigNonce === 'string' && /^[A-Za-z0-9+/=_-]{16,64}$/.test(data.sigNonce.trim()))
                        ? data.sigNonce.trim()
                        : '';
                    const sigNonceSig = (typeof data.sigNonceSig === 'string' && /^[A-Za-z0-9+/=_-]{16,512}$/.test(data.sigNonceSig.trim()))
                        ? data.sigNonceSig.trim()
                        : '';
                    room.forEach((client) =>
                    {
                        if (client.ws !== ws && client.ws.readyState === WebSocket.OPEN)
                        {
                            const toPeer = { type: 'joined', peerId: userId, isCaller, sigVer };
                            if (sigNonce) { toPeer.sigNonce = sigNonce; }
                            if (sigNonceSig) { toPeer.sigNonceSig = sigNonceSig; }
                            client.ws.send(JSON.stringify(toPeer));
                            const toSelf = {
                                type: 'joined',
                                peerId: client.userId,
                                isCaller: Boolean(client.isCaller),
                                sigVer: client.sigVer || 1
                            };
                            if (client.sigNonce) { toSelf.sigNonce = client.sigNonce; }
                            if (client.sigNonceSig) { toSelf.sigNonceSig = client.sigNonceSig; }
                            ws.send(JSON.stringify(toSelf));
                        }
                    });

                    room.add({ ws, userId, isCaller, sigVer, sigNonce, sigNonceSig });
                    console.log(`[Join] Room: ${roomStr}, User: ${userId}, isCaller: ${isCaller}, Count: ${room.size}`);
                    return;
                }

                // 7. WebRTC SDP / ICE / Avatar 同期
                if (['offer', 'answer', 'candidate', 'avatar_sync'].includes(type))
                {
                    if (!currentUserId || !currentRoomId)
                    {
                        console.warn(`[Security Block] 未Joinソケットからのシグナリングパケットを遮断: ${type}`);
                        return;
                    }
                    if (message.length > 64 * 1024)
                    {
                        console.warn(`[Security Block] 許容サイズ(64KB)超過のシグナリングパケットを破棄: ${type}`);
                        return;
                    }

                    const senderId = data.userId || data.fromUserId;
                    if (senderId && senderId !== currentUserId)
                    {
                        console.warn(`[Security Block] シグナリングなりすましパケットを遮断: current=${currentUserId}, payloadSender=${senderId}`);
                        return;
                    }
                    if (isCallSignalRateLimited(currentUserId))
                    {
                        console.warn(`[Rate Limit Exceeded] 通話シグナリング送信レート超過を遮断: uid=${currentUserId}`);
                        return;
                    }
                    const safeSignalPacket = sanitizeSignalForwardPacket(type, currentRoomId, currentUserId, data);
                    if (!safeSignalPacket)
                    {
                        console.warn(`[Security Block] 不正形式の通話シグナリングパケットを遮断: type=${type}, uid=${currentUserId}`);
                        return;
                    }
                    const forwardStr = JSON.stringify(safeSignalPacket);

                    if (rooms.has(currentRoomId))
                    {
                        const room = rooms.get(currentRoomId);
                        let isMemberSocket = false;
                        room.forEach((client) =>
                        {
                            if (client.ws === ws) { isMemberSocket = true; }
                        });
                        if (!isMemberSocket)
                        {
                            console.warn(`[Security Block] 退出/置換済みソケットからのシグナリング注入を遮断: uid=${currentUserId}`);
                            return;
                        }
                        room.forEach((client) =>
                        {
                            if (client.ws !== ws && client.ws.readyState === WebSocket.OPEN)
                            {
                                client.ws.send(forwardStr);
                            }
                        });
                    }
                    return;
                }

                if (type === 'leave')
                {
                    removeClientFromRoom(ws, currentRoomId, currentUserId);
                    currentRoomId = null;
                }
            }
            catch (e)
            {
                console.error('JSON parse or forward error:', e.message);
            }
        };

        let wsMessageChain = Promise.resolve();
        ws.pendingMessageCount = 0;
        ws.on('message', (message) =>
        {
            // VULN-38是正: 未認証ソケットの16KB上限を非同期キュー投入前に同期検証
            const syncMaxBytes = (currentUserId || ws.userId) ? (512 * 1024) : (16 * 1024);
            const msgBytes = Buffer.isBuffer(message) ? message.length : Buffer.byteLength(String(message), 'utf8');
            if (msgBytes > syncMaxBytes)
            {
                console.warn(`[Security Block] 許容サイズ(${syncMaxBytes}B)超過のWebSocketパケットを即時遮断: size=${msgBytes}`);
                ws.close(1009, 'Message too big');
                return;
            }
            if (ws.pendingMessageCount >= 200)
            {
                console.warn(`[WS DoS Block] 未処理キュー上限(200)超過のため切断: uid=${currentUserId || 'unknown'}`);
                ws.terminate();
                return;
            }
            if (ws.pendingMessageCount >= 100)
            {
                console.warn(`[WS DoS Block] 未処理キュー上限(100)超過のためメッセージを破棄: uid=${currentUserId || 'unknown'}`);
                return;
            }
            ws.pendingMessageCount++;
            wsMessageChain = wsMessageChain
                .then(() => handleWsMessage(message))
                .catch((e) => { console.error('WS message chain error:', e.message); })
                .finally(() => { ws.pendingMessageCount = Math.max(0, ws.pendingMessageCount - 1); });
        });

        let isCleanedUp = false;
        const onCloseOrError = () =>
        {
            if (isCleanedUp) { return; }
            isCleanedUp = true;
            clearTimeout(unauthTimeout);
            const count = wsIpConnectionCount.get(wsClientIp) || 1;
            if (count <= 1) { wsIpConnectionCount.delete(wsClientIp); }
            else { wsIpConnectionCount.set(wsClientIp, count - 1); }

            if (currentUserId && users.get(currentUserId)?.ws === ws)
            {
                users.delete(currentUserId);
                console.log(`[Unregister] Standby disconnected: ${currentUserId}`);
            }
            removeClientFromRoom(ws, currentRoomId, currentUserId);
        };

        ws.on('close', onCloseOrError);
        ws.on('error', onCloseOrError);
    });

    return wss;
}

module.exports = {
    setupWebSocketServer
};

return module.exports;
})({ exports: {} }, {});

// ==================== [Main: server.js] ====================
// 変更日時：2026年11月19日 18時46分
// WebRTC Signaling Server エントリポイント (モジュール分割リファクタリング版)
// 【AI厳守ルール】本ファイルまたは ./modules/*.js を変更した際は、必ず `node scripts/bundle_server_for_github.js` を実行し、
// `server/server_single_for_github.js` に最新の変更内容を完全上書き反映すること（詳細は「docs/サーバー更新指示書.txt」参照）。
// 構成モジュール:
//  - ./modules/stateStore.js          : セッション・オフラインキュー・FCMトークン・非同期デバウンス暗号化ストア
//  - ./modules/pushAndMail.js         : Firebase Admin FCMプッシュ送信・GAS/SMTPメール送信
//  - ./modules/chatRelayService.js    : HTTP/WS共通のE2EEチャット・既読・復号エラー中継サービス
//  - ./modules/httpAuthRoutes.js      : 2段階認証OTP・セッション更新/再バインド・FCM登録API
//  - ./modules/httpKarexAuthRoutes.js : KareX Firebase Custom Token ＆ Supabase User JWT 発行API
//  - ./modules/httpVaultRoutes.js     : 認証必須Vaultプロキシ・鍵ラップシークレット配布API
//  - ./modules/httpChatAndFileRoutes.js: チャット保留取得・既読・メッセージ送信・暗号化ファイル転送API
//  - ./modules/wsSignaling.js         : WebSocket P2P通話シグナリング ＆ E2EEチャット中継

const http = require('http');
const { ipConnectionTracker, enforceMapSizeCap, resolveClientIp, flushAllStoresSync, flushAllStoresAsync, sendJson } = __requireModule('./modules/stateStore');
const { handleAuthRoutes } = __requireModule('./modules/httpAuthRoutes');
const { handleKarexAuthRoutes } = __requireModule('./modules/httpKarexAuthRoutes');
const { handleVaultRoutes } = __requireModule('./modules/httpVaultRoutes');
const { handleChatAndFileRoutes } = __requireModule('./modules/httpChatAndFileRoutes');
const { setupWebSocketServer } = __requireModule('./modules/wsSignaling');

const port = process.env.PORT || 3000;

// HTTPサーバー (セキュリティヘッダー・レート制限・REST APIディスパッチ)
const server = http.createServer(async (req, res) =>
{
    try
    {
        // セキュリティヘッダー付与
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('X-XSS-Protection', '1; mode=block');
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        res.setHeader('Content-Security-Policy', "default-src 'none'");

        // VULN-52是正: CORSワイルドカード(*)を撤廃し、特定信頼オリジンまたはネイティブアプリ直接通信のみ許可
        const origin = req.headers['origin'];
        const allowedOrigins = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
        if (origin && allowedOrigins.includes(origin))
        {
            res.setHeader('Access-Control-Allow-Origin', origin);
            res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
            res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Device-Uid, X-Target-Uid');
        }

        if (req.method === 'OPTIONS')
        {
            if (origin && allowedOrigins.includes(origin))
            {
                res.writeHead(204);
                res.end();
                return;
            }
            res.writeHead(403);
            res.end();
            return;
        }

        const url = req.url || '';

        // VULN-182是正: ヘルスチェック(/health)をレートリミット判定の最優先前に処理し、Renderコンテナ強制再起動ループを完全阻止
        if (req.method === 'GET' && (url === '/' || url === '/health'))
        {
            return sendJson(res, 200, {
                status: 'ok',
                server: 'CellPhone Signaling Server'
            });
        }

        // 信頼プロキシホップ設定に基づく安全なIP抽出と期限切れ優先掃除
        const clientIp = resolveClientIp(req);
        const now = Date.now();
        let ipRecord = ipConnectionTracker.get(clientIp);
        if (!ipRecord || now > ipRecord.resetTime)
        {
            if (ipConnectionTracker.size >= 5000)
            {
                for (const [k, rec] of ipConnectionTracker.entries())
                {
                    if (!rec || now > rec.resetTime) { ipConnectionTracker.delete(k); }
                }
            }
            enforceMapSizeCap(ipConnectionTracker, 5000);
            ipRecord = { count: 0, resetTime: now + 60000 };
            ipConnectionTracker.set(clientIp, ipRecord);
        }
        ipRecord.count++;
        if (ipRecord.count > 300)
        {
            return sendJson(res, 429, { success: false, error: 'アクセス過多のため一時的に制限されています。少し待って再試行してください' });
        }

        // 認証・FCMトークン系APIのディスパッチ
        if (await handleAuthRoutes(req, res, url))
        {
            return;
        }

        // KareX (second-onl) Firebase/Supabase認証トークン配布APIのディスパッチ
        if (await handleKarexAuthRoutes(req, res, url))
        {
            return;
        }

        // 認証必須アカウントVaultプロキシAPIのディスパッチ
        if (await handleVaultRoutes(req, res, url))
        {
            return;
        }

        // チャット・暗号化ファイル転送系APIのディスパッチ
        if (await handleChatAndFileRoutes(req, res, url))
        {
            return;
        }

        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found');
    }
    catch (err)
    {
        console.error('[HTTP Server Unhandled Error]', err && err.message ? err.message : err);
        if (!res.headersSent)
        {
            const code = err && err.statusCode === 413 ? 413 : 500;
            res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: false, error: code === 413 ? 'リクエストサイズ上限を超過しました' : '内部サーバーエラーが発生しました' }));
        }
    }
});

// WebSocketサーバーのバインド
setupWebSocketServer(server);

// グレースフルシャットダウン
// VULN-05是正: SIGTERM / SIGINT受信時にローカル暗号化保存と進行中Supabaseアップサート完了を待機
let isShuttingDown = false;
async function handleShutdownSignal(signalName)
{
    if (isShuttingDown) { return; }
    isShuttingDown = true;
    console.log(`[${signalName}] シグナル受信: データを同期保存・Supabaseミラー待機してシャットダウンします`);
    try
    {
        await flushAllStoresAsync(4000);
    }
    catch (_)
    {
        flushAllStoresSync();
    }
    process.exit(0);
}

process.on('SIGTERM', () => handleShutdownSignal('SIGTERM'));

process.on('SIGINT', () => handleShutdownSignal('SIGINT'));

// サーバー起動
server.listen(port, () =>
{
    console.log(`Signaling & Auth OTP Server listening on port ${port}`);
});

