// App Lock by Emam Tech Community — free backend (Cloudflare Worker + D1)
// কাজ: Admin <-> User ফোনের মধ্যে শুধু (১) app-এর নাম/package তালিকা,
// (২) lock config, (৩) lock/অনুমতির অবস্থা sync করা।
// Gallery, contact, message, call, location, file — কিছুই নেওয়া হয় না,
// endpoint-গুলো allowlist ছাড়া অন্য field পড়েই না।
// Consent: User ফোনে স্পষ্ট রাজি (consent:true) ছাড়া claim হয় না।
// Pairing: Admin ১৫ মিনিটের window খুললেই শুধু ৫ সংখ্যার code দিয়ে
// একবার claim করা যায়; claim হলেই code মরে যায়। তারপর লম্বা গোপন
// token দিয়ে sync হয়, token server-এ hash হয়ে থাকে।

const PAIR_WINDOW_MS = 15 * 60 * 1000;
const MAX_APPS = 500;
const MAX_CONFIG = 20000;
// v7.7 আসল app logo: ছোট 48px PNG base64, প্রতি app সর্বোচ্চ এত অক্ষর,
// সব মিলিয়ে মোট সীমা — বেশি হলে logo বাদ, app তালিকা ঠিক থাকে।
const MAX_ICON_B64 = 10000;
const MAX_ICONS_TOTAL_B64 = 800000;
const ICON_RE = /^(iVBORw0KGgo|UklGR)[A-Za-z0-9+/]+={0,2}$/;
const PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}
async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function randomToken() {
  const a = new Uint8Array(32);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function cleanText(v, max) {
  return typeof v === "string" ? v.trim().slice(0, max) : "";
}
function validDeviceId(v) {
  return typeof v === "string" && /^[A-Za-z0-9-]{8,64}$/.test(v);
}
async function rateLimited(db, bucket, ip, limit, windowMs, now) {
  const ipHash = await sha256(bucket + ":" + ip);
  const recent = await db
    .prepare("SELECT COUNT(*) AS n FROM claim_attempts WHERE ip_hash=? AND at>?")
    .bind(ipHash, now - windowMs).first();
  if (recent && recent.n >= limit) return true;
  await db.prepare("INSERT INTO claim_attempts (ip_hash, at) VALUES (?,?)")
    .bind(ipHash, now).run();
  return false;
}
function validPairCode(v) {
  return typeof v === "string" && /^(\d{5}|\d{8})$/.test(v.trim().replace(/[\s-]+/g, ""));
}
function cleanIcon(v) {
  if (typeof v !== "string") return "";
  const t = v.trim();
  if (t.length < 100 || t.length > MAX_ICON_B64 || t.length % 4 !== 0) return "";
  if (!ICON_RE.test(t)) return "";
  return t;
}
function cleanApps(input) {
  if (!Array.isArray(input)) return null;
  const seen = new Set();
  const out = [];
  let iconTotal = 0;
  for (const a of input.slice(0, MAX_APPS)) {
    if (!a || typeof a !== "object") continue;
    const pkg = cleanText(a.package, 200);
    if (!PKG_RE.test(pkg) || seen.has(pkg)) continue;
    seen.add(pkg);
    let icon = cleanIcon(a.icon);
    if (icon && iconTotal + icon.length > MAX_ICONS_TOTAL_B64) icon = "";
    iconTotal += icon.length;
    const item = { label: cleanText(a.label, 80) || pkg, package: pkg };
    if (icon) item.icon = icon;
    out.push(item);
  }
  return out;
}
function cleanStatus(input) {
  const s = input && typeof input === "object" ? input : {};
  const bool = (v) => v === true;
  return {
    usage: bool(s.usage),
    overlay: bool(s.overlay),
    fullScreen: bool(s.fullScreen),
    battery: bool(s.battery),
    lockActive: bool(s.lockActive),
    appliedConfigVersion: Number.isInteger(s.appliedConfigVersion) ? s.appliedConfigVersion : 0,
    guardAlive: bool(s.guardAlive),
    pendingVersion: Number.isInteger(s.pendingVersion) ? s.pendingVersion : 0,
    // battery % শুধু সংখ্যা 0-100; SIM operator শুধু নাম, নম্বর কখনো না
    batteryLevel: Number.isInteger(s.batteryLevel) && s.batteryLevel >= 0 && s.batteryLevel <= 100
      ? s.batteryLevel : -1,
    simOperator: typeof s.simOperator === "string"
      ? s.simOperator.replace(/[^\p{L}0-9: \u2022]/gu, "").replace(/ +/g, " ").trim().slice(0, 90) : "",
    // v10.2: সব SIM-এর operator নাম (dual SIM), নম্বর কখনো না
    simOperators: Array.isArray(s.simOperators)
      ? s.simOperators.filter((x) => typeof x === "string")
          .map((x) => x.replace(/[^\p{L} ]/gu, "").replace(/ +/g, " ").trim().slice(0, 40))
          .filter(Boolean).slice(0, 4)
      : [],
    simCount: Number.isInteger(s.simCount) && s.simCount >= 0 && s.simCount <= 4
      ? s.simCount : 0,
    batteryCharging: bool(s.batteryCharging),
    networkType: ["wifi", "mobile", "ethernet", "online", "offline"].includes(s.networkType)
      ? s.networkType : "",
    storageFreeMb: Number.isInteger(s.storageFreeMb) && s.storageFreeMb >= 0
      ? s.storageFreeMb : -1,
    storageTotalMb: Number.isInteger(s.storageTotalMb) && s.storageTotalMb >= 0
      ? s.storageTotalMb : -1,
    ramFreeMb: Number.isInteger(s.ramFreeMb) && s.ramFreeMb >= 0 ? s.ramFreeMb : -1,
    ramTotalMb: Number.isInteger(s.ramTotalMb) && s.ramTotalMb >= 0 ? s.ramTotalMb : -1,
    screenOn: bool(s.screenOn),
    deviceTimeMillis: Number.isInteger(s.deviceTimeMillis) && s.deviceTimeMillis > 0
      ? s.deviceTimeMillis : 0,
    timeZone: cleanText(s.timeZone, 60),
    accessibility: bool(s.accessibility),
    exactAlarm: bool(s.exactAlarm),
    installUnknown: bool(s.installUnknown),
    // v10.2: আগে এই দুটো field server ফেলে দিত — hide-এর আসল খবর
    // আর কখন report এলো Admin ঠিকমতো পেত না
    desiredHidden: bool(s.desiredHidden),
    reportedAt: Number.isInteger(s.reportedAt) && s.reportedAt > 0 ? s.reportedAt : 0,
    // v7.8 মুছা-আটকানো (permission সতর্ক)
    deviceAdmin: bool(s.deviceAdmin),
    // v9.8 protection বন্ধ হওয়ার সময় + Admin update-এর জবাব
    deleteProtectionOffAt: Number.isInteger(s.deleteProtectionOffAt)
      && s.deleteProtectionOffAt > 0 ? s.deleteProtectionOffAt : 0,
    updateRequestAckId: cleanText(s.updateRequestAckId, 80),
    updateResult: cleanText(s.updateResult, 160),
    // v11.8 remote uninstall-এর ack + ফল
    uninstallAckId: cleanText(s.uninstallAckId, 80),
    uninstallResult: cleanText(s.uninstallResult, 160),
    notification: bool(s.notification),
    // v12.2: notification category (পুরনো app পাঠায় না -> null)
    notifyUpdate: typeof s.notifyUpdate === "boolean" ? s.notifyUpdate : null,
    notifyOther: typeof s.notifyOther === "boolean" ? s.notifyOther : null,
    iconHidden: bool(s.iconHidden),
    // v12.3: unhide যাচাই — app list/home icon (পুরনো app -> null)
    launcherVisible: typeof s.launcherVisible === "boolean" ? s.launcherVisible : null,
    homeIconPinned: typeof s.homeIconPinned === "boolean" ? s.homeIconPinned : null,
    homeIconPending: typeof s.homeIconPending === "boolean" ? s.homeIconPending : null,
    // v12.4: Uninstall Code পৌঁছেছে কিনা + guard চেষ্টা (পুরনো app -> null/0)
    uninstallCodeSet: typeof s.uninstallCodeSet === "boolean" ? s.uninstallCodeSet : null,
    uninstallGuardAttemptAt: Number.isInteger(s.uninstallGuardAttemptAt)
      && s.uninstallGuardAttemptAt > 0 ? s.uninstallGuardAttemptAt : 0,
    // v7.8 আজকের ব্যবহার: শুধু package + মিনিট, সর্বোচ্চ ৩০টা
    usageToday: cleanUsage(s.usageToday),
    // v7.8 সময় বাড়ানোর অনুরোধ (Admin সিদ্ধান্ত না দেওয়া পর্যন্ত)
    extendRequest: cleanExtendRequest(s.extendRequest),
    cancelExtendRequestId: cleanText(s.cancelExtendRequestId, 80),
    // v8.8 ফোনের আসল নাম/model/Android (Admin card auto)
    deviceName: cleanText(s.deviceName, 80),
    manufacturer: cleanText(s.manufacturer, 40),
    model: cleanText(s.model, 80),
    androidVersion: cleanText(s.androidVersion, 20),
    appVersion: cleanText(s.appVersion, 20),
  };
}

function cleanUsage(input) {
  if (!Array.isArray(input)) return [];
  const out = [];
  const seen = new Set();
  for (const u of input.slice(0, 30)) {
    if (!u || typeof u !== "object") continue;
    const pkg = cleanText(u.package, 200);
    const min = Number.isInteger(u.minutes) ? u.minutes : -1;
    if (!PKG_RE.test(pkg) || seen.has(pkg) || min < 1 || min > 1440) continue;
    seen.add(pkg);
    out.push({ package: pkg, minutes: min });
  }
  out.sort((a, b) => b.minutes - a.minutes);
  return out;
}
function cleanExtendRequest(input) {
  if (!input || typeof input !== "object") return null;
  const id = cleanText(input.id, 80);
  const pkg = cleanText(input.package, 200);
  if (!id || !PKG_RE.test(pkg)) return null;
  return {
    id,
    package: pkg,
    label: cleanText(input.label, 80) || pkg,
    // v11.2: User popup-এ লেখা unlock-এর কারণ (সর্বোচ্চ ৩০০ অক্ষর)
    reason: cleanText(input.reason, 300),
    at: Number.isInteger(input.at) && input.at > 0 ? input.at : 0,
  };
}
// v11.8 remote uninstall: Admin tick করা app — সর্বোচ্চ ৫০টা, শুধু
// ঠিক package নাম; App Lock নিজে, জরুরি system আর Settings কখনো নয়।
const UNINSTALL_BLOCKED = new Set([
  "com.emamtech.applock.admin", "com.emamtech.applock.user",
  "com.android.settings", "com.android.systemui", "com.android.phone",
  "com.android.dialer", "com.google.android.dialer",
  "com.samsung.android.dialer", "com.android.incallui",
  "com.google.android.incallui", "com.samsung.android.incallui",
  "com.android.emergency", "com.google.android.emergency",
  "com.android.contacts", "com.google.android.contacts",
  "com.samsung.android.contacts", "com.android.server.telecom",
  "com.android.permissioncontroller",
  "com.google.android.permissioncontroller",
  "com.android.packageinstaller", "com.google.android.packageinstaller",
  "com.android.launcher", "com.android.launcher2", "com.android.launcher3",
  "com.google.android.apps.nexuslauncher", "com.sec.android.app.launcher",
  "com.miui.home", "com.huawei.android.launcher",
  "com.oneplus.launcher", "com.oppo.launcher", "com.vivo.launcher",
  "com.transsion.hilauncher", "com.realme.launcher",
  "com.nothing.launcher",
]);
function cleanUninstallApps(input) {
  if (!Array.isArray(input)) return null;
  const seen = new Set();
  const out = [];
  for (const a of input.slice(0, 50)) {
    if (!a || typeof a !== "object") continue;
    const pkg = cleanText(a.package, 200);
    if (!PKG_RE.test(pkg) || seen.has(pkg)
      || pkg.startsWith("com.emamtech.applock")
      || UNINSTALL_BLOCKED.has(pkg)) continue;
    seen.add(pkg);
    out.push({ label: cleanText(a.label, 80) || pkg, package: pkg });
  }
  return out;
}
function validConfig(v) {
  return typeof v === "string" && v.length <= MAX_CONFIG && v.split("@@").length >= 5;
}
async function bodyOf(req) {
  try {
    const t = await req.text();
    if (t.length > 1500000) return null;
    return JSON.parse(t || "{}");
  } catch {
    return null;
  }
}
function bearer(req) {
  const h = req.headers.get("authorization") || "";
  return h.startsWith("Bearer ") ? h.slice(7).trim() : "";
}
async function deviceById(db, id) {
  return db.prepare("SELECT * FROM devices WHERE id = ?").bind(id).first();
}
// v13.3: token hash constant-time compare (timing দিয়ে অনুমান বন্ধ)
function timingSafeEqual(a, b) {
  const x = String(a || ""), y = String(b || "");
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++)
    diff |= (x.charCodeAt(i % (x.length || 1)) || 0) ^ (y.charCodeAt(i % (y.length || 1)) || 0);
  return diff === 0 && x.length === y.length && x.length > 0;
}
async function requireAdmin(db, req, id) {
  const row = await deviceById(db, id);
  if (!row) return { error: json({ error: "device_not_found" }, 404) };
  const tok = bearer(req);
  if (!tok || !timingSafeEqual(await sha256(tok), row.admin_token_hash))
    return { error: json({ error: "admin_token_wrong" }, 401) };
  return { row };
}
async function requireUser(db, req, id) {
  const row = await deviceById(db, id);
  if (!row) return { error: json({ error: "device_not_found" }, 404) };
  const tok = bearer(req);
  if (!row.user_token_hash || !tok || !timingSafeEqual(await sha256(tok), row.user_token_hash))
    return { error: json({ error: "user_token_wrong" }, 401) };
  return { row };
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const db = env.DB;
    const now = Date.now();
    try {
      if (req.method === "GET" && path === "/") {
        return json({ ok: true, app: "App Lock by Emam Tech Community", sync: ["apps", "lock-config", "status"] });
      }


      // v7.3 auto update: latest version জানাও। APK public জায়গায় থাকে
      // (তাতে কোনো secret নাই, শুধু server ঠিকানা)। নতুন version দিলে
      // এখানে versionCode/versionName বাড়িয়ে APK file বদলে দিলেই হবে।
      if (req.method === "GET" && path === "/v1/version") {
        return json({
          ok: true,
          admin: { versionCode: 115, versionName: "13.5",
            changelog: "Android 14+ একই ফোন sync fix, সব ভাষায় uninstall guard, shade-এ lock থাকবে",
            sha256: "0c7d741dda127c4c44bcd67101f1e155cb8666de45f8d25e87684f75540ae2d2", size: 1210221,
            url: "https://raw.githubusercontent.com/chapaibloodsupport/app-lock-updates/main/App-Lock-admin.apk" },
          user: { versionCode: 115, versionName: "13.5",
            changelog: "Android 14+ একই ফোন sync fix, সব ভাষায় uninstall guard, shade-এ lock থাকবে",
            sha256: "66ee6f252c6ee953edd5462ae9da0809acacacf3ae05a15e97d57b14dde4b2e5", size: 546598,
            url: "https://raw.githubusercontent.com/chapaibloodsupport/app-lock-updates/main/App-Lock-user.apk" },
        });
      }

      // Admin: নতুন ফোনের category server-এ বানাও, pairing window খোলো।
      // adminToken শুধু এই একবারই ফেরত আসে, Admin app-এ save থাকে।
      if (req.method === "POST" && path === "/v1/devices") {
        const b = await bodyOf(req);
        if (!b || !validPairCode(b.pairCode)) return json({ error: "pair_code_invalid" }, 400);
        const name = cleanText(b.name, 80);
        if (!name) return json({ error: "name_required" }, 400);
        const ip = req.headers.get("cf-connecting-ip") || "unknown";
        if (await rateLimited(db, "create", ip, 30, 3600000, now))
          return json({ error: "too_many_attempts" }, 429);
        // ৭ দিনের বেশি পুরনো unclaimed ফোন পরিষ্কার
        await db.prepare("DELETE FROM devices WHERE user_token_hash IS NULL AND created_at<?")
          .bind(now - 7 * 86400000).run();
        const pairHash = await sha256("pair:" + b.pairCode.trim().replace(/[\s-]+/g, ""));
        const dup = await db.prepare(
          "SELECT id FROM devices WHERE pair_code_hash=? AND pair_expires_at>? AND user_token_hash IS NULL")
          .bind(pairHash, now).first();
        if (dup) return json({ error: "pair_code_in_use" }, 409);
        const id = crypto.randomUUID();
        const adminToken = randomToken();
        await db
          .prepare(
            `INSERT INTO devices (id,name,model,pair_code_hash,pair_expires_at,admin_token_hash,created_at,updated_at)
             VALUES (?,?,?,?,?,?,?,?)`
          )
          .bind(id, name, cleanText(b.model, 80), pairHash,
            now + PAIR_WINDOW_MS, await sha256(adminToken), now, now)
          .run();
        return json({ deviceId: id, adminToken, pairExpiresAt: now + PAIR_WINDOW_MS }, 201);
      }

      const m = path.match(/^\/v1\/devices\/([^/]+)(\/(pair-window|config|extend-clear|update-request|uninstall-request))?$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        if (!validDeviceId(id)) return json({ error: "device_id_invalid" }, 400);
        const sub = m[3] || "";

        // Admin: আবার pairing window খোলো (নতুন/একই code, ১৫ মিনিট)।
        // আগের User token সঙ্গে সঙ্গে বাতিল — নতুন করে claim করতে হবে।
        if (req.method === "POST" && sub === "pair-window") {
          const { row, error } = await requireAdmin(db, req, id);
          if (error) return error;
          const b = await bodyOf(req);
          if (!b || !validPairCode(b.pairCode)) return json({ error: "pair_code_invalid" }, 400);
          const ph = await sha256("pair:" + b.pairCode.trim().replace(/[\s-]+/g, ""));
          const dup2 = await db.prepare(
            "SELECT id FROM devices WHERE pair_code_hash=? AND pair_expires_at>? AND user_token_hash IS NULL AND id<>?")
            .bind(ph, now, row.id).first();
          if (dup2) return json({ error: "pair_code_in_use" }, 409);
          // v13.0: নতুন pairing-এ আগের ফোনের pending request/decision
          // নতুন ফোনে যাবে না
          let pst = {};
          try { pst = JSON.parse(row.status_json || "{}"); } catch { pst = {}; }
          delete pst.extendRequest; delete pst.extendDecision;
          delete pst.updateRequest; delete pst.uninstallRequest;
          await db
            .prepare("UPDATE devices SET pair_code_hash=?, pair_expires_at=?, user_token_hash=NULL, status_json=?, apps_json='[]', updated_at=? WHERE id=?")
            .bind(ph, now + PAIR_WINDOW_MS, JSON.stringify(pst), now, row.id)
            .run();
          return json({ ok: true, pairExpiresAt: now + PAIR_WINDOW_MS });
        }

        // Admin: ফোনের app তালিকা + অবস্থা দেখো
        if (req.method === "GET" && sub === "") {
          const { row, error } = await requireAdmin(db, req, id);
          if (error) return error;
          return json({
            deviceId: row.id, name: row.name, model: row.model,
            claimed: !!row.user_token_hash, consentAt: row.consent_at,
            apps: JSON.parse(row.apps_json || "[]"),
            status: JSON.parse(row.status_json || "{}"),
            configVersion: row.config_version,
            lastSeenAt: row.last_seen_at,
            pairExpiresAt: row.pair_expires_at,
          });
        }

        // Admin: lock config পাঠাও (User ফোন online হলেই পেয়ে যাবে)
        if (req.method === "PUT" && sub === "config") {
          const { row, error } = await requireAdmin(db, req, id);
          if (error) return error;
          const b = await bodyOf(req);
          if (!b || !validConfig(b.config)) return json({ error: "config_invalid" }, 400);
          await db
            .prepare("UPDATE devices SET config=?, config_version=config_version+1, updated_at=? WHERE id=?")
            .bind(b.config, now, row.id)
            .run();
          const fresh = await deviceById(db, row.id);
          const version = fresh ? fresh.config_version : row.config_version + 1;
          return json({ ok: true, configVersion: version, claimed: !!row.user_token_hash });
        }

        // Admin: সময় বাড়ানোর অনুরোধের সিদ্ধান্ত — card সরাও, User-কে
        // cleared id জানাও যাতে একই অনুরোধ আবার না আসে।
        if (req.method === "POST" && sub === "extend-clear") {
          const { row, error } = await requireAdmin(db, req, id);
          if (error) return error;
          const b = await bodyOf(req);
          const reqId = cleanText(b && b.requestId, 80);
          const decision = b && (b.decision === "approved" || b.decision === "rejected")
            ? b.decision : "";
          let st = {};
          try { st = JSON.parse(row.status_json || "{}"); } catch { st = {}; }
          if (reqId) st.clearedExtendRequestId = reqId;
          // v8.8 সিদ্ধান্ত User-কে জানাও (notification/history)
          // v11.3: না হলে Admin-এর লেখা কারণও যাবে (সর্বোচ্চ ৩০০ অক্ষর)
          if (reqId && decision)
            st.extendDecision = { id: reqId, decision,
              label: cleanText(b.label, 80),
              denyReason: decision === "rejected" ? cleanText(b.denyReason, 300) : "",
              at: now };
          if (st.extendRequest && reqId && st.extendRequest.id === reqId)
            delete st.extendRequest;
          await db
            .prepare("UPDATE devices SET status_json=?, updated_at=? WHERE id=?")
            .bind(JSON.stringify(st), now, row.id)
            .run();
          return json({ ok: true, clearedExtendRequestId: reqId, decision });
        }

        // v9.8 Admin: ওই ফোনে update পাঠাও। User ফোন online হয়ে sync
        // করলেই request পাবে, update download/install পর্দা দেখাবে,
        // তারপর ack + ফল status-এ ফেরত আসবে। User token দিয়ে হবে না।
        if (req.method === "POST" && sub === "update-request") {
          const { row, error } = await requireAdmin(db, req, id);
          if (error) return error;
          if (!row.user_token_hash)
            return json({ error: "device_not_claimed" }, 409);
          let st = {};
          try { st = JSON.parse(row.status_json || "{}"); } catch { st = {}; }
          const updateRequest = { id: crypto.randomUUID(), at: now };
          st.updateRequest = updateRequest;
          delete st.clearedUpdateRequestId;
          await db
            .prepare("UPDATE devices SET status_json=?, updated_at=? WHERE id=?")
            .bind(JSON.stringify(st), now, row.id)
            .run();
          return json({ ok: true, updateRequest });
        }

        // v11.8 Admin: tick করা app ওই ফোন থেকে মুছতে পাঠাও। শুধু
        // ওই ফোনের নিজের পাঠানো app তালিকার app-ই যাবে (Admin যা
        // দেখেছে তাই), App Lock/system/Settings কখনো নয়। User ফোন
        // online হয়ে sync করলেই Android confirm একটার পর একটা আসবে;
        // ack+ফল না আসা পর্যন্ত request থাকবে। User token দিয়ে নয়।
        if (req.method === "POST" && sub === "uninstall-request") {
          const { row, error } = await requireAdmin(db, req, id);
          if (error) return error;
          if (!row.user_token_hash)
            return json({ error: "device_not_claimed" }, 409);
          const b = await bodyOf(req);
          const wanted = cleanUninstallApps(b && b.apps);
          if (!wanted || wanted.length === 0)
            return json({ error: "apps_invalid" }, 400);
          let installed = [];
          try { installed = JSON.parse(row.apps_json || "[]"); } catch { installed = []; }
          const known = new Map(installed.map((a) => [a.package, a.label]));
          const apps = wanted.filter((a) => known.has(a.package))
            .map((a) => ({ label: cleanText(known.get(a.package), 80) || a.label,
              package: a.package }));
          if (apps.length === 0)
            return json({ error: "apps_not_on_device" }, 409);
          let st = {};
          try { st = JSON.parse(row.status_json || "{}"); } catch { st = {}; }
          const uninstallRequest = { id: crypto.randomUUID(), at: now, apps };
          st.uninstallRequest = uninstallRequest;
          delete st.clearedUninstallRequestId;
          await db
            .prepare("UPDATE devices SET status_json=?, updated_at=? WHERE id=?")
            .bind(JSON.stringify(st), now, row.id)
            .run();
          return json({ ok: true, uninstallRequest });
        }

        // Admin: category পুরো মুছে ফেলো
        if (req.method === "DELETE" && sub === "") {
          const { row, error } = await requireAdmin(db, req, id);
          if (error) return error;
          await db.prepare("DELETE FROM devices WHERE id=?").bind(row.id).run();
          return json({ ok: true, deleted: true });
        }
      }

      // User: pairing code + স্পষ্ট রাজি দিয়ে claim করো।
      // সঙ্গে শুধু app নাম/package তালিকা আর অবস্থা আসে।
      if (req.method === "POST" && path === "/v1/claim") {
        const b = await bodyOf(req);
        if (!b || !validPairCode(b.pairCode)) return json({ error: "pair_code_invalid" }, 400);
        if (b.consent !== true || !(Number(b.consentVersion) >= 1))
          return json({ error: "consent_required" }, 400);
        const apps = cleanApps(b.apps);
        if (!apps) return json({ error: "apps_invalid" }, 400);
        // brute-force আটকাও: এক IP থেকে ঘণ্টায় ২০ বার claim চেষ্টা সর্বোচ্চ
        const ip = req.headers.get("cf-connecting-ip") || "unknown";
        const ipHash = await sha256("ip:" + ip);
        const recent = await db
          .prepare("SELECT COUNT(*) AS n FROM claim_attempts WHERE ip_hash=? AND at>?")
          .bind(ipHash, now - 3600000)
          .first();
        if (recent && recent.n >= 20) return json({ error: "too_many_attempts" }, 429);
        await db.prepare("INSERT INTO claim_attempts (ip_hash, at) VALUES (?,?)").bind(ipHash, now).run();

        const hash = await sha256("pair:" + b.pairCode.trim().replace(/[\s-]+/g, ""));
        const row = await db
          .prepare("SELECT * FROM devices WHERE pair_code_hash=? AND pair_expires_at>? AND user_token_hash IS NULL ORDER BY created_at DESC")
          .bind(hash, now)
          .first();
        if (!row) return json({ error: "pair_code_not_open" }, 404);
        const userToken = randomToken();
        const claimRes = await db
          .prepare(
            `UPDATE devices SET user_token_hash=?, consent_version=?, consent_at=?,
             apps_json=?, status_json=?, model=?, claimed_at=?, last_seen_at=?,
             pair_expires_at=0, updated_at=? WHERE id=? AND user_token_hash IS NULL AND pair_expires_at>?`
          )
          .bind(await sha256(userToken), Number(b.consentVersion), now,
            JSON.stringify(apps), JSON.stringify(cleanStatus(b.status)),
            cleanText(b.model, 80) || row.model, now, now, now, row.id, now)
          .run();
        const changes = claimRes && claimRes.meta ? claimRes.meta.changes : 1;
        if (!changes) return json({ error: "pair_code_not_open" }, 404);
        return json({
          deviceId: row.id, name: row.name, userToken,
          config: row.config || "", configVersion: row.config_version,
        });
      }

      // User: app তালিকা + অবস্থা update করো
      if (req.method === "PUT" && path === "/v1/user/state") {
        const b = await bodyOf(req);
        if (!b || !b.deviceId) return json({ error: "device_required" }, 400);
        if (!validDeviceId(String(b.deviceId))) return json({ error: "device_id_invalid" }, 400);
        const { row, error } = await requireUser(db, req, String(b.deviceId));
        if (error) return error;
        const apps = cleanApps(b.apps);
        if (!apps) return json({ error: "apps_invalid" }, 400);
        const st = cleanStatus(b.status);
        // Admin সিদ্ধান্ত দেওয়া অনুরোধ আবার এলে নেবো না (tombstone)
        let prev = {};
        try { prev = JSON.parse(row.status_json || "{}"); } catch { prev = {}; }
        const clearedId = cleanText(prev.clearedExtendRequestId, 80);
        if (clearedId) {
          st.clearedExtendRequestId = clearedId;
          if (st.extendRequest && st.extendRequest.id === clearedId)
            delete st.extendRequest;
        }
        // v11.3: request Admin approve/deny না করা পর্যন্ত server-এই
        // থাকবে — User ফোনের কোনো sync-এ extendRequest না এলেও
        // (app বন্ধ/পুরনো version) আগের request মুছবে না।
        const prevRequest = prev.extendRequest && typeof prev.extendRequest === "object"
          ? cleanExtendRequest(prev.extendRequest) : null;
        // v13.2: User নিজের pending request বাতিল করলে server থেকেও
        // মুছবে + tombstone থাকবে, পুরনো sync-এ আবার ফিরবে না।
        const cancelId = cleanText(st.cancelExtendRequestId, 80);
        if (cancelId && ((prevRequest && prevRequest.id === cancelId)
          || (st.extendRequest && st.extendRequest.id === cancelId))) {
          delete st.extendRequest;
          st.clearedExtendRequestId = cancelId;
        } else if (!st.extendRequest && prevRequest && prevRequest.id !== clearedId) {
          st.extendRequest = prevRequest;
        }
        delete st.cancelExtendRequestId;
        let prevDecision = prev.extendDecision && typeof prev.extendDecision === "object"
          ? prev.extendDecision : null;
        // v13.0: সিদ্ধান্ত ৭ দিন পর মেয়াদ শেষ — চিরদিন ফেরত আসবে না
        if (prevDecision && prevDecision.at && now - prevDecision.at > 7 * 86400000)
          prevDecision = null;
        if (prevDecision) st.extendDecision = prevDecision;
        else delete st.extendDecision;
        // v9.8 Admin update request: User ack না দেওয়া পর্যন্ত থাকে;
        // ack মিললে সরিয়ে tombstone, যাতে আবার না আসে।
        let pendingUpdateRequest = prev.updateRequest
          && typeof prev.updateRequest === "object" ? prev.updateRequest : null;
        let clearedUpdateRequestId = cleanText(prev.clearedUpdateRequestId, 80);
        if (pendingUpdateRequest && st.updateRequestAckId
            && st.updateRequestAckId === pendingUpdateRequest.id) {
          clearedUpdateRequestId = pendingUpdateRequest.id;
          pendingUpdateRequest = null;
        }
        if (pendingUpdateRequest) st.updateRequest = pendingUpdateRequest;
        if (clearedUpdateRequestId)
          st.clearedUpdateRequestId = clearedUpdateRequestId;
        // v11.8 remote uninstall: ack না আসা পর্যন্ত request থাকবে;
        // ack মিললে সরিয়ে tombstone, ফল status-এই Admin দেখবে।
        let pendingUninstallRequest = prev.uninstallRequest
          && typeof prev.uninstallRequest === "object"
          ? prev.uninstallRequest : null;
        let clearedUninstallRequestId =
          cleanText(prev.clearedUninstallRequestId, 80);
        if (pendingUninstallRequest && st.uninstallAckId
            && st.uninstallAckId === pendingUninstallRequest.id) {
          clearedUninstallRequestId = pendingUninstallRequest.id;
          pendingUninstallRequest = null;
        }
        if (pendingUninstallRequest)
          st.uninstallRequest = pendingUninstallRequest;
        if (clearedUninstallRequestId)
          st.clearedUninstallRequestId = clearedUninstallRequestId;
        await db
          .prepare("UPDATE devices SET apps_json=?, status_json=?, model=?, last_seen_at=?, updated_at=? WHERE id=?")
          .bind(JSON.stringify(apps), JSON.stringify(st),
            cleanText(st.model, 80) || row.model, now, now, row.id)
          .run();
        return json({ ok: true, configVersion: row.config_version,
          clearedExtendRequestId: st.clearedExtendRequestId || clearedId,
          extendDecision: prevDecision,
          updateRequest: pendingUpdateRequest,
          clearedUpdateRequestId,
          uninstallRequest: pendingUninstallRequest,
          clearedUninstallRequestId });
      }

      // User: নতুন lock config আছে কিনা দেখো
      if (req.method === "GET" && path === "/v1/user/config") {
        const id = url.searchParams.get("deviceId") || "";
        if (!validDeviceId(id)) return json({ error: "device_id_invalid" }, 400);
        const since = Number(url.searchParams.get("since") || 0);
        const { row, error } = await requireUser(db, req, id);
        if (error) return error;
        await db.prepare("UPDATE devices SET last_seen_at=? WHERE id=?").bind(now, row.id).run();
        if (since >= row.config_version)
          return json({ changed: false, configVersion: row.config_version });
        return json({ changed: true, config: row.config || "", configVersion: row.config_version });
      }

      // v7.8: User নিজে server/link বন্ধ করতে পারবে না — মোছা শুধু
      // Admin token দিয়ে (উপরে DELETE /v1/devices/:id)।

      // v8.9 Admin PIN recovery email: code hash হয়ে থাকে, ১০ মিনিট
      // মেয়াদ, rate limit। Email provider (RESEND_API_KEY) বসানো না
      // থাকলে সত্যি করে setup-needed — ভুয়া "পাঠানো হয়েছে" নয়।
      if (req.method === "POST" && (path === "/v1/pin-recovery/request"
          || path === "/v1/pin-recovery/verify")) {
        const b = await bodyOf(req);
        const email = cleanText(b && b.email, 120).toLowerCase();
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
          return json({ error: "email_invalid" }, 400);
        await db.prepare(`CREATE TABLE IF NOT EXISTS pin_recovery (
          email_hash TEXT PRIMARY KEY, code_hash TEXT NOT NULL,
          expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL)`).run();
        const installId = cleanText(b && b.installId, 80);
        if (!/^[A-Za-z0-9-]{16,80}$/.test(installId))
          return json({ error: "install_required" }, 400);
        const emailHash = await sha256("pinrec:" + email + ":" + installId);
        const ip = req.headers.get("cf-connecting-ip") || "unknown";
        if (path.endsWith("/request")) {
          if (await rateLimited(db, "pinreq", ip, 5, 3600000, now))
            return json({ error: "too_many_attempts" }, 429);
          if (!env.RESEND_API_KEY)
            return json({ error: "email_not_configured", sent: false }, 503);
          const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
          await db.prepare(
            "INSERT OR REPLACE INTO pin_recovery (email_hash,code_hash,expires_at,attempts,created_at) VALUES (?,?,?,0,?)")
            .bind(emailHash, await sha256("pinrec-code:" + emailHash + ":" + code),
              now + 10 * 60000, now).run();
          const from = env.PIN_RECOVERY_FROM || "App Lock <onboarding@resend.dev>";
          const mailRes = await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: { authorization: "Bearer " + env.RESEND_API_KEY,
              "content-type": "application/json" },
            body: JSON.stringify({ from, to: [email],
              subject: "App Lock Admin PIN recovery code",
              text: "তোমার App Lock Admin PIN recovery code: " + code
                + "\n১০ মিনিটের মধ্যে Admin app-এ বসাও। তুমি না চেয়ে থাকলে এই email উপেক্ষা করো।" }),
          });
          if (!mailRes.ok) {
            await db.prepare("DELETE FROM pin_recovery WHERE email_hash=?")
              .bind(emailHash).run();
            return json({ error: "email_send_failed", sent: false }, 502);
          }
          return json({ ok: true, sent: true });
        }
        // verify
        if (await rateLimited(db, "pinverify", ip, 20, 3600000, now))
          return json({ error: "too_many_attempts" }, 429);
        const codeIn = cleanText(b && b.code, 10);
        if (!/^\d{6}$/.test(codeIn)) return json({ error: "code_invalid" }, 400);
        const row = await db.prepare("SELECT * FROM pin_recovery WHERE email_hash=?")
          .bind(emailHash).first();
        if (!row || row.expires_at <= now || row.attempts >= 5)
          return json({ error: "code_expired", verified: false }, 400);
        const okCode = timingSafeEqual(await sha256("pinrec-code:" + emailHash + ":" + codeIn), row.code_hash);
        if (!okCode) {
          await db.prepare("UPDATE pin_recovery SET attempts=attempts+1 WHERE email_hash=?")
            .bind(emailHash).run();
          return json({ error: "code_wrong", verified: false }, 400);
        }
        await db.prepare("DELETE FROM pin_recovery WHERE email_hash=?")
          .bind(emailHash).run();
        return json({ ok: true, verified: true, recoveryToken: randomToken() });
      }

      return json({ error: "not_found" }, 404);
    } catch (e) {
      return json({ error: "server_error" }, 500);
    }
  },
};
