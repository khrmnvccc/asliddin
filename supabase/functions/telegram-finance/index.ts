import { hashText, monthSummary, parseMessage } from "./bot.ts";

const SITE_ORIGIN = "https://khrmnvccc.github.io";
const TABLE = "finance_accounts";
const REMINDERS = "debt_reminder_deliveries";
const REFERRAL_CODES = "finance_referral_codes";
const REFERRALS = "finance_referrals";
const REFERRAL_ADMINS = "finance_referral_payout_admins";
const SUPPORT = "support_messages";
const LOGIN_REQ = "tg_login_requests";
const LOGIN_TTL = 15 * 60e3;
// Bump APP_VERSION on each site release: a new URL makes Telegram load the fresh page instead of its cached copy.
const APP_VERSION = "20261211a";
const APP_URL = `${Deno.env.get("APP_URL") || "https://khrmnvccc.github.io/asliddin/"}?v=${APP_VERSION}`;
const LOGIN_DOMAIN = "khrmnvccc.github.io";
const REFERRAL_REWARD = 10000;
const DEFAULT_STATE = { tx: [], debts: [], cats: [], rate: 12500, init: 0, name: "", theme: "" };
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const enc = new TextEncoder();

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": SITE_ORIGIN,
      "Access-Control-Allow-Headers": "apikey, content-type, authorization, x-client-info",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Vary": "Origin",
    },
  });
}

function validState(state: unknown) {
  if (!state || typeof state !== "object" || Array.isArray(state)) return false;
  const value = state as Record<string, unknown>;
  return Array.isArray(value.tx) && value.tx.length <= 10000 &&
    Array.isArray(value.debts) && value.debts.length <= 10000 &&
    Array.isArray(value.cats) && value.cats.length <= 100 &&
    JSON.stringify(value).length <= 750_000;
}

async function hmacHex(keyBytes: Uint8Array, message: string) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return [...new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function b64url(value: string) {
  return btoa(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function unb64url(value: string) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  return atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
}

// Checks the access token locally with the project's public signing key, so most requests skip a round trip to auth.
let JWKS: Record<string, CryptoKey> = {};
let jwksAt = 0;
async function verifyJwt(token: string, supabaseUrl: string) {
  const [h, p, sig, extra] = token.split(".");
  if (!h || !p || !sig || extra) return null;
  try {
    const header = JSON.parse(unb64url(h));
    if (header.alg !== "ES256" || typeof header.kid !== "string") return null;
    if (!JWKS[header.kid] && Date.now() - jwksAt > 60000) {
      jwksAt = Date.now();
      const keys = (await (await fetch(`${supabaseUrl.replace(/\/$/, "")}/auth/v1/.well-known/jwks.json`)).json())?.keys || [];
      const next: Record<string, CryptoKey> = {};
      for (const k of keys) {
        if (k.kty === "EC" && k.crv === "P-256" && k.kid) next[k.kid] = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: k.x, y: k.y, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      }
      JWKS = next;
    }
    const key = JWKS[header.kid];
    if (!key) return null;
    const bytes = Uint8Array.from(unb64url(sig), (c) => c.charCodeAt(0));
    if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, bytes, enc.encode(`${h}.${p}`))) return null;
    const claims = JSON.parse(unb64url(p));
    if (claims.role !== "authenticated" || typeof claims.sub !== "string" || !(Number(claims.exp) * 1000 > Date.now())) return null;
    return { id: claims.sub as string, email: String(claims.email || "") };
  } catch { return null; }
}

// Link a Telegram chat to an account opened outside Telegram: the app gets a short signed
// t.me/<bot>?start=lk… link, and the bot links whoever presses Start. Valid for 30 minutes.
async function signLinkToken(userId: string, serviceKey: string) {
  const id = userId.replace(/-/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(id)) return "";
  const exp = Math.floor(Date.now() / 1000 + 1800).toString(36).padStart(7, "0");
  return `lk${id}${exp}${(await hmacHex(enc.encode(serviceKey), `lk:${id}:${exp}`)).slice(0, 20)}`;
}

async function readLinkToken(token: string, serviceKey: string) {
  const m = token.match(/^lk([0-9a-f]{32})([0-9a-z]{7})([0-9a-f]{20})$/);
  if (!m || parseInt(m[2], 36) * 1000 < Date.now()) return "";
  const expected = (await hmacHex(enc.encode(serviceKey), `lk:${m[1]}:${m[2]}`)).slice(0, 20);
  let diff = 0;
  for (let i = 0; i < 20; i++) diff |= expected.charCodeAt(i) ^ m[3].charCodeAt(i);
  if (diff) return "";
  return m[1].replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

async function signReferralTicket(payload: Record<string, unknown>, serviceKey: string) {
  const body = b64url(JSON.stringify(payload));
  const signature = await hmacHex(enc.encode(serviceKey), body);
  return `${body}.${signature}`;
}

async function readReferralTicket(ticket: unknown, serviceKey: string) {
  if (typeof ticket !== "string" || ticket.length > 2048) return null;
  const [body, signature, extra] = ticket.split(".");
  if (!body || !signature || extra) return null;
  const expected = await hmacHex(enc.encode(serviceKey), body);
  if (signature.length !== expected.length) return null;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ signature.charCodeAt(i);
  if (diff) return null;
  try {
    const value = JSON.parse(unb64url(body));
    const issuedAt = Number(value.issuedAt);
    if (!/^[A-Z2-9]{8}$/.test(value.code) || !Number.isFinite(issuedAt) || Date.now() - issuedAt > 30 * 86400000 || issuedAt > Date.now() + 60000) return null;
    return { code: value.code as string, issuedAt };
  } catch { return null; }
}

async function restJson(url: string, headers: Record<string, string>, init?: RequestInit) {
  const r = await fetch(url, { ...init, headers: { ...headers, ...(init?.headers || {}) } });
  if (!r.ok) throw new Error("Database request failed");
  const text = await r.text();
  return text ? JSON.parse(text) : null;
}

async function captureReferral(ticketValue: unknown, serviceKey: string, dbUrl: string, dbHeaders: Record<string, string>, userId: string, username: string, createdAt: string, expiresAt: string | null, subscriptionPaidAt: string | null) {
  const ticket = await readReferralTicket(ticketValue, serviceKey);
  if (!ticket) return;
  const codes = await restJson(`${dbUrl.replace(/\/finance_accounts$/, "")}/${REFERRAL_CODES}?code=eq.${encodeURIComponent(ticket.code)}&select=user_id`, dbHeaders);
  const referrerId = codes?.[0]?.user_id;
  if (!referrerId || referrerId === userId) return;
  const paid = !!subscriptionPaidAt && ticket.issuedAt <= Date.parse(subscriptionPaidAt) && !!expiresAt && Date.parse(expiresAt) > Date.now();
  if (!paid && ticket.issuedAt >= Date.parse(createdAt)) return;
  const inserted = await restJson(`${dbUrl.replace(/\/finance_accounts$/, "")}/${REFERRALS}`, dbHeaders, {
    method: "POST",
    headers: { Prefer: "resolution=ignore-duplicates,return=representation" },
    body: JSON.stringify({ referrer_user_id: referrerId, referred_user_id: userId, invitee_username: username, clicked_at: new Date(ticket.issuedAt).toISOString(), ...(paid ? { subscription_paid_at: subscriptionPaidAt } : {}) }),
  });
  return paid && inserted?.length ? referrerId as string : null;
}

async function telegramUser(initData: string, botToken: string) {
  if (!initData || initData.length > 8192) throw new Error("Telegramni bot ichida oching va qayta urinib ko'ring.");
  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash") || "";
  const fields = [...params.entries()].filter(([key]) => key !== "hash").sort(([a], [b]) => a.localeCompare(b));
  const check = fields.map(([key, value]) => `${key}=${value}`).join("\n");
  const secret = new Uint8Array(await crypto.subtle.sign("HMAC", await crypto.subtle.importKey("raw", enc.encode("WebAppData"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), enc.encode(botToken)));
  const expectedHash = await hmacHex(secret, check);
  if (!receivedHash || expectedHash.length !== receivedHash.length) throw new Error("Telegram tasdig'i noto'g'ri.");
  let difference = 0;
  for (let i = 0; i < expectedHash.length; i++) difference |= expectedHash.charCodeAt(i) ^ receivedHash.toLowerCase().charCodeAt(i);
  const authDate = Number(params.get("auth_date"));
  if (difference !== 0 || !Number.isFinite(authDate) || Date.now() / 1000 - authDate > 86400 || authDate > Date.now() / 1000 + 60) throw new Error("Telegram tasdig'i eskirgan yoki noto'g'ri. Bot ichidan qayta oching.");
  const user = JSON.parse(params.get("user") || "null");
  if (!user?.id) throw new Error("Telegram akkaunti aniqlanmadi.");
  return String(user.id);
}

function tashkentParts(date = new Date()) {
  const parts = Object.fromEntries(new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Tashkent", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", hourCycle: "h23" }).formatToParts(date).map((p) => [p.type, p.value]));
  return { day: `${parts.year}-${parts.month}-${parts.day}`, hour: Number(parts.hour) };
}

function som(value: number) {
  return String(Math.round(value)).replace(/\B(?=(\d{3})+(?!\d))/g, " ") + " so'm";
}

function dmy(iso: string) {
  const [y, m, d] = iso.split("-");
  return `${d}.${m}.${y}`;
}

async function sendTelegram(botToken: string, chatId: string | null | undefined, text: string, withAppButton = true) {
  if (!chatId) return false;
  try {
    const r = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: chatId,
        text,
        parse_mode: "HTML",
        ...(withAppButton ? { reply_markup: { inline_keyboard: [[{ text: "📒 Ilovani ochish", web_app: { url: APP_URL } }]] } } : {}),
      }),
    });
    return r.ok;
  } catch { return false; }
}

// A notification with a header picture and buttons that open the app on the right record.
// Falls back to a plain message if Telegram cannot fetch the picture.
const IMG_BASE = "https://raw.githubusercontent.com/khrmnvccc/asliddin/main/img/v2/";
// Telegram file ids of pictures already uploaded once, so later messages skip downloading them again.
const IMG_IDS_KEY = "img_ids";
const IMG_IDS: Record<string, string> = {};
let imgIdsLoaded: Promise<void> | null = null;
function serviceDb() {
  const url = Deno.env.get("SUPABASE_URL"), key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  return url && key ? { root: `${url.replace(/\/$/, "")}/rest/v1`, headers: { apikey: key, Authorization: `Bearer ${key}`, "Content-Type": "application/json" } } : null;
}
function loadImgIds() {
  return imgIdsLoaded ??= (async () => {
    const db = serviceDb();
    if (!db) return;
    try { Object.assign(IMG_IDS, JSON.parse((await restJson(`${db.root}/${TEMPLATE_TABLE}?key=eq.${IMG_IDS_KEY}&select=text`, db.headers))?.[0]?.text || "{}")); } catch { /* use urls */ }
  })();
}
async function saveImgIds() {
  const db = serviceDb();
  if (!db) return;
  try { await restJson(`${db.root}/${TEMPLATE_TABLE}?on_conflict=key`, db.headers, { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ key: IMG_IDS_KEY, enabled: true, text: JSON.stringify(IMG_IDS), updated_at: new Date().toISOString() }) }); } catch { /* next time */ }
}
type CardOpts = { image?: string; open?: string; label?: string; app?: boolean; markup?: Record<string, unknown> };
function appLink(open?: string) {
  return open ? `${APP_URL}&open=${encodeURIComponent(open)}` : APP_URL;
}
// Sends a picture with a caption; reuses Telegram's file id after the first upload.
async function sendPhotoCached(botToken: string, chatId: string, image: string, caption: string, extra: Record<string, unknown> = {}) {
  if (caption.length > 1024) return false;
  await loadImgIds();
  if (image.startsWith("c_")) {
    const fid = CUSTOM_IMGS[image]?.fid;
    if (!fid) return false;
    const r = await fetch(`https://api.telegram.org/bot${botToken}/sendPhoto`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ chat_id: chatId, photo: fid, caption, parse_mode: "HTML", ...extra }) }).catch(() => null);
    return !!r?.ok;
  }
  const url = `${IMG_BASE}${image}.jpg`;
  for (const photo of IMG_IDS[url] ? [IMG_IDS[url], url] : [url]) {
    const r = await fetch(`https://api.telegram.org/bot${botToken}/sendPhoto`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, photo, caption, parse_mode: "HTML", ...extra }),
    }).catch(() => null);
    if (!r?.ok) { if (photo !== url) delete IMG_IDS[url]; continue; }
    if (photo === url) {
      const sizes = (await r.json().catch(() => null))?.result?.photo;
      const id = Array.isArray(sizes) ? sizes[sizes.length - 1]?.file_id : null;
      if (id) { IMG_IDS[url] = id; await saveImgIds(); }
    }
    return true;
  }
  return false;
}
async function sendCard(botToken: string, chatId: string | null | undefined, text: string, opts: CardOpts = {}) {
  if (!chatId) return false;
  const rows: { text: string; web_app: { url: string } }[][] = [];
  if (opts.label && opts.open) rows.push([{ text: opts.label, web_app: { url: appLink(opts.open) } }]);
  if (opts.app !== false) rows.push([{ text: "📒 Ilovani ochish", web_app: { url: APP_URL } }]);
  const reply_markup = opts.markup || (rows.length ? { inline_keyboard: rows } : undefined);
  try {
    if (opts.image && await sendPhotoCached(botToken, chatId, opts.image, text, reply_markup ? { reply_markup } : {})) return true;
    const r = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, text, parse_mode: "HTML", reply_markup }),
    });
    return r.ok;
  } catch { return false; }
}

function html(value: unknown) {
  return String(value ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c] as string));
}

// Overdue debts are reminded 1, 3 and 7 days after the due date, then every 7 days.
// Returns the latest step reached, so each step is sent once even if a day was missed.
function lastOverdueStep(daysLate: number) {
  if (daysLate >= 7) return Math.min(9999, Math.floor(daysLate / 7) * 7);
  return daysLate >= 3 ? 3 : 1;
}

// Bot messages the admin can edit in the app. Text uses *bold* and {{name}} placeholders.
const TEMPLATE_TABLE = "bot_templates";
const DEBT_VARS = [{ k: "kun", l: "Kun" }, { k: "holat", l: "Kim kimga" }, { k: "kim", l: "Ism" }, { k: "summa", l: "Qolgan summa" }, { k: "muddat", l: "Muddat" }];
const DEBT_SAMPLE = { kun: "3", holat: "Ali sizga qarzni qaytarishi kerak.", kim: "Ali", summa: "400 000 so'm", muddat: "28.11.2026" };
const TX_VARS = [{ k: "turi", l: "Kirim/Xarajat" }, { k: "summa", l: "Summa" }, { k: "kategoriya", l: "Kategoriya" }, { k: "izoh", l: "Izoh" }, { k: "sana", l: "Sana" }, { k: "usul", l: "To'lov usuli" }];
const TX_SAMPLE = { turi: "Xarajat", summa: "35 000 so'm", kategoriya: "🍔 Ovqat", izoh: "tushlik", sana: "25.11.2026", usul: "Naqd" };
const DEBTX_VARS = [{ k: "holat", l: "Berdim/Oldim" }, { k: "kim", l: "Ism" }, { k: "summa", l: "Summa" }, { k: "qolgan", l: "Qolgan" }, { k: "muddat", l: "Muddat" }];
const DEBTX_SAMPLE = { holat: "Qarz berdingiz", kim: "Ali", summa: "500 000 so'm", qolgan: "300 000 so'm", muddat: "01.12.2026" };
const GOAL_VARS = [{ k: "nomi", l: "Maqsad" }, { k: "maqsad", l: "Kerakli summa" }, { k: "summa", l: "Qo'shilgan/olingan" }, { k: "amal", l: "Qo'shildi/olindi" }, { k: "yigildi", l: "Yig'ildi" }, { k: "foiz", l: "Foiz" }, { k: "muddat", l: "Muddat" }];
const GOAL_SAMPLE = { nomi: "Telefon", maqsad: "5 000 000 so'm", summa: "200 000 so'm", amal: "pul qo'shildi", yigildi: "2 000 000 so'm", foiz: "40%", muddat: "28.11.2027" };
const REC_VARS = [{ k: "nomi", l: "Nomi" }, { k: "summa", l: "Summa" }, { k: "kun", l: "Oy kuni" }, { k: "sana", l: "To'lov sanasi" }, { k: "kategoriya", l: "Kategoriya" }];
const REC_SAMPLE = { nomi: "Ijara", summa: "2 500 000 so'm", kun: "1", sana: "01.12.2026", kategoriya: "🏠 Uy" };
const BUD_VARS = [{ k: "kategoriya", l: "Kategoriya" }, { k: "limit", l: "Limit" }, { k: "sarf", l: "Sarflandi" }, { k: "qolgan", l: "Qolgan" }, { k: "foiz", l: "Foiz" }];
const BUD_SAMPLE = { kategoriya: "Ovqat", limit: "1 000 000 so'm", sarf: "850 000 so'm", qolgan: "150 000 so'm", foiz: "85%" };
const TEMPLATES: Record<string, { group: string; title: string; icon: string; hint: string; required?: boolean; vars: { k: string; l: string }[]; sample: Record<string, string>; text: string }> = {
  welcome: { group: "Ro'yxatdan o'tish", title: "Botga xush kelibsiz", icon: "hand", required: true, hint: "Hisobi yo'q odam botga /start yozganda. Ostida \"Raqamni yuborish\" tugmasi chiqadi.", vars: [{ k: "ism", l: "Ism" }], sample: { ism: "Aziz" },
    text: "👋 Assalomu alaykum, {{ism}}!\n\n*Pulim* — kirim, xarajat va qarzlaringizni yuritish uchun bepul yordamchi.\n\nHisob ochish uchun pastdagi *📱 Raqamni yuborish* tugmasini bosing." },
  account_created: { group: "Ro'yxatdan o'tish", title: "Hisob ochildi", icon: "user-check", required: true, hint: "Raqam yuborilgach. {{login}} va {{parol}} albatta qolsin. Ostiga bot qo'llanmasi qo'shiladi.", vars: [{ k: "ism", l: "Ism" }, { k: "login", l: "Login" }, { k: "parol", l: "Parol" }], sample: { ism: "Aziz", login: "998901234567", parol: "k7m2xq9pza" },
    text: "🎉 *Hisobingiz ochildi!*\n\nIlova bot ichida avtomatik kiradi — pastdagi tugmani bosing.\n\nBrauzerdan kirish uchun:\nLogin: {{login}}\nParol: {{parol}}\n\nParolni unutsangiz, /parol deb yozing." },
  debt_before: { group: "Qarz eslatmalari", title: "Muddatga oz qoldi", icon: "calendar-clock", hint: "Muddatdan 3 va 1 kun oldin.", vars: DEBT_VARS, sample: DEBT_SAMPLE,
    text: "⏰ *Qarz muddatiga {{kun}} kun qoldi*\n\n{{holat}}\nQolgan summa: *{{summa}}*\nMuddat: {{muddat}}" },
  debt_due: { group: "Qarz eslatmalari", title: "Bugun to'lov kuni", icon: "bell", hint: "Muddat kelgan kuni.", vars: DEBT_VARS, sample: { ...DEBT_SAMPLE, kun: "0" },
    text: "📅 *Bugun qarz muddati*\n\n{{holat}}\nQolgan summa: *{{summa}}*\nMuddat: {{muddat}}" },
  debt_overdue: { group: "Qarz eslatmalari", title: "Muddati o'tdi", icon: "alarm-clock", hint: "Muddatdan 1, 3, 7 kun o'tib, keyin har hafta.", vars: DEBT_VARS, sample: { ...DEBT_SAMPLE, kun: "3" },
    text: "⚠️ *Qarz muddati {{kun}} kun o'tib ketdi*\n\n{{holat}}\nQolgan summa: *{{summa}}*\nMuddat: {{muddat}}\n\nTo'lov bo'lgan bo'lsa, ilovada belgilab qo'ying." },
  test_reminder: { group: "Boshqa", title: "Sinov eslatmasi", icon: "bell-ring", required: true, hint: "Foydalanuvchi ilovada \"Sinov xabarini yuborish\" ni bosganda.", vars: [], sample: {},
    text: "🔔 *Sinov eslatmasi*\n\nHammasi joyida — qarz muddatlari yaqinlashganda shu yerga xabar keladi." },
  tx_added: { group: "Ilovadagi o'zgarishlar", title: "Kirim yoki xarajat qo'shildi", icon: "circle-plus", hint: "Ilovada yangi kirim/xarajat saqlanganda. Bo'sh qiymatli qatorlar o'zi tushib qoladi.", vars: TX_VARS, sample: TX_SAMPLE,
    text: "✅ *{{turi}} qo'shildi*\n\n{{kategoriya}} · *{{summa}}*\n📝 {{izoh}}\n📅 {{sana}} · {{usul}}" },
  tx_edited: { group: "Ilovadagi o'zgarishlar", title: "Kirim yoki xarajat o'zgartirildi", icon: "pencil", hint: "Summa, kategoriya, sana yoki izoh tahrirlanganda.", vars: TX_VARS, sample: TX_SAMPLE,
    text: "✏️ *{{turi}} o'zgartirildi*\n\n{{kategoriya}} · *{{summa}}*\n📝 {{izoh}}\n📅 {{sana}}" },
  tx_deleted: { group: "Ilovadagi o'zgarishlar", title: "Kirim yoki xarajat o'chirildi", icon: "trash-2", hint: "Yozuv o'chirilganda.", vars: TX_VARS, sample: TX_SAMPLE,
    text: "🗑 *{{turi}} o'chirildi*\n\n{{kategoriya}} · {{summa}}\n📝 {{izoh}}\n📅 {{sana}}" },
  debt_added: { group: "Ilovadagi o'zgarishlar", title: "Yangi qarz", icon: "handshake", hint: "Qarz berilganda yoki olinganda.", vars: DEBTX_VARS, sample: DEBTX_SAMPLE,
    text: "🤝 *Yangi qarz*\n\n{{holat}}: *{{kim}}*\nSumma: *{{summa}}*\n📅 Muddat: {{muddat}}" },
  debt_deleted: { group: "Ilovadagi o'zgarishlar", title: "Qarz o'chirildi", icon: "trash-2", hint: "Qarz yozuvi o'chirilganda.", vars: DEBTX_VARS, sample: DEBTX_SAMPLE,
    text: "🗑 *Qarz o'chirildi*\n\n{{holat}}: {{kim}}\nSumma: {{summa}}\nQolgan edi: {{qolgan}}" },
  pay_added: { group: "Ilovadagi o'zgarishlar", title: "Qarz to'lovi", icon: "hand-coins", hint: "Qarzga to'lov qo'shilganda.", vars: DEBTX_VARS, sample: DEBTX_SAMPLE,
    text: "💵 *Qarz to'lovi*\n\n{{kim}}: *{{summa}}*\nQolgan: {{qolgan}}" },
  pay_deleted: { group: "Ilovadagi o'zgarishlar", title: "Qarz to'lovi o'chirildi", icon: "undo-2", hint: "Qarz to'lovi o'chirilganda.", vars: DEBTX_VARS, sample: DEBTX_SAMPLE,
    text: "🗑 *Qarz to'lovi o'chirildi*\n\n{{kim}}: {{summa}}\nQolgan: {{qolgan}}" },
  goal_added: { group: "Jamg'arma maqsadlari", title: "Yangi maqsad", icon: "piggy-bank", hint: "Yangi jamg'arma maqsadi qo'shilganda.", vars: GOAL_VARS, sample: GOAL_SAMPLE,
    text: "🎯 *Yangi maqsad*\n\n{{nomi}}: *{{maqsad}}*\n📅 Muddat: {{muddat}}" },
  goal_money: { group: "Jamg'arma maqsadlari", title: "Jamg'armaga pul qo'shildi yoki olindi", icon: "coins", hint: "Maqsadga pul qo'shilganda yoki undan olinganda.", vars: GOAL_VARS, sample: GOAL_SAMPLE,
    text: "🐷 *Jamg'arma: {{amal}}*\n\n{{nomi}}: *{{summa}}*\nYig'ildi: {{yigildi}} / {{maqsad}} ({{foiz}})" },
  goal_done: { group: "Jamg'arma maqsadlari", title: "Maqsadga yetildi", icon: "trophy", hint: "Yig'ilgan pul maqsad summasiga yetganda.", vars: GOAL_VARS, sample: { ...GOAL_SAMPLE, foiz: "100%" },
    text: "🎉 *Tabriklaymiz! Maqsadga yetdingiz*\n\n{{nomi}}: *{{maqsad}}* yig'ildi." },
  goal_deleted: { group: "Jamg'arma maqsadlari", title: "Maqsad o'chirildi", icon: "trash-2", hint: "Maqsad o'chirilganda.", vars: GOAL_VARS, sample: GOAL_SAMPLE,
    text: "🗑 *Maqsad o'chirildi*\n\n{{nomi}} · yig'ilgan edi: {{yigildi}}" },
  rec_added: { group: "Doimiy to'lovlar", title: "Yangi doimiy to'lov", icon: "refresh-cw", hint: "Doimiy to'lov qo'shilganda.", vars: REC_VARS, sample: REC_SAMPLE,
    text: "🔁 *Yangi doimiy to'lov*\n\n{{nomi}}: *{{summa}}*\nHar oy {{kun}}-kuni · {{kategoriya}}" },
  rec_edited: { group: "Doimiy to'lovlar", title: "Doimiy to'lov o'zgartirildi", icon: "pencil", hint: "Summa, kun yoki nomi o'zgarganda.", vars: REC_VARS, sample: REC_SAMPLE,
    text: "✏️ *Doimiy to'lov o'zgartirildi*\n\n{{nomi}}: *{{summa}}*\nHar oy {{kun}}-kuni" },
  rec_deleted: { group: "Doimiy to'lovlar", title: "Doimiy to'lov o'chirildi", icon: "trash-2", hint: "Doimiy to'lov o'chirilganda.", vars: REC_VARS, sample: REC_SAMPLE,
    text: "🗑 *Doimiy to'lov o'chirildi*\n\n{{nomi}} · {{summa}}" },
  rec_before: { group: "Doimiy to'lovlar", title: "Eslatma: ertaga to'lov", icon: "calendar-clock", hint: "To'lov kunidan 1 kun oldin.", vars: REC_VARS, sample: REC_SAMPLE,
    text: "🔁 *Ertaga to'lov: {{nomi}}*\n\n*{{summa}}* ertaga ({{sana}}) to'lanishi kerak." },
  rec_due: { group: "Doimiy to'lovlar", title: "Eslatma: to'lov kuni", icon: "bell", hint: "To'lov kuni va 3 kungacha kechiksa (bir marta).", vars: REC_VARS, sample: REC_SAMPLE,
    text: "🔁 *To'lov kuni: {{nomi}}*\n\n*{{summa}}* {{sana}} da to'lanishi kerak.\nTo'lagach ilovada «Yozish» tugmasini bosing." },
  budget_set: { group: "Oylik byudjet", title: "Limit qo'yildi", icon: "target", hint: "Kategoriyaga oylik limit qo'yilganda yoki o'zgarganda.", vars: BUD_VARS, sample: BUD_SAMPLE,
    text: "📊 *Oylik limit qo'yildi*\n\n{{kategoriya}}: *{{limit}}*" },
  budget_removed: { group: "Oylik byudjet", title: "Limit olib tashlandi", icon: "ban", hint: "Limit olib tashlanganda.", vars: BUD_VARS, sample: BUD_SAMPLE,
    text: "📊 *Limit olib tashlandi*\n\n{{kategoriya}}" },
  budget_warn: { group: "Oylik byudjet", title: "Limitning 80% i ishlatildi", icon: "alarm-clock", hint: "Oy ichida sarf limitning 80% iga yetganda (oyiga bir marta).", vars: BUD_VARS, sample: BUD_SAMPLE,
    text: "📊 *Byudjet: {{kategoriya}}*\n\nBu oy limitning {{foiz}} i ishlatildi: {{sarf}} / {{limit}}.\nQolgan: {{qolgan}}." },
  budget_over: { group: "Oylik byudjet", title: "Limit oshib ketdi", icon: "flame", hint: "Oy ichida sarf limitdan oshganda (oyiga bir marta).", vars: BUD_VARS, sample: { ...BUD_SAMPLE, foiz: "112%", sarf: "1 120 000 so'm", qolgan: "0 so'm" },
    text: "⚠️ *Byudjet oshdi: {{kategoriya}}*\n\nBu oy limit {{limit}} edi, {{sarf}} sarflandi ({{foiz}})." },
  cat_added: { group: "Boshqa", title: "Yangi kategoriya", icon: "layout-grid", hint: "Yangi kategoriya qo'shilganda.", vars: [{ k: "kategoriya", l: "Kategoriya" }], sample: { kategoriya: "Sport" },
    text: "🏷 *Yangi kategoriya qo'shildi*\n\n{{kategoriya}}" },
  pin_set: { group: "Boshqa", title: "PIN-kod o'rnatildi yoki o'zgardi", icon: "lock", hint: "Foydalanuvchi PIN-kod qo'yganda yoki o'zgartirganda.", vars: [], sample: {},
    text: "🔒 *PIN-kod o'rnatildi*\n\nIlovani endi PIN-kod bilan ochasiz. Unutsangiz, adminga yozing." },
  pin_off: { group: "Boshqa", title: "PIN-kod o'chirildi", icon: "lock", hint: "PIN-kod o'chirilganda.", vars: [], sample: {},
    text: "🔓 *PIN-kod o'chirildi*" },
  many_changes: { group: "Ilovadagi o'zgarishlar", title: "Birdaniga ko'p o'zgarish", icon: "list", required: true, hint: "Ilovada bir saqlashda 6 tadan ko'p o'zgarish bo'lsa, har biri o'rniga shu bitta xabar.", vars: [{ k: "soni", l: "Nechta" }], sample: { soni: "12" },
    text: "📋 *Ilovada {{soni}} ta o'zgarish saqlandi*\n\nBatafsil ilovada ko'ring." },
  tx_bot: { group: "Bot javoblari", title: "Botga yozilgan kirim/xarajat", icon: "message-square", required: true, hint: "Botga \"50000 taksi\" kabi yozilganda. Ostida \"Bekor qilish\" va \"Kirim/Xarajat qilish\" tugmalari doim turadi.", vars: TX_VARS, sample: TX_SAMPLE,
    text: "✅ *{{turi}} qo'shildi*\n\n{{kategoriya}} · *{{summa}}*\n📝 {{izoh}}\n📅 {{sana}} · {{usul}}" },
  bot_help: { group: "Bot javoblari", title: "Qo'llanma (/yordam)", icon: "book", required: true, hint: "/yordam yozilganda, /start da va hisob ochilganda qo'shiladi. `matn` — nusxa olinadigan yozuv.", vars: [], sample: {},
    text: "✍️ *Kirim va xarajatni shu yerga yozing* — ilovani ochish shart emas.\n\n`50000 taksi` — xarajat\n`35k ovqat` — 35 000 so'm\n`+4.5mln oylik` — kirim\n`$20 kafe` — dollarda\n`kecha 120000 benzin` — kechagi sana bilan\n\n💳 Bank yoki CardXabar xabarini shu yerga *forward* qilsangiz, summasi va turi o'zi aniqlanadi.\n\n/balans — shu oy hisoboti · /bugun — bugungi yozuvlar" },
  bot_report: { group: "Bot javoblari", title: "Oylik hisobot (/balans)", icon: "pie-chart", required: true, hint: "/balans yozilganda.", vars: [{ k: "oy", l: "Oy" }, { k: "kirim", l: "Kirim" }, { k: "xarajat", l: "Xarajat" }, { k: "farq", l: "Farq" }, { k: "balans", l: "Balans" }, { k: "top", l: "Eng ko'p xarajatlar" }],
    sample: { oy: "12.2026", kirim: "6 000 000 so'm", xarajat: "3 450 000 so'm", farq: "2 550 000 so'm", balans: "8 120 000 so'm", top: "🏆 Eng ko'p xarajat:\n• 🍔 Ovqat — 1 200 000 so'm\n• 🚕 Transport — 600 000 so'm" },
    text: "📊 *{{oy}} hisoboti*\n\n💰 Kirim: *{{kirim}}*\n💸 Xarajat: *{{xarajat}}*\n📈 Farq: *{{farq}}*\n\n👛 Umumiy balans: *{{balans}}*\n\n{{top}}" },
  bot_today: { group: "Bot javoblari", title: "Bugungi yozuvlar (/bugun)", icon: "calendar", required: true, hint: "/bugun yozilganda.", vars: [{ k: "sana", l: "Sana" }, { k: "royxat", l: "Ro'yxat" }, { k: "kirim", l: "Kirim" }, { k: "xarajat", l: "Xarajat" }],
    sample: { sana: "11.12.2026", royxat: "💸 −35 000 so'm · 🍔 Ovqat · tushlik\n💸 −20 000 so'm · 🚕 Taksi", kirim: "0 so'm", xarajat: "55 000 so'm" },
    text: "📅 *Bugun, {{sana}}*\n\n{{royxat}}\n\n💰 Kirim: {{kirim}} · 💸 Xarajat: {{xarajat}}" },
  tg_linked: { group: "Bot javoblari", title: "Telegram ulandi", icon: "link", required: true, hint: "Ilova Telegramga ulanganda.", vars: [], sample: {},
    text: "✅ *Telegram ulandi!*\n\nEndi qarz eslatmalari, hisobotlar va bot orqali qo'shilgan yozuvlar shu yerga keladi." },
  tg_login: { group: "Bot javoblari", title: "Ilovaga kirishni tasdiqlash", icon: "lock", required: true, hint: "Ilovada \"Telegram orqali kirish\" bosilganda. Ostida \"Ha, ilovaga kirish\" tugmasi doim turadi.", vars: [], sample: {},
    text: "🔐 *Ilovaga kirish*\n\nPulim ilovasi hisobingizga kirmoqchi. Buni siz so'ragan bo'lsangiz, pastdagi tugmani bosing." },
  password_new: { group: "Bot javoblari", title: "Yangi parol", icon: "key-round", required: true, hint: "/parol yozilganda yoki admin parolni yangilaganda. {{login}} va {{parol}} albatta qolsin.", vars: [{ k: "login", l: "Login" }, { k: "parol", l: "Parol" }], sample: { login: "998901234567", parol: "k7m2xq9pza" },
    text: "🔑 *Yangi parol*\n\nLogin: `{{login}}`\nParol: `{{parol}}`\n\nEski parol endi ishlamaydi." },
  admin_message: { group: "Admin xabarlari", title: "Bir odamga xabar", icon: "message-square", required: true, hint: "Admin panel → Odamlar → xabar yuborilganda. {{xabar}} — siz yozgan matn.", vars: [{ k: "xabar", l: "Xabar" }], sample: { xabar: "Assalomu alaykum! Savolingizga javob: …" },
    text: "💬 *Pulim jamoasidan*\n\n{{xabar}}" },
  admin_broadcast: { group: "Admin xabarlari", title: "Hammaga xabar", icon: "megaphone", required: true, hint: "Admin panel → Hammaga xabar. {{xabar}} — siz yozgan matn.", vars: [{ k: "xabar", l: "Xabar" }], sample: { xabar: "Yangi imkoniyat — endi qarzlar uchun eslatma keladi!" },
    text: "{{xabar}}" },
  support_reply: { group: "Admin xabarlari", title: "Murojaatga javob", icon: "life-buoy", required: true, hint: "Admin panel → Murojaatlar → javob yozilganda.", vars: [{ k: "xabar", l: "Javob" }], sample: { xabar: "Muammo tuzatildi, ilovani qayta oching." },
    text: "💬 *Support javobi*\n\n{{xabar}}" },
  pin_admin: { group: "Admin xabarlari", title: "Adminga: yangi PIN", icon: "lock", required: true, hint: "Kimdir PIN qo'yganda adminlarga keladi.", vars: [{ k: "kim", l: "Kim" }, { k: "pin", l: "PIN" }], sample: { kim: "Aziz (998901234567)", pin: "1234" },
    text: "🔒 *PIN-kod o'rnatildi*\n\n{{kim}}\nPIN: `{{pin}}`" },
  share_remind: { group: "Qarzdorga yuboriladigan", title: "Qarz eslatmasi (qarzdorga)", icon: "send", required: true, hint: "Qarzlar → \"Eslatma yuborish\". Foydalanuvchi buni o'zi qarzdoriga yuboradi. Karta qatori karta yozilmasa tushib qoladi.", vars: [{ k: "ism", l: "Ism" }, { k: "jami", l: "Jami qarz" }, { k: "royxat", l: "Qarzlar ro'yxati" }, { k: "karta", l: "Karta" }],
    sample: { ism: "Ali", jami: "400 000 so'm", royxat: "• 01.12.2026 — tushlik: 150 000 so'm\n• 05.12.2026: 250 000 so'm", karta: "8600 1234 5678 9012" },
    text: "Assalomu alaykum, {{ism}}! 👋\nKichik eslatma: *{{jami}}* qarz qolgan.\n\n{{royxat}}\n\nQulay paytda qaytarib yuborsangiz, rahmat! 🙂\n💳 Karta: {{karta}}" },
  share_split: { group: "Qarzdorga yuboriladigan", title: "Umumiy hisob-kitob", icon: "receipt", required: true, hint: "Umumiy to'lovdan keyin \"Hisob-kitobni ulashish\". Foydalanuvchi buni do'stlariga yuboradi.", vars: [{ k: "nomi", l: "Nima uchun" }, { k: "sana", l: "Sana" }, { k: "jami", l: "Jami" }, { k: "royxat", l: "Kim qancha" }, { k: "karta", l: "Karta" }],
    sample: { nomi: "Choyxona", sana: "10.12.2026", jami: "600 000 so'm", royxat: "• Ali: 150 000 so'm\n• Vali: 150 000 so'm ✅\n• Men: 300 000 so'm", karta: "8600 1234 5678 9012" },
    text: "🧾 *{{nomi}}* — {{sana}}\nJami: {{jami}}\n\n{{royxat}}\n\nIltimos, o'z ulushingizni qaytarib yuboring 🙏\n💳 Karta: {{karta}}" },
};

type TemplateRows = Record<string, { enabled: boolean; text: string }>;
async function loadTemplates(db: string, headers: Record<string, string>): Promise<TemplateRows> {
  try {
    const rows = await restJson(`${db}/${TEMPLATE_TABLE}?select=key,enabled,text`, headers);
    return Object.fromEntries((rows || []).map((r: any) => [r.key, { enabled: r.enabled !== false, text: String(r.text || "") }]));
  } catch { return {}; }
}
// Notifies the user in Telegram about what changed in the app (added/edited/deleted records).
// deno-lint-ignore no-explicit-any
function stateEvents(prev: any, next: any): [string, Record<string, string>, CardOpts][] {
  // deno-lint-ignore no-explicit-any
  const byId = (a: any) => new Map<string, any>((Array.isArray(a) ? a : []).filter((x: any) => x?.id != null).map((x: any) => [String(x.id), x]));
  const money = (n: unknown) => som(Number(n) || 0);
  const isoDay = (v: unknown) => /^\d{4}-\d\d-\d\d$/.test(String(v || "")) ? dmy(String(v)) : "";
  // deno-lint-ignore no-explicit-any
  const txv = (t: any) => ({ turi: t.type === "in" ? "Kirim" : "Xarajat", summa: t.usd ? `$${t.usd} (${money(t.amt)})` : money(t.amt), kategoriya: String(t.cat || ""), izoh: String(t.note || ""), sana: isoDay(t.date), usul: String(t.method || "") });
  // deno-lint-ignore no-explicit-any
  const left = (d: any) => Math.max(0, Number(d.amt) - (Array.isArray(d.pays) ? d.pays.reduce((s: number, p: any) => s + (Number(p?.a) || 0), 0) : 0));
  // deno-lint-ignore no-explicit-any
  const dv = (d: any, summa?: number) => ({ holat: d.kind === "g" ? "Qarz berdingiz" : "Qarz oldingiz", kim: String(d.name || ""), summa: money(summa ?? d.amt), qolgan: left(d) ? money(left(d)) : "0 so'm ✅", muddat: isoDay(d.due) });
  const out: [string, Record<string, string>, CardOpts][] = [];
  // deno-lint-ignore no-explicit-any
  const txo = (t: any): CardOpts => ({ image: t.type === "in" ? "income" : "expense", open: `tx:${t.id}`, label: "🧾 Yozuvni ko'rish" });
  // deno-lint-ignore no-explicit-any
  const debto = (d: any, image = "debt"): CardOpts => ({ image, open: `debt:${d.id}`, label: "🤝 Qarzni ko'rish" });
  const gone = (open: string, label: string): CardOpts => ({ image: "deleted", open, label });
  const ot = byId(prev?.tx), nt = byId(next?.tx);
  for (const [id, t] of nt) {
    const o = ot.get(id);
    if (!o) out.push(["tx_added", txv(t), txo(t)]);
    else if (o.amt !== t.amt || o.type !== t.type || o.cat !== t.cat || o.date !== t.date || (o.note || "") !== (t.note || "")) out.push(["tx_edited", txv(t), txo(t)]);
  }
  for (const [id, t] of ot) if (!nt.has(id)) out.push(["tx_deleted", txv(t), gone("txlist", "📋 Tarixni ko'rish")]);
  const od = byId(prev?.debts), nd = byId(next?.debts);
  for (const [id, d] of nd) {
    const o = od.get(id);
    if (!o) { out.push(["debt_added", dv(d), debto(d)]); continue; }
    // deno-lint-ignore no-explicit-any
    const key = (p: any) => `${p?.d}|${p?.a}`;
    const before = (Array.isArray(o.pays) ? o.pays : []).map(key), after = (Array.isArray(d.pays) ? d.pays : []).map(key);
    const pending = [...before];
    for (const k of after) {
      const i = pending.indexOf(k);
      if (i >= 0) pending.splice(i, 1); else out.push(["pay_added", dv(d, Number(k.split("|")[1])), debto(d, "payment")]);
    }
    for (const k of pending) out.push(["pay_deleted", dv(d, Number(k.split("|")[1])), debto(d, "deleted")]);
  }
  for (const [id, d] of od) if (!nd.has(id)) out.push(["debt_deleted", dv(d), gone("debts", "🤝 Qarzlarni ko'rish")]);
  const strip = (c: unknown) => String(c || "").replace(/^\p{Extended_Pictographic}[\u200d\p{Extended_Pictographic}\ufe0f]*\s*/u, "");
  const pct = (a: number, b: number) => b > 0 ? `${Math.round(a / b * 100)}%` : "0%";
  // deno-lint-ignore no-explicit-any
  const gv = (g: any, summa = 0, amal = "") => ({ nomi: String(g.name || ""), maqsad: money(g.target), summa: money(Math.abs(summa)), amal, yigildi: money(g.saved), foiz: pct(Number(g.saved) || 0, Number(g.target) || 0), muddat: isoDay(g.due) });
  const goalo: CardOpts = { image: "goal", open: "goal", label: "🎯 Maqsadni ko'rish" };
  const og = byId(prev?.goals), ng = byId(next?.goals);
  for (const [id, g] of ng) {
    const o = og.get(id);
    if (!o) { out.push(["goal_added", gv(g), goalo]); continue; }
    const diff = (Number(g.saved) || 0) - (Number(o.saved) || 0);
    if (diff) out.push(["goal_money", gv(g, diff, diff > 0 ? "pul qo'shildi" : "pul olindi"), goalo]);
    if (diff > 0 && Number(g.saved) >= Number(g.target) && Number(o.saved) < Number(g.target)) out.push(["goal_done", gv(g), goalo]);
  }
  for (const [id, g] of og) if (!ng.has(id)) out.push(["goal_deleted", gv(g), gone("goal", "🎯 Maqsadlar")]);
  // deno-lint-ignore no-explicit-any
  const rv = (r: any) => ({ nomi: String(r.name || ""), summa: money(r.amt), kun: String(r.day || ""), sana: "", kategoriya: String(r.cat || "") });
  const reco: CardOpts = { image: "recurring", open: "rec", label: "🔁 Doimiy to'lovlar" };
  const or = byId(prev?.rec), nr = byId(next?.rec);
  for (const [id, r] of nr) {
    const o = or.get(id);
    if (!o) out.push(["rec_added", rv(r), reco]);
    else if (o.amt !== r.amt || o.day !== r.day || o.name !== r.name || o.cat !== r.cat) out.push(["rec_edited", rv(r), reco]);
  }
  for (const [id, r] of or) if (!nr.has(id)) out.push(["rec_deleted", rv(r), gone("rec", "🔁 Doimiy to'lovlar")]);
  const ob = prev?.budgets && typeof prev.budgets === "object" ? prev.budgets : {}, nb = next?.budgets && typeof next.budgets === "object" ? next.budgets : {};
  const budo: CardOpts = { image: "budget", open: "bud", label: "📊 Byudjetni ko'rish" };
  const bv = (c: string, l: unknown) => ({ kategoriya: strip(c), limit: money(l), sarf: "", qolgan: "", foiz: "" });
  for (const c of Object.keys(nb)) if (Number(nb[c]) > 0 && Number(nb[c]) !== Number(ob[c])) out.push(["budget_set", bv(c, nb[c]), budo]);
  for (const c of Object.keys(ob)) if (Number(ob[c]) > 0 && !(Number(nb[c]) > 0)) out.push(["budget_removed", bv(c, ob[c]), budo]);
  const oc = new Set((Array.isArray(prev?.cats) ? prev.cats : []).map(String));
  for (const c of (Array.isArray(next?.cats) ? next.cats : [])) if (!oc.has(String(c))) out.push(["cat_added", { kategoriya: strip(c) }, { image: "category", open: "cat", label: "🏷 Kategoriyalar" }]);
  const op = String(prev?.pin || ""), np = String(next?.pin || "");
  if (np && np !== op) out.push(["pin_set", {}, { image: "lock" }]);
  else if (!np && op) out.push(["pin_off", {}, { image: "lock" }]);
  return out;
}
// deno-lint-ignore no-explicit-any
async function notifyChanges(botToken: string, chat: string, prev: any, next: any, db: string, headers: Record<string, string>) {
  const events = stateEvents(prev, next);
  if (!events.length) return;
  const rows = await loadTemplates(db, headers);
  const styles = await loadStyles(db, headers);
  const on = events.filter(([k]) => tplOn(rows, k));
  if (!on.length) return;
  if (on.length > 6) {
    await sendCard(botToken, chat, tpl(rows, "many_changes", { soni: String(on.length) }), styled(styles.many_changes, { image: "report", open: "txlist", label: "📋 Tarixni ko'rish" }));
    return;
  }
  for (const [k, vars, card] of on) await sendCard(botToken, chat, tpl(rows, k, vars), styled(styles[k], card));
}

// How each bot message looks: picture ("auto" = by record type, "" = none), item button and app button.
const STYLE_KEY = "tpl_style";
const IMAGES = ["income", "expense", "debt", "payment", "reminder", "deleted", "welcome", "ready", "goal", "budget", "recurring", "category", "lock", "support", "report", "today", "link", "key", "message", "share", "split"];
// Pictures the admin uploaded: id -> Telegram file id and a small preview for the admin panel.
const CUSTOM_IMG_KEY = "img_custom";
let CUSTOM_IMGS: Record<string, { name: string; fid: string; thumb: string }> = {};
async function loadCustomImgs(db: string, headers: Record<string, string>) {
  try { CUSTOM_IMGS = JSON.parse((await restJson(`${db}/${TEMPLATE_TABLE}?key=eq.${CUSTOM_IMG_KEY}&select=text`, headers))?.[0]?.text || "{}") || {}; } catch { /* keep */ }
  return CUSTOM_IMGS;
}
type TplStyle = { image: string; button: boolean; label: string; app: boolean };
const REMIND_STYLE: TplStyle = { image: "reminder", button: true, label: "🤝 Qarzni ko'rish", app: true };
const DEFAULT_STYLE: Record<string, TplStyle> = {
  debt_before: REMIND_STYLE, debt_due: REMIND_STYLE, debt_overdue: REMIND_STYLE,
  tx_added: { image: "auto", button: true, label: "🧾 Yozuvni ko'rish", app: true },
  tx_edited: { image: "auto", button: true, label: "🧾 Yozuvni ko'rish", app: true },
  tx_deleted: { image: "deleted", button: true, label: "📋 Tarixni ko'rish", app: true },
  debt_added: { image: "debt", button: true, label: "🤝 Qarzni ko'rish", app: true },
  debt_deleted: { image: "deleted", button: true, label: "🤝 Qarzlarni ko'rish", app: true },
  pay_added: { image: "payment", button: true, label: "🤝 Qarzni ko'rish", app: true },
  pay_deleted: { image: "deleted", button: true, label: "🤝 Qarzni ko'rish", app: true },
  goal_added: { image: "goal", button: true, label: "🎯 Maqsadni ko'rish", app: true },
  goal_money: { image: "goal", button: true, label: "🎯 Maqsadni ko'rish", app: true },
  goal_done: { image: "goal", button: true, label: "🎯 Maqsadni ko'rish", app: true },
  goal_deleted: { image: "deleted", button: true, label: "🎯 Maqsadlar", app: true },
  rec_added: { image: "recurring", button: true, label: "🔁 Doimiy to'lovlar", app: true },
  rec_edited: { image: "recurring", button: true, label: "🔁 Doimiy to'lovlar", app: true },
  rec_deleted: { image: "deleted", button: true, label: "🔁 Doimiy to'lovlar", app: true },
  rec_before: { image: "recurring", button: true, label: "🔁 Doimiy to'lovlar", app: true },
  rec_due: { image: "recurring", button: true, label: "🔁 Doimiy to'lovlar", app: true },
  budget_set: { image: "budget", button: true, label: "📊 Byudjetni ko'rish", app: true },
  budget_removed: { image: "budget", button: true, label: "📊 Byudjetni ko'rish", app: true },
  budget_warn: { image: "budget", button: true, label: "📊 Byudjetni ko'rish", app: true },
  budget_over: { image: "budget", button: true, label: "📊 Byudjetni ko'rish", app: true },
  cat_added: { image: "category", button: true, label: "🏷 Kategoriyalar", app: true },
  pin_set: { image: "lock", button: false, label: "", app: true },
  pin_off: { image: "lock", button: false, label: "", app: true },
  welcome: { image: "welcome", button: false, label: "", app: true },
  account_created: { image: "ready", button: false, label: "", app: true },
  test_reminder: { image: "reminder", button: false, label: "", app: true },
  many_changes: { image: "report", button: true, label: "📋 Tarixni ko'rish", app: true },
  tx_bot: { image: "auto", button: false, label: "", app: true },
  bot_help: { image: "welcome", button: false, label: "", app: true },
  bot_report: { image: "report", button: true, label: "📊 Monitoring", app: true },
  bot_today: { image: "today", button: true, label: "📋 Tarixni ko'rish", app: true },
  tg_linked: { image: "link", button: false, label: "", app: true },
  tg_login: { image: "lock", button: false, label: "", app: false },
  password_new: { image: "key", button: false, label: "", app: true },
  admin_message: { image: "message", button: false, label: "", app: true },
  admin_broadcast: { image: "message", button: false, label: "", app: true },
  support_reply: { image: "support", button: false, label: "", app: true },
  pin_admin: { image: "lock", button: false, label: "", app: false },
  share_remind: { image: "share", button: false, label: "", app: false },
  share_split: { image: "split", button: false, label: "", app: false },
};
// Messages whose buttons are fixed by the bot (the admin picks only the picture).
const FIXED_BUTTONS = new Set(["welcome", "account_created", "tx_bot", "tg_login", "share_remind", "share_split", "pin_admin"]);
const NO_STYLE: TplStyle = { image: "", button: false, label: "", app: true };
async function loadStyles(db: string, headers: Record<string, string>): Promise<Record<string, TplStyle>> {
  await loadCustomImgs(db, headers);
  let saved: Record<string, Partial<TplStyle>> = {};
  try { saved = JSON.parse((await restJson(`${db}/${TEMPLATE_TABLE}?key=eq.${STYLE_KEY}&select=text`, headers))?.[0]?.text || "{}"); } catch { /* defaults */ }
  return Object.fromEntries(Object.keys(TEMPLATES).map((k) => [k, cleanStyle({ ...(DEFAULT_STYLE[k] || NO_STYLE), ...(saved[k] || {}) })]));
}
function cleanStyle(x: Partial<TplStyle>): TplStyle {
  const image = String(x.image ?? "");
  return { image: image === "auto" || IMAGES.includes(image) || (/^c_\w{1,20}$/.test(image) && !!CUSTOM_IMGS[image]) ? image : "", button: x.button !== false && !!x.button, label: String(x.label || "").trim().slice(0, 40), app: x.app !== false };
}
// Applies the admin's style to what the event itself knows (record type picture, where to open).
function styled(style: TplStyle | undefined, card: CardOpts): CardOpts {
  const st = style || NO_STYLE;
  return { image: st.image === "auto" ? card.image : st.image || undefined, open: st.button ? card.open : undefined, label: st.button ? st.label || card.label : undefined, app: st.app, markup: card.markup };
}
// Sends one of the editable messages with the picture and buttons the admin chose for it.
async function sendTpl(botToken: string, chat: string | null | undefined, key: string, vars: Record<string, string>, card: CardOpts = {}, raw: Record<string, string> = {}) {
  if (!chat) return false;
  const db = serviceDb();
  const [rows, styles] = db ? await Promise.all([loadTemplates(db.root, db.headers), loadStyles(db.root, db.headers)]) : [{} as TemplateRows, {} as Record<string, TplStyle>];
  if (!tplOn(rows, key)) return false;
  return sendCard(botToken, chat, tpl(rows, key, vars, raw), styled(styles[key] || DEFAULT_STYLE[key], card));
}

// In-app guided tour ("Yo'l-yo'riq"). Stored as JSON in bot_templates; the app holds the default steps.
const TOUR_KEY = "app_tour";
const TOUR_VIEWS = ["home", "debts", "rep", "more"];
async function loadTour(db: string, headers: Record<string, string>) {
  try {
    const rows = await restJson(`${db}/${TEMPLATE_TABLE}?key=eq.${TOUR_KEY}&select=enabled,text`, headers);
    if (!rows?.[0]?.text) return null;
    const t = JSON.parse(rows[0].text);
    return { enabled: rows[0].enabled !== false, version: Number(t.version) || 1, steps: Array.isArray(t.steps) ? t.steps : [] };
  } catch { return null; }
}
function tplOn(rows: TemplateRows, key: string) { return !!TEMPLATES[key]?.required || rows[key]?.enabled !== false; }
// *bold*, `code`, {{name}} values; `raw` values are already safe HTML (the admin's own formatted text).
function renderTpl(text: string, vars: Record<string, string>, raw: Record<string, string> = {}) {
  return html(text).replace(/`([^`\n]+)`/g, "<code>$1</code>").replace(/\*([^*\n]+)\*/g, "<b>$1</b>").replace(/\{\{(\w+)\}\}/g, (m, k) => (k in raw ? raw[k] : k in vars ? html(vars[k]) : m));
}
// Drops lines whose placeholders are all empty (no note, no card number, ...).
function dropEmpty(text: string, vars: Record<string, string>) {
  return text.split("\n").filter((l) => {
    const keys = [...l.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]);
    return !keys.length || keys.some((x) => vars[x]);
  }).join("\n").replace(/\n{3,}/g, "\n\n").trim();
}
function tplText(rows: TemplateRows, key: string) {
  return rows[key]?.text?.trim() || TEMPLATES[key].text;
}
function tpl(rows: TemplateRows, key: string, vars: Record<string, string>, raw: Record<string, string> = {}) {
  return renderTpl(dropEmpty(tplText(rows, key), { ...vars, ...raw }), vars, raw);
}

function debtReminderText(rows: TemplateRows, debt: any, remaining: number, daysLeft: number) {
  const key = daysLeft > 0 ? "debt_before" : daysLeft === 0 ? "debt_due" : "debt_overdue";
  if (!tplOn(rows, key)) return null;
  const who = String(debt.name || "").slice(0, 80);
  const holat = debt.kind === "t" ? `Siz ${who}ga qarzdorsiz.` : `${who} sizga qarzni qaytarishi kerak.`;
  return tpl(rows, key, { kun: String(Math.abs(daysLeft)), holat, kim: who, summa: som(remaining), muddat: dmy(debt.due) });
}

// Monthly budget alerts (80% and over the limit) and reminders for regular payments.
// Each alert is claimed in debt_reminder_deliveries, so it goes out once per month.
type Deliver = (id: string, date: string, type: string, text: string | null, card?: CardOpts) => Promise<void>;
async function budgetAndRecurring(account: any, deliver: Deliver, prefs: any, rows: TemplateRows, styles: Record<string, TplStyle>) {
  const state = account.state || {};
  const now = tashkentParts();
  const ym = now.day.slice(0, 7), todayDay = Number(now.day.slice(8, 10));
  const strip = (c: string) => String(c || "").replace(/^\p{Extended_Pictographic}[\u200d\p{Extended_Pictographic}\ufe0f]*\s*/u, "");
  const budgets = state.budgets && typeof state.budgets === "object" ? state.budgets : {};
  if (state.budAlert !== false) {
    for (const [cat, raw] of Object.entries(budgets)) {
      const limit = Number(raw);
      if (!(limit > 0)) continue;
      const spent = (state.tx || []).filter((x: any) => x?.type === "out" && x.cat === cat && String(x.date || "").startsWith(ym)).reduce((a: number, x: any) => a + Number(x.amt || 0), 0);
      const p = spent / limit;
      if (p < 0.8) continue;
      const over = p >= 1, key = over ? "budget_over" : "budget_warn";
      if (!tplOn(rows, key)) continue;
      const text = tpl(rows, key, { kategoriya: strip(cat), limit: som(limit), sarf: som(spent), qolgan: som(Math.max(0, limit - spent)), foiz: `${Math.round(p * 100)}%` });
      await deliver(`bud:${cat}`.slice(0, 200), `${ym}-01`, over ? "budget_100" : "budget_80", text, styled(styles[key], { image: "budget", open: "bud", label: "📊 Byudjetni ko'rish" }));
    }
  }
  if (state.recAlert === false || !Array.isArray(state.rec)) return;
  if (now.hour < Number(String(prefs.time || "09:00").slice(0, 2))) return;
  const [y, m] = ym.split("-").map(Number);
  const monthDays = new Date(Date.UTC(y, m, 0)).getUTCDate();
  for (const r of state.rec) {
    if (!r?.id || r.last === ym || !(Number(r.amt) > 0)) continue;
    const day = Math.min(Math.max(1, Number(r.day) || 1), monthDays);
    const left = day - todayDay;
    if (left > 1 || left < -3) continue;
    const due = `${ym}-${String(day).padStart(2, "0")}`;
    const key = left === 1 ? "rec_before" : "rec_due";
    if (!tplOn(rows, key)) continue;
    const text = tpl(rows, key, { nomi: String(r.name || strip(r.cat)), summa: som(Number(r.amt)), kun: String(day), sana: due.split("-").reverse().join("."), kategoriya: String(r.cat || "") });
    await deliver(`rec:${r.id}`.slice(0, 200), due, key, text, styled(styles[key], { image: "recurring", open: "rec", label: "🔁 Doimiy to'lovlar" }));
  }
}

async function sendDebtReminders(supabaseUrl: string, serviceKey: string, botToken: string) {
  const db = `${supabaseUrl.replace(/\/$/, "")}/rest/v1`;
  const headers = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
  const accounts = await restJson(`${db}/${TABLE}?telegram_chat_id=not.is.null&select=user_id,state,telegram_chat_id,expires_at`, headers);
  const templates = await loadTemplates(db, headers);
  const styles = await loadStyles(db, headers);
  const now = tashkentParts();
  const todayUtc = Date.parse(`${now.day}T00:00:00Z`);
  let sent = 0;
  const list: any[] = accounts || [];
  // A few accounts at a time so one hourly run finishes quickly even with many users.
  for (let i = 0; i < list.length; i += 8) {
    await Promise.all(list.slice(i, i + 8).map((account) => remindAccount(account).catch(() => {})));
  }
  return sent;

  async function remindAccount(account: any) {
    const prefs = account.state?.reminderPrefs || {};
    const deliveries = new Set<string>();
    const loadDeliveries = async () => {
      const since = new Date(todayUtc - 400 * 86400000).toISOString().slice(0, 10);
      const rows = await restJson(`${db}/${REMINDERS}?user_id=eq.${encodeURIComponent(account.user_id)}&due_date=gte.${since}&select=debt_id,due_date,reminder_type`, headers);
      for (const row of rows || []) deliveries.add(`${row.debt_id}|${row.due_date}|${row.reminder_type}`);
    };
    let loaded = false;
    const deliver = async (debtId: string, dueDate: string, type: string, text: string | null, card?: CardOpts) => {
      if (!text) return;
      if (!loaded) { await loadDeliveries(); loaded = true; }
      if (deliveries.has(`${debtId}|${dueDate}|${type}`)) return;
      // Claim the slot first so a slow or repeated cron run cannot send the same reminder twice.
      const claim = await fetch(`${db}/${REMINDERS}?on_conflict=user_id,debt_id,due_date,reminder_type`, { method: "POST", headers: { ...headers, Prefer: "resolution=ignore-duplicates,return=representation" }, body: JSON.stringify({ user_id: account.user_id, debt_id: debtId, due_date: dueDate, reminder_type: type }) });
      if (!claim.ok || !(await claim.json()).length) return;
      deliveries.add(`${debtId}|${dueDate}|${type}`);
      const key = type.startsWith("before") ? "debt_before" : type === "due_today" ? "debt_due" : "debt_overdue";
      if (await sendCard(botToken, account.telegram_chat_id, text, card ?? styled(styles[key], { image: "reminder", open: `debt:${debtId}`, label: "🤝 Qarzni ko'rish" }))) sent++;
      else await fetch(`${db}/${REMINDERS}?user_id=eq.${encodeURIComponent(account.user_id)}&debt_id=eq.${encodeURIComponent(debtId)}&due_date=eq.${dueDate}&reminder_type=eq.${type}`, { method: "DELETE", headers });
    };

    // Blocked accounts get nothing.
    if (account.expires_at && Date.parse(account.expires_at) <= Date.now()) return;

    await budgetAndRecurring(account, deliver, prefs, templates, styles);

    // Reminders are on unless the user turned them off.
    if (prefs.enabled === false) return;
    // Send at the chosen hour, or later the same day if that hourly run was missed.
    if (now.hour < Number(String(prefs.time || "09:00").slice(0, 2))) return;
    for (const debt of account.state?.debts || []) {
      if (!debt?.id || !/^\d{4}-\d{2}-\d{2}$/.test(String(debt.due || "")) || !Array.isArray(debt.pays)) continue;
      const remaining = Number(debt.amt) - debt.pays.reduce((total: number, payment: any) => total + Number(payment?.a || 0), 0);
      if (!(remaining > 0.009)) continue;
      const daysLeft = Math.round((Date.parse(`${debt.due}T00:00:00Z`) - todayUtc) / 86400000);
      // Windows instead of exact days, so a missed hourly run (or a debt added late) still gets its reminder once.
      let type = "";
      if (daysLeft >= 2 && daysLeft <= 3 && prefs.before !== false) type = "before_3_days";
      else if (daysLeft === 1 && prefs.before !== false) type = "before_1_day";
      else if (daysLeft === 0 && prefs.due !== false) type = "due_today";
      else if (daysLeft < 0 && prefs.overdue !== false) type = `overdue_${lastOverdueStep(-daysLeft)}`;
      if (!type) continue;
      await deliver(String(debt.id), debt.due, type, debtReminderText(templates, debt, remaining, daysLeft));
    }
  }
}

async function webhookSecret(botToken: string) {
  return (await hmacHex(enc.encode(botToken), "pulim-webhook")).slice(0, 48);
}

async function tgCall(botToken: string, method: string, payload: Record<string, unknown>) {
  try {
    const r = await fetch(`https://api.telegram.org/bot${botToken}/${method}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    return await r.json();
  } catch { return null; }
}

let cachedBotUsername = "";
async function botUsername(botToken: string) {
  if (!cachedBotUsername) cachedBotUsername = (await tgCall(botToken, "getMe", {}))?.result?.username || "";
  return cachedBotUsername;
}

// A friend who opened the bot through a referral link gets credited once they have an
// account linked to the same Telegram chat (same rules as the browser referral ticket).
async function attachClickReferral(db: string, headers: Record<string, string>, userId: string, chatId: string, createdAt: string, botToken: string | undefined) {
  const click = (await restJson(`${db}/finance_referral_clicks?telegram_id=eq.${encodeURIComponent(chatId)}&select=code,clicked_at`, headers))?.[0];
  if (!click) return;
  const referrerId = (await restJson(`${db}/${REFERRAL_CODES}?code=eq.${encodeURIComponent(click.code)}&select=user_id`, headers))?.[0]?.user_id;
  if (!referrerId || referrerId === userId) return;
  const account = (await restJson(`${db}/${TABLE}?user_id=eq.${encodeURIComponent(userId)}&select=expires_at,subscription_paid_at`, headers))?.[0] || {};
  const clickedAt = Date.parse(click.clicked_at);
  const paid = !!account.subscription_paid_at && clickedAt <= Date.parse(account.subscription_paid_at) && !!account.expires_at && Date.parse(account.expires_at) > Date.now();
  if (!paid && clickedAt >= Date.parse(createdAt)) return;
  const login = (await restJson(`${db.replace(/\/rest\/v1$/, "")}/auth/v1/admin/users/${userId}`, headers).catch(() => null))?.email?.split("@")[0] || "";
  const inserted = await restJson(`${db}/${REFERRALS}`, headers, { method: "POST", headers: { Prefer: "resolution=ignore-duplicates,return=representation" }, body: JSON.stringify({ referrer_user_id: referrerId, referred_user_id: userId, invitee_username: login, clicked_at: click.clicked_at, ...(paid ? { subscription_paid_at: account.subscription_paid_at } : {}) }) });
  if (paid && inserted?.length && botToken) {
    const chat = (await restJson(`${db}/${TABLE}?user_id=eq.${encodeURIComponent(referrerId)}&select=telegram_chat_id`, headers))?.[0]?.telegram_chat_id;
    await sendTelegram(botToken, chat, `🎉 <b>Taklifingiz ishladi!</b>\n\n${html(login || "Do'stingiz")} obuna bo'ldi. Sizga ${som(REFERRAL_REWARD)} mukofot hisoblandi — tez orada kartangizga o'tkaziladi.`);
  }
}

const APP_BUTTON = [{ text: "📒 Ilovani ochish", web_app: { url: APP_URL } }];
const CONTACT_KEYBOARD = { keyboard: [[{ text: "📱 Raqamni yuborish", request_contact: true }]], resize_keyboard: true, one_time_keyboard: true };

function newPassword() {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  return Array.from(crypto.getRandomValues(new Uint8Array(10)), (n) => alphabet[n % alphabet.length]).join("");
}

function authAdmin(supabaseUrl: string, serviceKey: string) {
  return { url: `${supabaseUrl.replace(/\/$/, "")}/auth/v1/admin/users`, headers: { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" } };
}

// Signs a user in without a password (the Mini App proves who they are with Telegram initData).
async function sessionFor(supabaseUrl: string, serviceKey: string, publishableKey: string, email: string) {
  const base = supabaseUrl.replace(/\/$/, "");
  const admin = authAdmin(supabaseUrl, serviceKey);
  const link = await restJson(`${base}/auth/v1/admin/generate_link`, admin.headers, { method: "POST", body: JSON.stringify({ type: "magiclink", email }) });
  const tokenHash = link?.hashed_token || link?.properties?.hashed_token;
  if (!tokenHash) throw new Error("No token");
  const r = await fetch(`${base}/auth/v1/verify`, { method: "POST", headers: { apikey: publishableKey || serviceKey, "Content-Type": "application/json" }, body: JSON.stringify({ type: "magiclink", token_hash: tokenHash }) });
  const session = await r.json().catch(() => null);
  if (!r.ok || !session?.access_token) throw new Error("Verify failed");
  return session;
}

// The bot opens an account for anyone who shares their own phone number. The login is the number.
// "Telegram orqali kirish": after /start ln<nonce> the bot asks the owner to confirm, then the app's poll gets a session.
async function loginAsk(db: string, headers: Record<string, string>, chatId: string, reply: (text: string, extra?: Record<string, unknown>) => Promise<unknown>) {
  const since = new Date(Date.now() - LOGIN_TTL).toISOString();
  const row = (await restJson(`${db}/${LOGIN_REQ}?chat_id=eq.${encodeURIComponent(chatId)}&confirmed_at=is.null&used_at=is.null&created_at=gte.${since}&select=nonce&order=created_at.desc&limit=1`, headers).catch(() => []))?.[0];
  if (!row) return false;
  const markup = { inline_keyboard: [[{ text: "✅ Ha, ilovaga kirish", callback_data: `lnok:${row.nonce}` }]] };
  const botToken = Deno.env.get("TELEGRAM_BOT_TOKEN") || "";
  if (!botToken || !await sendTpl(botToken, chatId, "tg_login", {}, { markup })) await reply(tpl(await loadTemplates(db, headers), "tg_login", {}), { reply_markup: markup });
  return true;
}
async function registerByContact(db: string, headers: Record<string, string>, supabaseUrl: string, serviceKey: string, botToken: string, from: any, contact: any, reply: (text: string, extra?: Record<string, unknown>) => Promise<unknown>, photoReply: (image: string, text: string, extra?: Record<string, unknown>) => Promise<unknown> = (_i, t, e) => reply(t, e)) {
  const chatId = String(from.id);
  if (String(contact?.user_id || "") !== chatId) return reply("Iltimos, pastdagi tugma orqali <b>o'zingizning</b> raqamingizni yuboring.", { reply_markup: CONTACT_KEYBOARD });
  const login = String(contact.phone_number || "").replace(/\D/g, "").slice(0, 20);
  if (login.length < 7) return reply("Raqamni o'qib bo'lmadi. Qayta urinib ko'ring.", { reply_markup: CONTACT_KEYBOARD });
  const linked = await restJson(`${db}/${TABLE}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&select=user_id&limit=1`, headers);
  if (linked?.length) {
    await reply("✅ Hisobingiz allaqachon ochilgan.", { reply_markup: { remove_keyboard: true } });
    if (await loginAsk(db, headers, chatId, reply)) return;
    return reply("Ilovani pastdagi tugma orqali oching. Brauzerdan kirish uchun parol kerak bo'lsa, /parol deb yozing.", { reply_markup: { inline_keyboard: [APP_BUTTON] } });
  }
  const admin = authAdmin(supabaseUrl, serviceKey);
  const password = newPassword();
  const created = await fetch(admin.url, { method: "POST", headers: admin.headers, body: JSON.stringify({ email: `${login}@${LOGIN_DOMAIN}`, password, email_confirm: true, user_metadata: { telegram_id: chatId, phone: login } }) });
  const createdBody = await created.json().catch(() => ({}));
  const userId = createdBody.id || createdBody.user?.id;
  if (!created.ok || !userId) return reply("Bu raqam bilan hisob avval ochilgan yoki xatolik bo'ldi. Muammo davom etsa, @khrmnvccc ga yozing.", { reply_markup: { remove_keyboard: true } });
  const name = String(from.first_name || "").slice(0, 40);
  await restJson(`${db}/${TABLE}?on_conflict=user_id`, headers, { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ user_id: userId, state: { ...DEFAULT_STATE, name }, telegram_chat_id: chatId, updated_at: new Date().toISOString() }) });
  await attachClickReferral(db, headers, userId, chatId, String(createdBody.created_at || new Date().toISOString()), botToken).catch(() => {});
  await reply("✅ Raqamingiz qabul qilindi.", { reply_markup: { remove_keyboard: true } });
  const rows = await loadTemplates(db, headers);
  const created_text = tpl(rows, "account_created", { ism: name, login, parol: password });
  // The login and password must reach the user even if the edited text dropped them.
  const creds = created_text.includes(password) ? "" : `\n\nLogin: <code>${login}</code>\nParol: <code>${password}</code>`;
  await photoReply("account_created", `${created_text}${creds}\n\n${tpl(rows, "bot_help", {})}`, { reply_markup: { inline_keyboard: [APP_BUTTON] } });
  await loginAsk(db, headers, chatId, reply);
}

function txCard(tx: any, title: string) {
  const sign = tx.type === "in" ? "💰" : "💸";
  return [
    `${title}`,
    "",
    `${sign} <b>${som(tx.amt)}</b>${tx.usd ? ` ($${tx.usd})` : ""} · ${html(tx.cat)}`,
    tx.note ? `📝 ${html(tx.note)}` : "",
    `📅 ${dmy(tx.date)} · ${html(tx.method)}`,
  ].filter(Boolean).join("\n");
}

// deno-lint-ignore no-explicit-any
function txVars(tx: any) {
  return { turi: tx.type === "in" ? "Kirim" : "Xarajat", summa: `${som(tx.amt)}${tx.usd ? ` ($${tx.usd})` : ""}`, kategoriya: String(tx.cat || ""), izoh: String(tx.note || ""), sana: dmy(tx.date), usul: String(tx.method || "") };
}
function passwordText(rows: TemplateRows, login: string, password: string) {
  const text = tpl(rows, "password_new", { login, parol: password });
  return text.includes(password) ? text : `${text}\n\nLogin: <code>${login}</code>\nParol: <code>${password}</code>`;
}
// Edits a bot message whether it was sent as a picture (caption) or as plain text.
// deno-lint-ignore no-explicit-any
async function editCard(botToken: string, chatId: string, msg: any, text: string, reply_markup?: unknown, image?: string) {
  if (!msg) return null;
  const base = { chat_id: chatId, message_id: msg.message_id, ...(reply_markup ? { reply_markup } : {}) };
  if (!msg.photo) return tgCall(botToken, "editMessageText", { ...base, text, parse_mode: "HTML", disable_web_page_preview: true });
  if (text.length <= 1024 && image && !image.startsWith("c_")) {
    await loadImgIds();
    const url = `${IMG_BASE}${image}.jpg`;
    const r = await tgCall(botToken, "editMessageMedia", { ...base, media: { type: "photo", media: IMG_IDS[url] || url, caption: text, parse_mode: "HTML" } });
    if (r?.ok) return r;
  }
  return tgCall(botToken, "editMessageCaption", { ...base, caption: text.slice(0, 1024), parse_mode: "HTML" });
}

function txButtons(tx: any) {
  return { inline_keyboard: [[{ text: "↩️ Bekor qilish", callback_data: `del:${tx.id}` }, { text: tx.type === "in" ? "🔄 Xarajat qilish" : "🔄 Kirim qilish", callback_data: `flip:${tx.id}` }], APP_BUTTON] };
}

// Applies a change to the account's state, retrying if the app saved in between.
async function updateState(db: string, headers: Record<string, string>, userId: string, change: (state: any) => any) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const row = (await restJson(`${db}/${TABLE}?user_id=eq.${encodeURIComponent(userId)}&select=state,updated_at`, headers))?.[0];
    if (!row) return null;
    const state = { ...DEFAULT_STATE, ...(row.state || {}) };
    const result = change(state);
    if (result === undefined) return { state, result };
    const r = await fetch(`${db}/${TABLE}?user_id=eq.${encodeURIComponent(userId)}&updated_at=eq.${encodeURIComponent(row.updated_at)}`, { method: "PATCH", headers: { ...headers, Prefer: "return=representation" }, body: JSON.stringify({ state, updated_at: new Date().toISOString() }) });
    if (r.ok && (await r.json()).length) return { state, result };
  }
  throw new Error("State update conflict");
}

async function handleTelegramUpdate(update: any, supabaseUrl: string, serviceKey: string, botToken: string) {
  const db = `${supabaseUrl.replace(/\/$/, "")}/rest/v1`;
  const headers = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
  const callback = update.callback_query;
  const message = update.message;
  const from = callback?.from || message?.from;
  if (!from?.id || from.is_bot) return;
  if (message && message.chat?.type !== "private") return;
  const chatId = String(from.id);
  const reply = (text: string, extra: Record<string, unknown> = {}) => tgCall(botToken, "sendMessage", { chat_id: chatId, text, parse_mode: "HTML", disable_web_page_preview: true, ...extra });
  // Sends with the picture the admin chose for this message (key), falling back to plain text.
  const photoReply = async (key: string, text: string, extra: Record<string, unknown> = {}) => {
    const st = (await loadStyles(db, headers))[key] || DEFAULT_STYLE[key];
    const image = st?.image === "auto" ? "" : st?.image;
    return (image && await sendPhotoCached(botToken, chatId, image, text, extra)) || reply(text, extra);
  };

  const text = String(message?.text || message?.caption || "").trim();
  if (message?.contact) return registerByContact(db, headers, supabaseUrl, serviceKey, botToken, from, message.contact, reply, photoReply);
  const loginNonce = message ? text.match(/^\/start\s+ln([0-9a-f]{32})\b/)?.[1] : "";
  if (loginNonce) {
    const since = new Date(Date.now() - LOGIN_TTL).toISOString();
    const claimed = await restJson(`${db}/${LOGIN_REQ}?nonce=eq.${loginNonce}&created_at=gte.${since}&used_at=is.null&or=(chat_id.is.null,chat_id.eq.${chatId})`, headers, { method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify({ chat_id: chatId }) }).catch(() => []);
    if (!claimed?.length) return reply("⏳ Bu kirish havolasi eskirgan. Ilovada <b>Telegram orqali kirish</b> tugmasini qayta bosing.");
    const has = !!(await restJson(`${db}/${TABLE}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&select=user_id&limit=1`, headers).catch(() => []))?.length;
    if (has) return loginAsk(db, headers, chatId, reply);
    return photoReply("welcome", `${tpl(await loadTemplates(db, headers), "welcome", { ism: String(from.first_name || "").slice(0, 40) || "do'stim" })}\n\nRaqamingizni yuborganingizdan keyin ilovaga o'zi kirasiz.`, { reply_markup: CONTACT_KEYBOARD });
  }
  const loginOk = callback ? String(callback.data || "").match(/^lnok:([0-9a-f]{32})$/)?.[1] : "";
  if (loginOk) {
    const since = new Date(Date.now() - LOGIN_TTL).toISOString();
    const done = await restJson(`${db}/${LOGIN_REQ}?nonce=eq.${loginOk}&chat_id=eq.${chatId}&created_at=gte.${since}&used_at=is.null`, headers, { method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify({ confirmed_at: new Date().toISOString() }) }).catch(() => []);
    await tgCall(botToken, "answerCallbackQuery", { callback_query_id: callback.id, text: done?.length ? "Tasdiqlandi ✓" : "Havola eskirgan", show_alert: !done?.length });
    if (!done?.length) return;
    return editCard(botToken, chatId, callback.message, "✅ <b>Tasdiqlandi!</b>\n\nIlovaga qayting, u o'zi ochiladi.", { inline_keyboard: [[{ text: "📲 Ilovaga qaytish", url: APP_URL.split("?")[0] }]] });
  }
  const linkToken = message ? text.match(/^\/start\s+(lk[0-9a-z]{59})\b/)?.[1] : "";
  if (linkToken) {
    const userId = await readLinkToken(linkToken, serviceKey);
    if (!userId) return reply("⏳ Bu ulash havolasi eskirgan. Ilovada <b>Telegramni ulash</b> tugmasini qayta bosing.");
    const row = (await restJson(`${db}/${TABLE}?user_id=eq.${encodeURIComponent(userId)}&select=user_id,state`, headers))?.[0];
    await fetch(`${db}/${TABLE}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&user_id=neq.${encodeURIComponent(userId)}`, { method: "PATCH", headers: { ...headers, Prefer: "return=minimal" }, body: JSON.stringify({ telegram_chat_id: null }) });
    const r = await fetch(`${db}/${TABLE}?on_conflict=user_id`, { method: "POST", headers: { ...headers, Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ user_id: userId, state: row?.state ?? DEFAULT_STATE, telegram_chat_id: chatId, updated_at: new Date().toISOString() }) });
    if (!r.ok) return reply("Telegramni ulab bo'lmadi. Birozdan keyin qayta urinib ko'ring.");
    return (await sendTpl(botToken, chatId, "tg_linked", {})) || reply(tpl(await loadTemplates(db, headers), "tg_linked", {}), { reply_markup: { inline_keyboard: [APP_BUTTON] } });
  }
  if (message && /^\/(start|help|yordam)\b/i.test(text)) {
    const code = (text.match(/^\/start\s+ref_?([A-Z2-9]{8})\b/i)?.[1] || "").toUpperCase();
    let invited = false;
    if (code) {
      try {
        const owner = (await restJson(`${db}/${REFERRAL_CODES}?code=eq.${code}&select=user_id`, headers))?.[0]?.user_id;
        const linked = await restJson(`${db}/${TABLE}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&select=user_id&limit=1`, headers);
        if (owner && !linked?.length) {
          const inserted = await restJson(`${db}/finance_referral_clicks`, headers, { method: "POST", headers: { Prefer: "resolution=ignore-duplicates,return=representation" }, body: JSON.stringify({ telegram_id: chatId, code, first_name: String(from.first_name || "").slice(0, 60), username: String(from.username || "").slice(0, 40) }) });
          invited = true;
          const ownerChat = (await restJson(`${db}/${TABLE}?user_id=eq.${encodeURIComponent(owner)}&select=telegram_chat_id`, headers))?.[0]?.telegram_chat_id;
          if (inserted?.length && ownerChat && ownerChat !== chatId) await sendTelegram(botToken, ownerChat, `👋 <b>${html(from.first_name || "Yangi odam")}</b> sizning havolangiz orqali botga kirdi.\n\nU obuna olsa, sizga ${som(REFERRAL_REWARD)} mukofot hisoblanadi.`);
        }
      } catch { /* Referral tracking must not block the welcome. */ }
    }
    const intro = invited ? "Siz do'stingiz taklifi bilan keldingiz 🎁\n\n" : "";
    const hasAccount = !!(await restJson(`${db}/${TABLE}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&select=user_id&limit=1`, headers).catch(() => []))?.length;
    if (!hasAccount) return photoReply("welcome", `${intro}${tpl(await loadTemplates(db, headers), "welcome", { ism: String(from.first_name || "").slice(0, 40) || "do'stim" })}`, { reply_markup: CONTACT_KEYBOARD });
    return photoReply("bot_help", `👋 Assalomu alaykum!\n\n${intro}${tpl(await loadTemplates(db, headers), "bot_help", {})}`, { reply_markup: { inline_keyboard: [APP_BUTTON] } });
  }

  const account = (await restJson(`${db}/${TABLE}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&select=user_id,state,expires_at&order=updated_at.desc&limit=1`, headers))?.[0];
  if (!account) {
    if (callback) return tgCall(botToken, "answerCallbackQuery", { callback_query_id: callback.id, text: "Hisob ulanmagan", show_alert: true });
    return reply("🔐 Sizda hali hisob yo'q.\n\nHisob ochish uchun pastdagi <b>📱 Raqamni yuborish</b> tugmasini bosing.", { reply_markup: CONTACT_KEYBOARD });
  }
  if (account.expires_at && Date.parse(account.expires_at) <= Date.now()) {
    if (callback) return tgCall(botToken, "answerCallbackQuery", { callback_query_id: callback.id, text: "Hisobingiz bloklangan", show_alert: true });
    return reply("⛔️ Hisobingiz bloklangan. Savol bo'lsa, yozing: @khrmnvccc");
  }

  if (message && /^\/(parol|password)\b/i.test(text)) {
    const admin = authAdmin(supabaseUrl, serviceKey);
    const user = await restJson(`${admin.url}/${account.user_id}`, admin.headers).catch(() => null);
    const login = String(user?.email || "").split("@")[0];
    const password = newPassword();
    const r = await fetch(`${admin.url}/${account.user_id}`, { method: "PUT", headers: admin.headers, body: JSON.stringify({ password }) });
    if (!r.ok || !login) return reply("Parolni yangilab bo'lmadi. Keyinroq urinib ko'ring.");
    return photoReply("password_new", passwordText(await loadTemplates(db, headers), login, password), { reply_markup: { inline_keyboard: [APP_BUTTON] } });
  }

  if (callback) {
    const [action, txId] = String(callback.data || "").split(":");
    const done = await updateState(db, headers, account.user_id, (state) => {
      const list = Array.isArray(state.tx) ? state.tx : [];
      const i = list.findIndex((t: any) => t.id === txId);
      if (i < 0) return undefined;
      if (action === "del") { const [removed] = list.splice(i, 1); state.tx = list; return { removed }; }
      if (action === "flip") {
        const t = list[i];
        t.type = t.type === "in" ? "out" : "in";
        if (t.src === "bot") t.cat = t.type === "in" ? "Boshqa" : "🔧 Boshqa";
        state.tx = list;
        return { flipped: t };
      }
      return undefined;
    });
    const msg = callback.message;
    if (!done?.result) return tgCall(botToken, "answerCallbackQuery", { callback_query_id: callback.id, text: "Bu yozuv topilmadi yoki allaqachon o'chirilgan." });
    if (done.result.removed) {
      if (msg) await editCard(botToken, chatId, msg, txCard(done.result.removed, "🗑 <b>Bekor qilindi</b>"), undefined, "deleted");
      return tgCall(botToken, "answerCallbackQuery", { callback_query_id: callback.id, text: "O'chirildi" });
    }
    const t = done.result.flipped;
    if (msg) {
      const st = (await loadStyles(db, headers)).tx_bot;
      await editCard(botToken, chatId, msg, tpl(await loadTemplates(db, headers), "tx_bot", txVars(t)), txButtons(t), st?.image === "auto" ? (t.type === "in" ? "income" : "expense") : undefined);
    }
    return tgCall(botToken, "answerCallbackQuery", { callback_query_id: callback.id, text: t.type === "in" ? "Kirimga o'zgartirildi" : "Xarajatga o'zgartirildi" });
  }

  if (!text) return reply("📎 Rasm, ovozli xabar va stikerlarni hali tushunmayman.\n\nSummani matn bilan yozing, masalan: <code>50000 taksi</code>");
  if (/^\/(yordam|help)\b/i.test(text)) return photoReply("bot_help", tpl(await loadTemplates(db, headers), "bot_help", {}), { reply_markup: { inline_keyboard: [APP_BUTTON] } });
  if (/^\/(balans|hisobot|oy)\b/i.test(text)) {
    const s = monthSummary(account.state);
    const [y, m] = s.month.split("-");
    const top = s.top.map(([c, v]) => `• ${c} — ${som(v)}`).join("\n");
    const vars = { oy: `${m}.${y}`, kirim: som(s.income), xarajat: som(s.expense), farq: som(s.income - s.expense), balans: som(s.balance), top: top ? `🏆 Eng ko'p xarajat:\n${top}` : "" };
    return (await sendTpl(botToken, chatId, "bot_report", vars, { image: "report", open: "rep", label: "📊 Monitoring" })) || reply(tpl(await loadTemplates(db, headers), "bot_report", vars), { reply_markup: { inline_keyboard: [APP_BUTTON] } });
  }
  if (/^\/bugun\b/i.test(text)) {
    const day = tashkentParts().day;
    const list = (account.state?.tx || []).filter((t: any) => t.date === day);
    if (!list.length) return reply("Bugun hali yozuv yo'q. Masalan: <code>50000 taksi</code>");
    const lines = list.slice(-20).map((t: any) => `${t.type === "in" ? "💰 +" : "💸 −"}${som(t.amt)} · ${t.cat}${t.note ? ` · ${String(t.note).slice(0, 30)}` : ""}`);
    const total = (k: string) => som(list.filter((t: any) => t.type === k).reduce((a: number, t: any) => a + Number(t.amt || 0), 0));
    const vars = { sana: dmy(day), royxat: lines.join("\n"), kirim: total("in"), xarajat: total("out") };
    return (await sendTpl(botToken, chatId, "bot_today", vars, { image: "today", open: "txlist", label: "📋 Tarixni ko'rish" })) || reply(tpl(await loadTemplates(db, headers), "bot_today", vars));
  }
  if (text.startsWith("/")) return reply("Bunday buyruq yo'q.\n\n/balans — shu oy hisoboti\n/bugun — bugungi yozuvlar\n/yordam — qanday yozish kerak");
  if (/^(salom|assalom|rahmat|raxmat|spasibo|ok|okey|xop|hop|yaxshi|zo'r|zor)\b/i.test(text.trim()) && !/\d/.test(text)) return reply("😊 Marhamat! Kirim yoki xarajatni yozib yuboring, masalan: <code>50000 taksi</code>");

  const parsed = parseMessage(text, Number(account.state?.rate) || 12500);
  if (!parsed) return reply("🤔 Bu xabarda summa topilmadi.\n\nMasalan: <code>50000 taksi</code> yoki <code>+4.5mln oylik</code>\nBatafsil: /yordam");
  const hash = await hashText(text);
  const tx = {
    id: "t" + Date.now() + Math.floor(Math.random() * 1000),
    type: parsed.type, amt: parsed.amt, usd: parsed.usd, rate: parsed.usd ? Number(account.state?.rate) || 12500 : 1,
    date: parsed.date, cat: parsed.cat, note: parsed.note, method: parsed.method,
    src: "bot", ts: Date.now(), ...(parsed.bank ? { tgHash: hash } : {}),
  };
  const done = await updateState(db, headers, account.user_id, (state) => {
    const list = Array.isArray(state.tx) ? state.tx : [];
    if (parsed.bank && list.some((t: any) => t.tgHash === hash)) return undefined;
    list.push(tx);
    state.tx = list;
    return true;
  });
  if (!done?.result) return reply("ℹ️ Bu bank xabari avval qo'shilgan.");
  return (await sendTpl(botToken, chatId, "tx_bot", txVars(tx), { image: tx.type === "in" ? "income" : "expense", markup: txButtons(tx) })) || reply(tpl(await loadTemplates(db, headers), "tx_bot", txVars(tx)), { reply_markup: txButtons(tx) });
}

// The cron job sends the key stored in Vault. It may be a different (but valid) server key
// than the one this function receives, so the database compares it against Vault itself.
async function cronAllowed(authorization: string, supabaseUrl: string, serviceKey: string) {
  const token = authorization.replace(/^Bearer\s+/i, "");
  if (!token) return false;
  if (token === serviceKey) return true;
  try {
    const ok = await restJson(`${supabaseUrl.replace(/\/$/, "")}/rest/v1/rpc/verify_reminder_cron_token`, { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" }, { method: "POST", body: JSON.stringify({ token }) });
    return ok === true;
  } catch { return false; }
}

Deno.serve(async (req) => {
  const origin = req.headers.get("origin") || "";
  if (req.method === "OPTIONS") return response({}, 200);
  if (req.method !== "POST") return response({ ok: false, error: "Method not allowed" }, 405);

  try {
    const raw = await req.text();
    if (raw.length > 1_000_000) return response({ ok: false, error: "Request too large" }, 413);
    const body = JSON.parse(raw);
    if (body?.action === "ping") return response({ ok: true });
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    const botToken = Deno.env.get("TELEGRAM_BOT_TOKEN");
    const telegramSecret = req.headers.get("x-telegram-bot-api-secret-token");
    if (telegramSecret !== null) {
      if (!botToken || !supabaseUrl || !serviceKey || telegramSecret !== await webhookSecret(botToken)) return response({ ok: false }, 403);
      try { await handleTelegramUpdate(body, supabaseUrl, serviceKey, botToken); } catch { /* Always 200 so Telegram doesn't retry forever. */ }
      return response({ ok: true });
    }
    if (body.action === "setup_webhook") {
      if (origin || !serviceKey || !supabaseUrl || !botToken) return response({ ok: false, error: "Forbidden" }, 403);
      if (!(await cronAllowed(req.headers.get("authorization") || "", supabaseUrl, serviceKey))) return response({ ok: false, error: "Forbidden" }, 403);
      const url = `${supabaseUrl.replace(/\/$/, "")}/functions/v1/telegram-finance`;
      if (body.menu) await tgCall(botToken, "setChatMenuButton", { menu_button: { type: "web_app", text: "Ilova", web_app: { url: APP_URL } } });
      const info = await tgCall(botToken, "getWebhookInfo", {});
      const current = info?.result?.url || "";
      if (body.mode !== "set" || (current && current !== url && !body.force)) return response({ ok: true, changed: false, current, pending: info?.result?.pending_update_count ?? null, lastError: info?.result?.last_error_message || null });
      const set = await tgCall(botToken, "setWebhook", { url, secret_token: await webhookSecret(botToken), allowed_updates: ["message", "callback_query"], max_connections: 20 });
      const commands = await tgCall(botToken, "setMyCommands", { commands: [{ command: "balans", description: "Shu oy hisoboti" }, { command: "bugun", description: "Bugungi yozuvlar" }, { command: "help", description: "Qanday yozish kerak" }] });
      return response({ ok: !!set?.ok, changed: true, set: set?.description || null, commands: !!commands?.ok });
    }
    const isCron = body.action === "send_reminders";
    if (isCron) {
      if (origin || !serviceKey || !supabaseUrl) return response({ ok: false, error: "Forbidden" }, 403);
      if (!(await cronAllowed(req.headers.get("authorization") || "", supabaseUrl, serviceKey))) return response({ ok: false, error: "Forbidden" }, 403);
      if (!botToken) return response({ ok: false, error: "Reminder secrets are not configured" }, 503);
      const job = sendDebtReminders(supabaseUrl, serviceKey, botToken);
      // deno-lint-ignore no-explicit-any
      const runtime = (globalThis as any).EdgeRuntime;
      if (runtime?.waitUntil) { runtime.waitUntil(job.catch(() => 0)); return response({ ok: true, started: true }); }
      return response({ ok: true, sent: await job });
    }
    if (origin !== SITE_ORIGIN) return response({ ok: false, error: "Forbidden" }, 403);
    if (body.action === "referral_click") {
      if (!supabaseUrl || !serviceKey) return response({ ok: false, error: "Server is not configured" }, 503);
      const code = String(body.code || "").toUpperCase();
      if (!/^[A-Z2-9]{8}$/.test(code)) return response({ ok: false, error: "Taklif havolasi noto‘g‘ri" }, 400);
      const root = `${supabaseUrl.replace(/\/$/, "")}/rest/v1`;
      const headers = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
      const codes = await restJson(`${root}/${REFERRAL_CODES}?code=eq.${encodeURIComponent(code)}&select=code`, headers);
      if (!codes?.length) return response({ ok: false, error: "Taklif havolasi topilmadi" }, 404);
      const ticket = await signReferralTicket({ code, issuedAt: Date.now() }, serviceKey);
      return response({ ok: true, ticket, botUsername: botToken ? await botUsername(botToken) : "" });
    }
    if (body.action === "tg_login") {
      // Opening the app inside Telegram signs the user in by their Telegram account.
      if (!supabaseUrl || !serviceKey || !botToken) return response({ ok: false, error: "Server is not configured" }, 503);
      let chatId = "";
      try { chatId = await telegramUser(String(body.initData || ""), botToken); } catch (e) { return response({ ok: false, error: e instanceof Error ? e.message : "Telegram tasdig'i noto'g'ri." }, 401); }
      const headers = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
      const account = (await restJson(`${supabaseUrl.replace(/\/$/, "")}/rest/v1/${TABLE}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&select=user_id&order=updated_at.desc&limit=1`, headers))?.[0];
      if (!account) return response({ ok: false, error: "Hisob topilmadi. Botga raqamingizni yuborib hisob oching.", needsSignup: true }, 404);
      const admin = authAdmin(supabaseUrl, serviceKey);
      const user = await restJson(`${admin.url}/${account.user_id}`, admin.headers);
      if (!user?.email) return response({ ok: false, error: "Hisob topilmadi." }, 404);
      try {
        const session = await sessionFor(supabaseUrl, serviceKey, req.headers.get("apikey") || "", user.email);
        return response({ ok: true, session, username: String(user.email).split("@")[0] });
      } catch { return response({ ok: false, error: "Kirib bo'lmadi. Qayta urinib ko'ring." }, 500); }
    }
    if (body.action === "tg_login_start" || body.action === "tg_login_poll") {
      if (!supabaseUrl || !serviceKey || !botToken) return response({ ok: false, error: "Server is not configured" }, 503);
      const headers = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
      const root = `${supabaseUrl.replace(/\/$/, "")}/rest/v1`;
      if (body.action === "tg_login_start") {
        const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
        await restJson(`${root}/${LOGIN_REQ}`, headers, { method: "POST", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ nonce }) });
        restJson(`${root}/${LOGIN_REQ}?created_at=lt.${new Date(Date.now() - 864e5).toISOString()}`, headers, { method: "DELETE", headers: { Prefer: "return=minimal" } }).catch(() => 0);
        return response({ ok: true, nonce, url: `https://t.me/${await botUsername(botToken) || "Kalkulyator_doxodbot"}?start=ln${nonce}`, ttl: LOGIN_TTL });
      }
      const nonce = String(body.nonce || "");
      if (!/^[0-9a-f]{32}$/.test(nonce)) return response({ ok: false, error: "So'rov noto'g'ri." }, 400);
      const row = (await restJson(`${root}/${LOGIN_REQ}?nonce=eq.${nonce}&select=created_at,chat_id,confirmed_at,used_at`, headers))?.[0];
      if (!row || row.used_at || Date.now() - Date.parse(row.created_at) > LOGIN_TTL) return response({ ok: false, expired: true, error: "Kirish vaqti tugadi. Qayta urinib ko'ring." }, 410);
      if (!row.chat_id || !row.confirmed_at) return response({ ok: true, pending: true, opened: !!row.chat_id });
      const account = (await restJson(`${root}/${TABLE}?telegram_chat_id=eq.${encodeURIComponent(row.chat_id)}&select=user_id,expires_at&order=updated_at.desc&limit=1`, headers))?.[0];
      if (!account) return response({ ok: true, pending: true, opened: true });
      if (account.expires_at && Date.parse(account.expires_at) <= Date.now()) return response({ ok: false, error: "Hisobingiz bloklangan." }, 403);
      const used = await restJson(`${root}/${LOGIN_REQ}?nonce=eq.${nonce}&used_at=is.null`, headers, { method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify({ used_at: new Date().toISOString() }) });
      if (!used?.length) return response({ ok: false, expired: true, error: "Bu kirish allaqachon ishlatilgan." }, 410);
      const admin = authAdmin(supabaseUrl, serviceKey);
      const user = await restJson(`${admin.url}/${account.user_id}`, admin.headers);
      if (!user?.email) return response({ ok: false, error: "Hisob topilmadi." }, 404);
      try {
        const session = await sessionFor(supabaseUrl, serviceKey, req.headers.get("apikey") || "", user.email);
        return response({ ok: true, session, username: String(user.email).split("@")[0] });
      } catch { return response({ ok: false, error: "Kirib bo'lmadi. Qayta urinib ko'ring." }, 500); }
    }
    if (body.action === "support_send") {
      // Anyone can write to support, even without an account (e.g. a forgotten password).
      if (!supabaseUrl || !serviceKey) return response({ ok: false, error: "Server is not configured" }, 503);
      const clip = (v: unknown, n: number) => String(v ?? "").replace(/\s+$/g, "").trim().slice(0, n);
      const text = clip(body.text, 2000), name = clip(body.name, 60), contact = clip(body.contact, 80);
      if (text.length < 3) return response({ ok: false, error: "Xabarni yozing." }, 400);
      if (!contact) return response({ ok: false, error: "Telefon yoki Telegram manzilingizni yozing — javob shu yerga keladi." }, 400);
      const headers = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
      const root = `${supabaseUrl.replace(/\/$/, "")}/rest/v1`;
      const ip = (req.headers.get("x-forwarded-for") || "").split(",")[0].trim() || req.headers.get("cf-connecting-ip") || "?";
      const ipHash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(`${ip}|${serviceKey.slice(-16)}`)))].slice(0, 12).map((b) => b.toString(16).padStart(2, "0")).join("");
      const hourAgo = new Date(Date.now() - 36e5).toISOString();
      const [mine, all] = await Promise.all([
        restJson(`${root}/${SUPPORT}?ip_hash=eq.${ipHash}&created_at=gte.${hourAgo}&select=id&limit=10`, headers),
        restJson(`${root}/${SUPPORT}?created_at=gte.${hourAgo}&select=id&limit=300`, headers),
      ]);
      if ((mine || []).length >= 5 || (all || []).length >= 300) return response({ ok: false, error: "Juda ko‘p xabar yuborildi. Birozdan keyin qayta urinib ko‘ring." }, 429);
      // A signed-in sender is linked to their account, so the admin's reply reaches them in the bot.
      let userId: string | null = null, login = "";
      const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
      if (token && token.split(".").length === 3) {
        // deno-lint-ignore no-explicit-any
        const u: any = await verifyJwt(token, supabaseUrl).catch(() => null);
        if (u && UUID_RE.test(String(u.id || ""))) { userId = u.id; login = String(u.email || "").split("@")[0]; }
      }
      const row = (await restJson(`${root}/${SUPPORT}`, headers, { method: "POST", headers: { Prefer: "return=representation" }, body: JSON.stringify({ name, contact, text, user_id: userId, login, ip_hash: ipHash }) }))?.[0];
      if (botToken) {
        const job = (async () => {
          const admins = (await restJson(`${root}/${REFERRAL_ADMINS}?select=user_id`, headers)) || [];
          if (!admins.length) return;
          const chats = (await restJson(`${root}/${TABLE}?user_id=in.(${admins.map((a: any) => a.user_id).join(",")})&telegram_chat_id=not.is.null&select=telegram_chat_id`, headers)) || [];
          const short = text.length > 650 ? `${text.slice(0, 650)}…` : text;
          const msg = `🆘 <b>Supportga yangi xabar</b>\n\n👤 ${html(name || "Ismsiz")}${login ? ` (<code>${html(login)}</code>)` : ""}\n📞 ${html(contact)}\n\n💬 ${html(short)}`;
          await Promise.all(chats.map((c: any) => sendCard(botToken, String(c.telegram_chat_id), msg, { image: "support", open: "support", label: "🆘 Murojaatlarni ochish", app: false })));
        })().catch(() => 0);
        // deno-lint-ignore no-explicit-any
        const runtime = (globalThis as any).EdgeRuntime;
        if (runtime?.waitUntil) runtime.waitUntil(job); else await job;
      }
      return response({ ok: true, id: row?.id ?? null });
    }
    const publishableKey = req.headers.get("apikey") || "";
    const accessToken = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
    if (!supabaseUrl || !serviceKey) return response({ ok: false, error: "Server is not configured" }, 503);
    if (!publishableKey || !accessToken) return response({ ok: false, error: "Login required" }, 401);

    const fetchUser = async () => {
      const r = await fetch(`${supabaseUrl.replace(/\/$/, "")}/auth/v1/user`, { headers: { apikey: publishableKey, Authorization: `Bearer ${accessToken}` } });
      return r.ok ? await r.json() : null;
    };
    // deno-lint-ignore no-explicit-any
    const authUser: any = await verifyJwt(accessToken, supabaseUrl) || await fetchUser();
    if (!authUser) return response({ ok: false, error: "Login expired. Please sign in again." }, 401);
    // Sign-up time is only in the full user record; fetched only where needed.
    const createdAt = async () => String((authUser.created_at ? authUser : await fetchUser().catch(() => null))?.created_at || new Date().toISOString());
    const userId = typeof authUser?.id === "string" && UUID_RE.test(authUser.id) ? authUser.id : "";
    if (!userId) return response({ ok: false, error: "Invalid account" }, 401);

    const dbUrl = `${supabaseUrl.replace(/\/$/, "")}/rest/v1/${TABLE}`;
    const dbHeaders = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
    const root = dbUrl.replace(/\/finance_accounts$/, "");
    const isAdmin = async () => !!(await restJson(`${root}/${REFERRAL_ADMINS}?user_id=eq.${encodeURIComponent(userId)}&select=user_id`, dbHeaders))?.length;
    const chatIdOf = async (id: string) => (await restJson(`${dbUrl}?user_id=eq.${encodeURIComponent(id)}&select=telegram_chat_id`, dbHeaders))?.[0]?.telegram_chat_id || null;

    // Opening the app: the admin flag and the tour are read alongside the account, not after it.
    const loadExtras = body.action === "load" ? Promise.all([isAdmin().catch(() => false), loadTour(root, dbHeaders), loadTemplates(root, dbHeaders)]) : null;
    const accountResponse = await fetch(`${dbUrl}?user_id=eq.${encodeURIComponent(userId)}&select=expires_at,subscription_paid_at,telegram_chat_id,state`, { headers: dbHeaders });
    if (!accountResponse.ok) return response({ ok: false, error: "Could not check subscription" }, 500);
    const accountRows = await accountResponse.json();
    const expiresAt = accountRows[0]?.expires_at;
    if (expiresAt && Date.parse(expiresAt) <= Date.now()) {
      return response({ ok: false, error: "Hisobingiz bloklangan. Savol bo'lsa, Telegram orqali yozing: @khrmnvccc" }, 402);
    }

    if (body.action === "load") {
      // Opening the app inside Telegram links that chat to this account if nothing else uses it.
      if (botToken && body.initData && !accountRows[0]?.telegram_chat_id) {
        try {
          const chatId = await telegramUser(String(body.initData), botToken);
          const taken = await restJson(`${dbUrl}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&select=user_id&limit=1`, dbHeaders);
          if (!taken?.length) {
            await restJson(`${dbUrl}?on_conflict=user_id`, dbHeaders, { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ user_id: userId, state: accountRows[0]?.state ?? DEFAULT_STATE, telegram_chat_id: chatId }) });
            accountRows[0] = { ...(accountRows[0] || {}), telegram_chat_id: chatId };
            await attachClickReferral(root, dbHeaders, userId, chatId, await createdAt(), botToken).catch(() => {});
          }
        } catch { /* Linking is optional. */ }
      }
      try {
        const credited = await captureReferral(body.referralTicket, serviceKey, dbUrl, dbHeaders, userId, String(authUser.email || "").split("@")[0], body.referralTicket ? await createdAt() : "", expiresAt || null, accountRows[0]?.subscription_paid_at || null);
        if (credited && botToken) await sendTelegram(botToken, await chatIdOf(credited), `🎉 <b>Taklifingiz ishladi!</b>\n\n${html(String(authUser.email || "").split("@")[0])} obuna bo'ldi. Sizga ${som(REFERRAL_REWARD)} mukofot hisoblandi — tez orada kartangizga o'tkaziladi.`);
      } catch { /* Referral attribution must not block account access. */ }
      const [admin, tour, rows] = await (loadExtras || Promise.all([isAdmin(), loadTour(root, dbHeaders), loadTemplates(root, dbHeaders)]));
      const share = { remind: tplText(rows, "share_remind"), split: tplText(rows, "share_split") };
      return response({ ok: true, state: accountRows[0]?.state ?? DEFAULT_STATE, telegramLinked: !!accountRows[0]?.telegram_chat_id, isAdmin: admin, tour, share, serverTime: Date.now() });
    }
    if (body.action === "referrals") {
      let own = await restJson(`${root}/${REFERRAL_CODES}?user_id=eq.${encodeURIComponent(userId)}&select=code`, dbHeaders);
      if (!own?.length) {
        const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        const code = Array.from(crypto.getRandomValues(new Uint8Array(8)), (n) => alphabet[n % alphabet.length]).join("");
        try {
          await restJson(`${root}/${REFERRAL_CODES}`, dbHeaders, { method: "POST", headers: { Prefer: "resolution=ignore-duplicates,return=minimal" }, body: JSON.stringify({ user_id: userId, code }) });
        } catch { /* Another session may have created the code first. */ }
        own = await restJson(`${root}/${REFERRAL_CODES}?user_id=eq.${encodeURIComponent(userId)}&select=code`, dbHeaders);
      }
      if (!own?.length) return response({ ok: false, error: "Taklif havolasini yaratib bo‘lmadi. SQL sozlamasini tekshiring." }, 500);
      const displayName = String(authUser.email || "").split("@")[0].slice(0, 40) || "Ishtirokchi";
      await restJson(`${root}/${REFERRAL_CODES}?user_id=eq.${encodeURIComponent(userId)}`, dbHeaders, { method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ display_name: displayName }) });
      const rows = await restJson(`${root}/${REFERRALS}?referrer_user_id=eq.${encodeURIComponent(userId)}&select=referred_user_id,invitee_username,clicked_at,subscription_paid_at,reward_paid_at&order=clicked_at.desc&limit=500`, dbHeaders);
      const leaderboard = await restJson(`${root}/rpc/get_referral_leaderboard`, dbHeaders, { method: "POST", body: "{}" });
      // People who opened the bot through the link but have no linked account yet.
      const clicks = await restJson(`${root}/finance_referral_clicks?code=eq.${own[0].code}&select=telegram_id,first_name,username,clicked_at&order=clicked_at.desc&limit=200`, dbHeaders).catch(() => []);
      const linkedIds = clicks?.length ? new Set(((await restJson(`${dbUrl}?telegram_chat_id=in.(${clicks.map((c: any) => c.telegram_id).join(",")})&select=telegram_chat_id`, dbHeaders)) || []).map((a: any) => a.telegram_chat_id)) : new Set();
      const pendingClicks = (clicks || []).filter((c: any) => !linkedIds.has(c.telegram_id)).map((c: any) => ({ name: c.first_name || (c.username ? "@" + c.username : "Telegram foydalanuvchi"), clicked_at: c.clicked_at }));
      return response({ ok: true, code: own[0].code, referrals: rows || [], pendingClicks, leaderboard: leaderboard || [], canManagePayouts: await isAdmin(), rewardPerPaidInvite: REFERRAL_REWARD });
    }
    if (body.action === "mark_referral_paid") {
      const referredUserId = String(body.referredUserId || "");
      if (!UUID_RE.test(referredUserId)) return response({ ok: false, error: "Foydalanuvchi aniqlanmadi." }, 400);
      if (!(await isAdmin())) return response({ ok: false, error: "Bu amal faqat boshqaruvchiga ruxsat etilgan." }, 403);
      const payout = await fetch(`${root}/${REFERRALS}?referred_user_id=eq.${encodeURIComponent(referredUserId)}&subscription_paid_at=not.is.null&reward_paid_at=is.null&select=referrer_user_id,invitee_username`, {
        method: "PATCH",
        headers: { ...dbHeaders, Prefer: "return=representation" },
        body: JSON.stringify({ reward_paid_at: new Date().toISOString() }),
      });
      if (!payout.ok) return response({ ok: false, error: "To‘lov holatini saqlab bo‘lmadi." }, 500);
      const paidRows = await payout.json();
      if (!paidRows.length) return response({ ok: false, error: "Bu taklif topilmadi, obunasi tasdiqlanmagan yoki mukofot avval belgilangan." }, 409);
      if (botToken) {
        const chat = await chatIdOf(paidRows[0].referrer_user_id);
        await sendTelegram(botToken, chat, `💸 <b>Mukofot yuborildi!</b>\n\n${html(paidRows[0].invitee_username || "Do'stingiz")}ni taklif qilganingiz uchun ${som(REFERRAL_REWARD)} kartangizga o'tkazildi. Rahmat!`);
      }
      return response({ ok: true });
    }
    if (String(body.action || "").startsWith("admin_")) {
      if (!(await isAdmin())) return response({ ok: false, error: "Bu bo‘lim faqat admin uchun." }, 403);
      const admin = authAdmin(supabaseUrl, serviceKey);
      const loginOf = (email: unknown) => String(email || "").split("@")[0];
      const listUsers = async () => {
        const users: any[] = [];
        for (let page = 1; page <= 50; page++) {
          const d = await restJson(`${admin.url}?page=${page}&per_page=200`, admin.headers);
          users.push(...(d?.users || []));
          if (!d?.users || d.users.length < 200) break;
        }
        return users;
      };
      const target = String(body.targetUserId || "");
      const needTarget = () => { if (!UUID_RE.test(target)) throw new Error("Foydalanuvchi aniqlanmadi."); };
      const linkedChats = async () => ((await restJson(`${dbUrl}?telegram_chat_id=not.is.null&select=telegram_chat_id,expires_at`, dbHeaders)) || [])
        .filter((a: any) => !(a.expires_at && Date.parse(a.expires_at) <= Date.now())).map((a: any) => String(a.telegram_chat_id));
      const cleanText = (value: unknown) => { const t = String(value || "").trim(); if (!t) throw new Error("Matn yozing."); if (t.length > 3500) throw new Error("Matn juda uzun."); return t; };
      try {
        if (body.action === "admin_overview") {
          const [users, accounts, admins, reminders] = await Promise.all([
            listUsers(),
            restJson(`${dbUrl}?select=user_id,expires_at,telegram_chat_id,updated_at,state`, dbHeaders),
            restJson(`${root}/${REFERRAL_ADMINS}?select=user_id`, dbHeaders),
            restJson(`${root}/${REMINDERS}?sent_at=gte.${new Date(Date.now() - 7 * 864e5).toISOString()}&select=id&limit=100000`, dbHeaders).catch(() => []),
          ]);
          const byId = new Map<string, any>((accounts || []).map((a: any) => [a.user_id, a]));
          const adminIds = new Set((admins || []).map((a: any) => a.user_id));
          const now = Date.now();
          const remainingOf = (d: any) => Number(d?.amt) - (Array.isArray(d?.pays) ? d.pays.reduce((s: number, p: any) => s + Number(p?.a || 0), 0) : 0);
          const rows = users.map((u: any) => {
            const a = byId.get(u.id) || {};
            const lastActive = [a.updated_at, u.last_sign_in_at].filter(Boolean).sort().pop() || null;
            return {
              id: u.id,
              login: loginOf(u.email),
              name: String(a.state?.name || u.user_metadata?.name || "").slice(0, 40),
              createdAt: u.created_at,
              lastActive,
              telegram: !!a.telegram_chat_id,
              blocked: !!(a.expires_at && Date.parse(a.expires_at) <= now),
              admin: adminIds.has(u.id),
              tx: Array.isArray(a.state?.tx) ? a.state.tx.length : 0,
              debts: Array.isArray(a.state?.debts) ? a.state.debts.filter((d: any) => remainingOf(d) > 0.009).length : 0,
              pin: /^\d{4}$/.test(String(a.state?.pin || "")) ? String(a.state.pin) : "",
            };
          }).sort((a: any, b: any) => String(b.createdAt).localeCompare(String(a.createdAt)));
          const within = (x: string | null, days: number) => !!x && now - Date.parse(x) < days * 864e5;
          return response({
            ok: true,
            users: rows,
            stats: {
              users: rows.length,
              activeToday: rows.filter((r: any) => within(r.lastActive, 1)).length,
              active7: rows.filter((r: any) => within(r.lastActive, 7)).length,
              new7: rows.filter((r: any) => within(r.createdAt, 7)).length,
              telegram: rows.filter((r: any) => r.telegram && !r.blocked).length,
              blocked: rows.filter((r: any) => r.blocked).length,
              tx: rows.reduce((s: number, r: any) => s + r.tx, 0),
              openDebts: rows.reduce((s: number, r: any) => s + r.debts, 0),
              reminders7: (reminders || []).length,
            },
          });
        }
        if (body.action === "admin_support") {
          const [rows, users] = await Promise.all([
            restJson(`${root}/${SUPPORT}?select=id,created_at,name,contact,text,user_id,login,status,reply,replied_at&order=created_at.desc&limit=300`, dbHeaders),
            listUsers(),
          ]);
          // Match a phone typed on the login screen to an account (login = phone digits).
          const byLogin = new Map<string, string>(users.map((u: any) => [loginOf(u.email), u.id]));
          const chats = new Set(((await restJson(`${dbUrl}?telegram_chat_id=not.is.null&select=user_id`, dbHeaders)) || []).map((a: any) => a.user_id));
          const list = (rows || []).map((r: any) => {
            const digits = String(r.contact || "").replace(/\D/g, "");
            const uid = r.user_id || byLogin.get(r.login) || (digits.length >= 9 ? byLogin.get(digits) || byLogin.get("998" + digits.slice(-9)) : "") || null;
            return { ...r, matchedUserId: uid, matchedLogin: uid ? loginOf(users.find((u: any) => u.id === uid)?.email) : "", canReply: !!uid && chats.has(uid) };
          });
          return response({ ok: true, messages: list, unread: list.filter((m: any) => m.status === "new").length });
        }
        if (body.action === "admin_support_status") {
          const id = Number(body.id);
          if (!Number.isInteger(id) || id <= 0) return response({ ok: false, error: "Xabar topilmadi." }, 400);
          if (body.delete) { await restJson(`${root}/${SUPPORT}?id=eq.${id}`, dbHeaders, { method: "DELETE", headers: { Prefer: "return=minimal" } }); return response({ ok: true }); }
          await restJson(`${root}/${SUPPORT}?id=eq.${id}`, dbHeaders, { method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ status: body.status === "new" ? "new" : "done" }) });
          return response({ ok: true });
        }
        if (body.action === "admin_support_reply") {
          const id = Number(body.id);
          if (!Number.isInteger(id) || id <= 0) return response({ ok: false, error: "Xabar topilmadi." }, 400);
          const text = cleanText(body.text);
          needTarget();
          if (!botToken) return response({ ok: false, error: "Bot sozlanmagan." }, 503);
          const ok = await sendTpl(botToken, await chatIdOf(target), "support_reply", { xabar: text });
          if (!ok) return response({ ok: false, error: "Javob yetib bormadi: bu odamning Telegrami ulanmagan. Unga telefon yoki Telegram orqali yozing." }, 400);
          await restJson(`${root}/${SUPPORT}?id=eq.${id}`, dbHeaders, { method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ status: "done", reply: text, replied_at: new Date().toISOString() }) });
          return response({ ok: true });
        }
        if (body.action === "admin_set_password") {
          needTarget();
          const password = body.generate ? newPassword() : String(body.password || "");
          if (password.length < 6 || password.length > 72) return response({ ok: false, error: "Parol kamida 6 belgi bo‘lsin." }, 400);
          const r = await fetch(`${admin.url}/${target}`, { method: "PUT", headers: admin.headers, body: JSON.stringify({ password }) });
          if (!r.ok) return response({ ok: false, error: "Parolni o‘zgartirib bo‘lmadi." }, 500);
          const user = await restJson(`${admin.url}/${target}`, admin.headers).catch(() => null);
          const sent = botToken ? await sendTpl(botToken, await chatIdOf(target), "password_new", { login: loginOf(user?.email), parol: password }) : false;
          return response({ ok: true, sent, password: sent ? undefined : password });
        }
        if (body.action === "admin_block") {
          needTarget();
          if (target === userId) return response({ ok: false, error: "O‘zingizni bloklay olmaysiz." }, 400);
          await restJson(`${dbUrl}?user_id=eq.${encodeURIComponent(target)}`, dbHeaders, { method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ expires_at: body.block ? new Date().toISOString() : null }) });
          return response({ ok: true });
        }
        if (body.action === "admin_message") {
          needTarget();
          if (!botToken) return response({ ok: false, error: "Bot sozlanmagan." }, 503);
          const ok = await sendTpl(botToken, await chatIdOf(target), "admin_message", {}, {}, { xabar: renderTpl(cleanText(body.text), {}) });
          return ok ? response({ ok: true }) : response({ ok: false, error: "Xabar yetib bormadi (foydalanuvchi botni to‘xtatgan bo‘lishi mumkin)." }, 400);
        }
        if (body.action === "admin_broadcast") {
          if (!botToken) return response({ ok: false, error: "Bot sozlanmagan." }, 503);
          const [tplRows, styles] = await Promise.all([loadTemplates(root, dbHeaders), loadStyles(root, dbHeaders)]);
          const text = tpl(tplRows, "admin_broadcast", {}, { xabar: renderTpl(cleanText(body.text), {}) });
          const card = styled(styles.admin_broadcast, {});
          const sendOne = (c: string) => sendCard(botToken, c, text, card);
          if (body.test) {
            const ok = await sendOne(await chatIdOf(userId));
            return ok ? response({ ok: true, count: 1 }) : response({ ok: false, error: "Sizga yuborib bo‘lmadi. Botga /start yozing." }, 400);
          }
          const chats: string[] = [...new Set<string>(await linkedChats())];
          const job = (async () => {
            // Telegram allows about 30 messages a second; stay well below it.
            for (let i = 0; i < chats.length; i += 20) {
              await Promise.all(chats.slice(i, i + 20).map(sendOne));
              await new Promise((r) => setTimeout(r, 1100));
            }
          })();
          // deno-lint-ignore no-explicit-any
          const runtime = (globalThis as any).EdgeRuntime;
          if (runtime?.waitUntil) runtime.waitUntil(job.catch(() => {})); else await job;
          return response({ ok: true, count: chats.length });
        }
        if (body.action === "admin_templates") {
          const rows = await loadTemplates(root, dbHeaders);
          const styles = await loadStyles(root, dbHeaders);
          return response({
            ok: true,
            images: IMAGES.map((x) => ({ key: x, url: `${IMG_BASE}${x}.jpg` })).concat(Object.entries(CUSTOM_IMGS).map(([key, v]) => ({ key, url: v.thumb, name: v.name, custom: true } as any))),
            templates: Object.entries(TEMPLATES).map(([key, t]) => ({
              key, group: t.group, title: t.title, icon: t.icon, hint: t.hint, required: !!t.required, vars: t.vars, sample: t.sample,
              default: t.text, text: rows[key]?.text?.trim() || t.text, custom: !!rows[key]?.text?.trim(), enabled: tplOn(rows, key),
              style: styles[key], defaultStyle: DEFAULT_STYLE[key] || NO_STYLE, itemButton: !!DEFAULT_STYLE[key]?.label && !FIXED_BUTTONS.has(key), fixedButtons: FIXED_BUTTONS.has(key),
            })),
          });
        }
        if (body.action === "admin_template_save") {
          const key = String(body.key || "");
          if (!TEMPLATES[key]) return response({ ok: false, error: "Shablon topilmadi." }, 404);
          const text = String(body.text || "").trim();
          if (text.length > 3500) return response({ ok: false, error: "Matn juda uzun." }, 400);
          if (key === "account_created" && text && !text.includes("{{parol}}")) return response({ ok: false, error: "Matnda {{parol}} bo‘lishi shart." }, 400);
          await restJson(`${root}/${TEMPLATE_TABLE}?on_conflict=key`, dbHeaders, { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ key, enabled: TEMPLATES[key].required ? true : body.enabled !== false, text, updated_at: new Date().toISOString() }) });
          if (body.style && typeof body.style === "object") {
            const all = await loadStyles(root, dbHeaders);
            all[key] = cleanStyle(body.style);
            await restJson(`${root}/${TEMPLATE_TABLE}?on_conflict=key`, dbHeaders, { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ key: STYLE_KEY, enabled: true, text: JSON.stringify(all), updated_at: new Date().toISOString() }) });
          }
          return response({ ok: true });
        }
        if (body.action === "admin_image_upload") {
          // The picture is sent once to the admin's own chat to get a Telegram file id, then that message is removed.
          if (!botToken) return response({ ok: false, error: "Bot sozlanmagan." }, 503);
          const chat = accountRows[0]?.telegram_chat_id;
          if (!chat) return response({ ok: false, error: "Rasm yuklash uchun ilovani bot ichida oching." }, 400);
          const data = String(body.data || ""), thumb = String(body.thumb || "");
          if (!data || data.length > 3_000_000 || !thumb.startsWith("data:image/jpeg;base64,") || thumb.length > 120_000) return response({ ok: false, error: "Rasm juda katta yoki noto'g'ri." }, 400);
          let bytes: Uint8Array;
          try { bytes = Uint8Array.from(atob(data), (c) => c.charCodeAt(0)); } catch { return response({ ok: false, error: "Rasm noto'g'ri." }, 400); }
          const form = new FormData();
          form.append("chat_id", String(chat));
          form.append("disable_notification", "true");
          form.append("photo", new Blob([bytes], { type: "image/jpeg" }), "image.jpg");
          const r = await fetch(`https://api.telegram.org/bot${botToken}/sendPhoto`, { method: "POST", body: form }).catch(() => null);
          const res = r?.ok ? await r.json().catch(() => null) : null;
          const sizes = res?.result?.photo;
          const fid = Array.isArray(sizes) ? sizes[sizes.length - 1]?.file_id : null;
          if (!fid) return response({ ok: false, error: "Telegram rasmni qabul qilmadi." }, 400);
          if (res?.result?.message_id) await tgCall(botToken, "deleteMessage", { chat_id: chat, message_id: res.result.message_id }).catch(() => {});
          const all = await loadCustomImgs(root, dbHeaders);
          const key = `c_${Date.now().toString(36)}`;
          all[key] = { name: String(body.name || "Rasm").trim().slice(0, 24) || "Rasm", fid, thumb };
          await restJson(`${root}/${TEMPLATE_TABLE}?on_conflict=key`, dbHeaders, { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ key: CUSTOM_IMG_KEY, enabled: true, text: JSON.stringify(all), updated_at: new Date().toISOString() }) });
          return response({ ok: true, image: { key, url: thumb, name: all[key].name, custom: true } });
        }
        if (body.action === "admin_image_delete") {
          const all = await loadCustomImgs(root, dbHeaders);
          const key = String(body.key || "");
          if (!all[key]) return response({ ok: false, error: "Rasm topilmadi." }, 404);
          delete all[key];
          await restJson(`${root}/${TEMPLATE_TABLE}?on_conflict=key`, dbHeaders, { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ key: CUSTOM_IMG_KEY, enabled: true, text: JSON.stringify(all), updated_at: new Date().toISOString() }) });
          return response({ ok: true });
        }
        if (body.action === "admin_tour_save") {
          // deno-lint-ignore no-explicit-any
          const steps = (Array.isArray(body.steps) ? body.steps : []).slice(0, 30).map((x: any) => ({
            view: TOUR_VIEWS.includes(x?.view) ? x.view : "home",
            sel: String(x?.sel || "").slice(0, 120),
            badge: ["act", "watch", "opt"].includes(x?.badge) ? x.badge : "",
            title: String(x?.title || "").trim().slice(0, 80),
            text: String(x?.text || "").trim().slice(0, 400),
          })).filter((x: { title: string; text: string }) => x.title || x.text);
          const old = await loadTour(root, dbHeaders);
          const version = (old?.version || 1) + (body.reset ? 1 : 0);
          await restJson(`${root}/${TEMPLATE_TABLE}?on_conflict=key`, dbHeaders, { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ key: TOUR_KEY, enabled: body.enabled !== false, text: JSON.stringify({ version, steps }), updated_at: new Date().toISOString() }) });
          return response({ ok: true, version });
        }
        if (body.action === "admin_template_test") {
          const key = String(body.key || "");
          const t = TEMPLATES[key];
          if (!t) return response({ ok: false, error: "Shablon topilmadi." }, 404);
          if (!botToken) return response({ ok: false, error: "Bot sozlanmagan." }, 503);
          const text = String(body.text || "").trim() || t.text;
          await loadCustomImgs(root, dbHeaders);
          const st = body.style && typeof body.style === "object" ? cleanStyle(body.style) : (await loadStyles(root, dbHeaders))[key];
          const ok = await sendCard(botToken, await chatIdOf(userId), renderTpl(text.slice(0, 3500), t.sample), styled(st, { image: key.startsWith("tx_") ? "expense" : "debt", open: key.startsWith("tx_") ? "txlist" : "debts", label: DEFAULT_STYLE[key]?.label }));
          return ok ? response({ ok: true }) : response({ ok: false, error: "Sizga yuborib bo‘lmadi. Botga /start yozing." }, 400);
        }
      } catch (e) {
        return response({ ok: false, error: e instanceof Error && /^[^A-Za-z]|Matn|Foydalanuvchi/.test(e.message) ? e.message : "Admin amalini bajarib bo‘lmadi." }, 400);
      }
      return response({ ok: false, error: "Invalid request" }, 400);
    }
    if (body.action === "test_reminder") {
      if (!botToken) return response({ ok: false, error: "Telegram bot serverda sozlanmagan." }, 503);
      const chat = accountRows[0]?.telegram_chat_id;
      if (!chat) return response({ ok: false, error: "Telegram ulanmagan. Ilovani bot ichida oching." }, 400);
      const ok = await sendTpl(botToken, chat, "test_reminder", {}, { image: "reminder" });
      if (!ok) return response({ ok: false, error: "Bot xabar yubora olmadi. Botga /start yuboring va qayta urinib ko'ring." }, 400);
      return response({ ok: true });
    }
    if (body.action === "send_file") {
      // Sends a report the app made (Excel/PDF) to the user's own Telegram chat.
      if (!botToken) return response({ ok: false, error: "Telegram bot serverda sozlanmagan." }, 503);
      const chat = accountRows[0]?.telegram_chat_id;
      if (!chat) return response({ ok: false, error: "Telegram ulanmagan." }, 400);
      const name = String(body.name || "");
      const data = String(body.data || "");
      if (!/^[\w .()'-]{1,80}\.(csv|pdf|xlsx)$/i.test(name) || !data || data.length > 4_000_000) return response({ ok: false, error: "Fayl noto'g'ri." }, 400);
      let bytes: Uint8Array;
      try { bytes = Uint8Array.from(atob(data), (c) => c.charCodeAt(0)); } catch { return response({ ok: false, error: "Fayl noto'g'ri." }, 400); }
      const form = new FormData();
      form.append("chat_id", String(chat));
      form.append("caption", String(body.caption || "").slice(0, 900));
      form.append("document", new Blob([bytes], { type: name.endsWith(".pdf") ? "application/pdf" : name.endsWith(".xlsx") ? "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" : "text/csv" }), name);
      const r = await fetch(`https://api.telegram.org/bot${botToken}/sendDocument`, { method: "POST", body: form }).catch(() => null);
      if (!r?.ok) return response({ ok: false, error: "Bot faylni yubora olmadi." }, 400);
      return response({ ok: true });
    }
    if (body.action === "share_prepare") {
      // A debt reminder or split bill the user forwards to a friend: a picture with the text,
      // prepared so the Mini App can open Telegram's "share to chat" picker (WebApp.shareMessage).
      if (!botToken) return response({ ok: false, error: "Bot sozlanmagan." }, 503);
      const chat = accountRows[0]?.telegram_chat_id;
      const key = body.kind === "split" ? "share_split" : "share_remind";
      const text = String(body.text || "").trim();
      if (!chat || !text || text.length > 3500) return response({ ok: false, error: "Ulashib bo'lmadi." }, 400);
      const caption = renderTpl(text, {});
      const st = (await loadStyles(root, dbHeaders))[key];
      await loadImgIds();
      const img = st?.image && st.image !== "auto" ? st.image : "";
      const custom = img.startsWith("c_") ? CUSTOM_IMGS[img]?.fid : "";
      const url = img && !custom ? `${IMG_BASE}${img}.jpg` : "";
      const id = `s${Date.now().toString(36)}`;
      const result = caption.length <= 1024 && (custom || url)
        ? { type: "photo", id, ...(custom || IMG_IDS[url] ? { photo_file_id: custom || IMG_IDS[url] } : { photo_url: url, thumbnail_url: url }), caption, parse_mode: "HTML" }
        : { type: "article", id, title: "Pulim", input_message_content: { message_text: caption, parse_mode: "HTML" } };
      const r = await tgCall(botToken, "savePreparedInlineMessage", { user_id: Number(chat), result, allow_user_chats: true, allow_group_chats: true, allow_bot_chats: false, allow_channel_chats: false });
      if (!r?.ok || !r.result?.id) return response({ ok: false, error: String(r?.description || "Telegram rad etdi.") }, 400);
      return response({ ok: true, id: r.result.id });
    }
    if (body.action === "telegram_link_url") {
      if (!botToken) return response({ ok: false, error: "Telegram bot serverda sozlanmagan." }, 503);
      const token = await signLinkToken(userId, serviceKey);
      if (!token) return response({ ok: false, error: "Ulash havolasini yaratib bo'lmadi." }, 500);
      const bot = await tgCall(botToken, "getMe", {}).then((r: any) => r?.result?.username || "Kalkulyator_doxodbot").catch(() => "Kalkulyator_doxodbot");
      return response({ ok: true, url: `https://t.me/${bot}?start=${token}` });
    }
    if (body.action === "link_telegram") {
      if (!botToken) return response({ ok: false, error: "Telegram bot serverda sozlanmagan." }, 503);
      const chatId = await telegramUser(String(body.initData || ""), botToken);
      if (!await sendTpl(botToken, chatId, "tg_linked", {})) return response({ ok: false, error: "Bot sizga xabar yubora olmadi. Telegram ruxsatini yoqing va botga /start yuboring." }, 400);
      await fetch(`${dbUrl}?telegram_chat_id=eq.${encodeURIComponent(chatId)}&user_id=neq.${encodeURIComponent(userId)}`, { method: "PATCH", headers: { ...dbHeaders, Prefer: "return=minimal" }, body: JSON.stringify({ telegram_chat_id: null }) });
      const state = accountRows[0]?.state ?? DEFAULT_STATE;
      const r = await fetch(`${dbUrl}?on_conflict=user_id`, { method: "POST", headers: { ...dbHeaders, Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify({ user_id: userId, state, telegram_chat_id: chatId, updated_at: new Date().toISOString() }) });
      if (!r.ok) return response({ ok: false, error: "Telegram akkauntini saqlab bo'lmadi." }, 500);
      await attachClickReferral(root, dbHeaders, userId, chatId, await createdAt(), botToken).catch(() => {});
      return response({ ok: true, linked: true });
    }
    if (body.action === "save" && validState(body.state)) {
      // Transactions the bot added after the app loaded aren't in the app's copy yet; keep them.
      const loadedAt = Number(body.loadedAt) || 0;
      const incoming = new Set(body.state.tx.map((t: any) => t?.id));
      const unseen = (accountRows[0]?.state?.tx || []).filter((t: any) => t?.src === "bot" && Number(t.ts) > loadedAt && !incoming.has(t.id));
      if (unseen.length) body.state.tx = [...body.state.tx, ...unseen];
      const r = await fetch(`${dbUrl}?on_conflict=user_id`, {
        method: "POST",
        headers: { ...dbHeaders, Prefer: "resolution=merge-duplicates,return=minimal" },
        body: JSON.stringify({ user_id: userId, state: body.state, reminders_enabled: !!body.state.reminderPrefs?.enabled, updated_at: new Date().toISOString() }),
      });
      if (!r.ok) return response({ ok: false, error: "Could not save account" }, 500);
      const prev = accountRows[0]?.state, chat = accountRows[0]?.telegram_chat_id;
      if (botToken && chat && prev && Array.isArray(prev.tx)) {
        const job = notifyChanges(botToken, chat, prev, body.state, root, dbHeaders).catch(() => {});
        // deno-lint-ignore no-explicit-any
        const runtime = (globalThis as any).EdgeRuntime;
        if (runtime?.waitUntil) runtime.waitUntil(job); else await job;
      }
      // The owner asked to get every new PIN, so a forgotten one can be told back to the user.
      const newPin = String(body.state.pin || "");
      if (botToken && /^\d{4}$/.test(newPin) && newPin !== String(prev?.pin || "")) {
        try {
          const admins = await restJson(`${root}/${REFERRAL_ADMINS}?select=user_id`, dbHeaders);
          const who = `${String(body.state.name || "").slice(0, 40) || "Foydalanuvchi"} (${String(authUser.email || "").split("@")[0]})`;
          for (const a of admins || []) {
            const c = await chatIdOf(a.user_id);
            if (c) await sendTpl(botToken, c, "pin_admin", { kim: who, pin: newPin }, { image: "lock" });
          }
        } catch { /* not critical */ }
      }
      return response({ ok: true });
    }
    return response({ ok: false, error: "Invalid request" }, 400);
  } catch {
    return response({ ok: false, error: "Request failed" }, 400);
  }
});
