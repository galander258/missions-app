import { firebaseConfig } from './firebase-config.js';

const DEMO = !firebaseConfig?.apiKey || firebaseConfig.apiKey.startsWith('PASTE') || new URLSearchParams(location.search).has('demo');
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const now = () => Date.now();
const HOUR = 3600e3, DAY = 24 * HOUR;

/* ════════════════════════  GAME RULES  ════════════════════════ */
const RANKS = [
  [0, 'Fresh Out'], [100, 'Errand Runner'], [250, 'Street Runner'], [500, 'Wheelman'],
  [900, 'Hustler'], [1400, 'Fixer'], [2000, 'Enforcer'], [3000, 'Lieutenant'],
  [4500, 'Kingpin'], [7000, 'Legend of the Coast'],
];
const rankFor = (pts) => {
  let i = 0; while (i + 1 < RANKS.length && pts >= RANKS[i + 1][0]) i++;
  const [floor, name] = RANKS[i]; const next = RANKS[i + 1];
  return { level: i + 1, name, floor, next: next?.[0] ?? null, nextName: next?.[1] ?? null,
    progress: next ? (pts - floor) / (next[0] - floor) : 1 };
};
const TEMPLATES = [
  ['📦', 'Pick up the parcel', 50], ['🛒', 'Grocery run', 80], ['🗑️', 'Take out the trash', 20],
  ['🍽️', 'Do the dishes', 40], ['💐', 'Bring me flowers', 120], ['🍕', 'Get dinner', 60],
  ['🧺', 'Laundry duty', 60], ['🔧', 'Fix the thing', 150], ['📞', 'Make that call', 40], ['🚗', 'Wash the car', 100],
];
const REWARDS = ['💆 Massage', '🍝 Dinner of your choice', '🍺 Cold beer', '😴 Lie-in tomorrow', '🎮 Game night, no questions', '📺 You pick the movie', '💋 A kiss', '🍰 Dessert'];
const POINT_PRESETS = [20, 50, 100, 200, 500];
const MAX_CUSTOM = 40;
const EMOJI_RE = /^((?:\p{Extended_Pictographic}|\p{Regional_Indicator})(?:\uFE0F|\u200D(?:\p{Extended_Pictographic})|\p{Emoji_Modifier}|\p{Regional_Indicator})*)\s*/u;
const splitEmoji = (str) => { const m = String(str || '').trim().match(EMOJI_RE); return m ? [m[1], str.trim().slice(m[0].length)] : ['', String(str || '').trim()]; };
/* Quick picks / rewards = your own (newest first) + built-in ones unless you hid them. */
const myPicks = () => [...(S.profile?.quickPicks || []).map((q) => [q.e || '⭐', q.t, q.p, true]),
  ...(S.profile?.hideDefaults ? [] : TEMPLATES.map((x) => [...x, false]))];
const myRewards = () => [...(S.profile?.rewards || []).map((r) => [r, true]), ...(S.profile?.hideDefaults ? [] : REWARDS.map((r) => [r, false]))];

/* ════════════════════════  END-TO-END ENCRYPTION  ════════════════════════
   Every crew has its own random 256-bit key. It only exists on members' phones and travels in the
   #fragment of the invite link (browsers never send that part of a link to any server).
   Mission texts, briefings, places, rewards, notes, shop items and the crew name are AES-GCM encrypted
   on the phone before they're saved, so the database (and whoever runs it) only sees gibberish.
   What stays readable for the app to work: who/when/points/status, display names and portraits. */
const SECRET = { missions: ['title', 'details', 'location', 'reward', 'note'], shop: ['title'], purchases: ['title'] };
const CRYPTO_OK = !!globalThis.crypto?.subtle;
const ENC = 'e1.';
const te = new TextEncoder(), td = new TextDecoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const validKey = (raw) => { try { return /^[\w-]{43}$/.test(raw) && unb64u(raw).length === 32; } catch { return false; } };
const kidOf = async (raw) => b64u(await crypto.subtle.digest('SHA-256', unb64u(raw))).slice(0, 12);
const DEMO_USER = localStorage.getItem('demo-user') || 'alex';
// Demo: both people share one browser, so they share keys too, unless ?demo&devices simulates separate phones.
const SEP_DEVICES = DEMO && new URLSearchParams(location.search).has('devices');
const KEYS_LS = 'crewKeys-v1' + (SEP_DEVICES ? '-' + DEMO_USER : '');
const Keys = {
  LS: KEYS_LS, raw: JSON.parse(localStorage.getItem(KEYS_LS) || '{}'), ck: {}, kid: {},
  set(crewId, raw) {
    if (raw) this.raw[crewId] = raw; else delete this.raw[crewId];
    delete this.ck[crewId]; delete this.kid[crewId];
    localStorage.setItem(this.LS, JSON.stringify(this.raw));
  },
  key(crewId) {
    const r = this.raw[crewId]; if (!r || !CRYPTO_OK) return null;
    return (this.ck[crewId] ||= crypto.subtle.importKey('raw', unb64u(r), 'AES-GCM', false, ['encrypt', 'decrypt']));
  },
  id(crewId) { const r = this.raw[crewId]; return r && CRYPTO_OK ? (this.kid[crewId] ||= kidOf(r)) : null; },
};
const crewE2E = {}; // crewId -> key id the crew is encrypted with (from the crew doc)

/* Automatic key handover (like WhatsApp/Signal groups): every phone has its own key pair; the private half
   never leaves the phone. Each phone posts its public half to the crew ("lock"). Any member whose phone
   has the crew key encrypts the crew key for that public key, so new members and new phones get it
   without anyone doing anything. */
const EC = { name: 'ECDH', namedCurve: 'P-256' };
const idb = (() => {
  let p;
  const open = () => (p ||= new Promise((res, rej) => {
    const r = indexedDB.open('missions-keys', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  }));
  const tx = async (mode, fn) => { const db = await open(); return new Promise((res, rej) => {
    const t = db.transaction('kv', mode); const q = fn(t.objectStore('kv'));
    t.oncomplete = () => res(q.result); t.onerror = () => rej(t.error);
  }); };
  return { get: (k) => tx('readonly', (st) => st.get(k)), set: (k, v) => tx('readwrite', (st) => st.put(v, k)) };
})();
const deviceName = () => { const u = navigator.userAgent; return /iPhone/.test(u) ? 'iPhone' : /iPad/.test(u) ? 'iPad' : /Android/.test(u) ? 'Android' : /Mac/.test(u) ? 'Mac' : /Windows/.test(u) ? 'PC' : 'Browser'; };
let deviceP;
const device = () => (deviceP ||= (async () => {
  const slot = 'device' + (SEP_DEVICES ? '-' + DEMO_USER : '');
  let d = await idb.get(slot).catch(() => null);
  if (!d) {
    const kp = await crypto.subtle.generateKey(EC, false, ['deriveKey']); // private key can't even be exported
    d = { id: b64u(crypto.getRandomValues(new Uint8Array(9))), priv: kp.privateKey, pub: b64u(await crypto.subtle.exportKey('raw', kp.publicKey)) };
    await idb.set(slot, d).catch(() => {});
  }
  return d;
})());
async function wrapKey(pubB64, raw, crewId) {
  const pub = await crypto.subtle.importKey('raw', unb64u(pubB64), EC, false, []);
  const eph = await crypto.subtle.generateKey(EC, true, ['deriveKey']);
  const k = await crypto.subtle.deriveKey({ name: 'ECDH', public: pub }, eph.privateKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(crewId) }, k, unb64u(raw));
  return [b64u(await crypto.subtle.exportKey('raw', eph.publicKey)), b64u(iv), b64u(ct)].join('.');
}
async function unwrapKey(priv, wrapped, crewId) {
  const [e, iv, ct] = wrapped.split('.').map(unb64u);
  const epk = await crypto.subtle.importKey('raw', e, EC, false, []);
  const k = await crypto.subtle.deriveKey({ name: 'ECDH', public: epk }, priv, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  return b64u(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: te.encode(crewId) }, k, ct));
}
/* Encrypt new writes only when this device holds the crew's current key. */
const sealing = async (crewId) => !!crewE2E[crewId] && crewE2E[crewId] === await Keys.id(crewId);
async function sealStr(crewId, s) {
  if (!s || typeof s !== 'string' || s.startsWith(ENC)) return s;
  const k = await Keys.key(crewId); if (!k) return s;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(crewId) }, k, te.encode(s)));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return ENC + b64u(out);
}
const decCache = new Map();
async function openStr(crewId, s) {
  if (typeof s !== 'string' || !s.startsWith(ENC)) return s;
  const ck = crewId + '|' + s;
  if (decCache.has(ck)) return decCache.get(ck);
  try {
    const k = await Keys.key(crewId); if (!k) return null;
    const b = unb64u(s.slice(ENC.length));
    const out = td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12), additionalData: te.encode(crewId) }, k, b.slice(12)));
    decCache.set(ck, out); return out;
  } catch { return null; } // wrong / missing key
}
async function sealDoc(crewId, kind, d) {
  if (!(await sealing(crewId))) return d;
  const o = { ...d };
  for (const f of SECRET[kind]) if (f in o) o[f] = await sealStr(crewId, o[f]);
  return o;
}
async function openDoc(crewId, kind, d) {
  const o = { ...d };
  for (const f of SECRET[kind]) {
    if (typeof o[f] !== 'string' || !o[f].startsWith(ENC)) continue;
    const v = await openStr(crewId, o[f]);
    if (v === null) { o[f] = f === 'title' ? '🔒 Encrypted' : ''; o._locked = true; } else o[f] = v;
  }
  return o;
}
/* Snapshots are decrypted asynchronously: only deliver the newest one. */
const latest = (cb) => { let n = 0; return async (fn) => { const my = ++n; const v = await fn(); if (my === n) cb(v); }; };

/* Wraps a storage backend so everything secret is encrypted on the way in and decrypted on the way out. */
function secure(raw) {
  const me = () => S.me?.uid;
  const resealed = new Set();
  // Texts written before encryption was switched on (or by an older app version) get encrypted
  // by the first member who sees them and is allowed to edit them.
  async function reseal(crewId, kind, list) {
    if (!(await sealing(crewId))) return;
    for (const d of list) {
      const plain = SECRET[kind].filter((f) => typeof d[f] === 'string' && d[f] && !d[f].startsWith(ENC));
      if (!plain.length || resealed.has(crewId + d.id)) continue;
      if (kind === 'shop' && d.sellerUid !== me()) continue;
      if (kind === 'purchases' && ![d.sellerUid, d.buyerUid].includes(me())) continue;
      resealed.add(crewId + d.id);
      const p = {}; for (const f of plain) p[f] = await sealStr(crewId, d[f]);
      (kind === 'missions' ? raw.updateMission(crewId, d.id, p) : raw.updSub(crewId, kind, d.id, p)).catch(() => {});
    }
  }
  const openAll = (crewId, kind, list) => Promise.all(list.map((d) => openDoc(crewId, kind, d)));
  const live = (crewId, kind, cb) => { const run = latest(cb); return (list) => { reseal(crewId, kind, list); run(() => openAll(crewId, kind, list)); }; };
  return {
    ...raw,
    async createCrew(id, uid, name) {
      const data = { name };
      if (CRYPTO_OK) {
        Keys.set(id, b64u(crypto.getRandomValues(new Uint8Array(32))));
        data.e2e = crewE2E[id] = await Keys.id(id);
        data.name = await sealStr(id, name);
      }
      return raw.createCrew(id, uid, data);
    },
    async renameCrew(id, name) { return raw.updateCrew(id, { name: (await sealing(id)) ? await sealStr(id, name) : name }); },
    async enableE2E(id, name) {
      if (!CRYPTO_OK) throw new Error("This browser can't encrypt. Open the app via https.");
      if (crewE2E[id]) throw new Error('This crew is already encrypted.');
      const prev = Keys.raw[id];
      Keys.set(id, b64u(crypto.getRandomValues(new Uint8Array(32))));
      const kid = await Keys.id(id);
      try { await raw.updateCrew(id, { e2e: kid, name: await sealStr(id, name) }); crewE2E[id] = kid; }
      catch (e) { Keys.set(id, prev); throw e; }
      // One pass over the whole history so old missions get scrambled too.
      const [ms, ps] = await raw.allHistory(id);
      await Promise.all([reseal(id, 'missions', ms), reseal(id, 'purchases', ps)]);
    },
    watchCrew(id, cb) {
      const run = latest(cb);
      return raw.watchCrew(id, (c) => run(async () => {
        if (!c) return null;
        crewE2E[id] = c.e2e || null;
        const name = await openStr(id, c.name);
        const locked = !!c.e2e && c.e2e !== await Keys.id(id);
        if (!locked && c.e2e && c.name && !c.name.startsWith(ENC) && !resealed.has(id)) {
          resealed.add(id); raw.updateCrew(id, { name: await sealStr(id, c.name) }).catch(() => {});
        }
        return { ...c, name, locked };
      }));
    },
    watchMissions: (id, since, cb) => raw.watchMissions(id, since, live(id, 'missions', cb)),
    watchShop: (id, cb) => raw.watchShop(id, live(id, 'shop', cb)),
    watchPurchases: (id, since, cb) => raw.watchPurchases(id, since, live(id, 'purchases', cb)),
    olderMissions: async (id, before, n) => { const l = await raw.olderMissions(id, before, n); reseal(id, 'missions', l); return openAll(id, 'missions', l); },
    addMission: async (id, m) => raw.addMission(id, await sealDoc(id, 'missions', m)),
    updateMission: async (id, mid, p) => raw.updateMission(id, mid, await sealDoc(id, 'missions', p)),
    addSub: async (id, sub, d) => raw.addSub(id, sub, await sealDoc(id, sub, d)),
    updSub: async (id, sub, sid, p) => raw.updSub(id, sub, sid, await sealDoc(id, sub, p)),
  };
}

/* ════════════════════════  STORAGE BACKENDS  ════════════════════════
   Data diet: the app never downloads a crew's whole history. It listens to
     • open missions, missions passed in the last WINDOW days, and rewards not yet delivered,
     • open purchases + recent ones, the (small) shop,
   and keeps running totals (RP, spent, streaks…) in the crew document. Older missions load on demand.
   Firestore also keeps a local cache on the phone, so reopening the app only fetches what changed,
   and portraits are downloaded once per change and kept on the device. */
const WINDOW = 45 * DAY;
const STAGE = { active: 0, review: 1, passed: 2 }, RSTAGE = { none: 0, earned: 1, claimed: 2, delivered: 3 };
const stageOf = (d) => (STAGE[d.status] || 0) * 10 + (RSTAGE[d.rewardState] || 0) + (d.state === 'delivered' ? 5 : 0);
const byNew = (a, b) => (b.createdAt || 0) - (a.createdAt || 0);
/* One live list made from several small queries (a doc can briefly sit in two: keep its latest stage). */
function mergeById(parts) {
  const m = new Map();
  for (const p of parts) for (const d of p) { const o = m.get(d.id); if (!o || stageOf(d) >= stageOf(o)) m.set(d.id, d); }
  return [...m.values()].sort(byNew);
}
const inMissionWindow = (m, since) => ['active', 'review'].includes(m.status) || m.passedAt >= since || ['earned', 'claimed'].includes(m.rewardState);
const inBuyWindow = (b, since) => b.state === 'bought' || b.createdAt >= since;

async function makeFirebase() {
  const V = '10.12.2';
  const [appM, authM, fs] = await Promise.all([
    import(`https://www.gstatic.com/firebasejs/${V}/firebase-app.js`),
    import(`https://www.gstatic.com/firebasejs/${V}/firebase-auth.js`),
    import(`https://www.gstatic.com/firebasejs/${V}/firebase-firestore.js`),
  ]);
  const app = appM.initializeApp(firebaseConfig);
  const auth = authM.getAuth(app);
  let db; // offline cache on the phone: reopening the app only downloads changes
  try { db = fs.initializeFirestore(app, { localCache: fs.persistentLocalCache({ tabManager: fs.persistentMultipleTabManager() }) }); }
  catch { db = fs.getFirestore(app); }
  const provider = new authM.GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  authM.getRedirectResult(auth).catch((e) => toast(e.message));
  const onErr = (e) => { console.error(e); toast('Sync error: ' + e.message); };
  const quiet = (e) => { if (e.code !== 'permission-denied') onErr(e); };
  const D = (...p) => fs.doc(db, ...p), C = (...p) => fs.collection(db, ...p);
  const list = (s) => s.docs.map((d) => ({ id: d.id, ...d.data() }));
  function merged(queries, cb) {
    const parts = queries.map(() => null);
    const unsubs = queries.map((q, i) => fs.onSnapshot(q, (s) => { parts[i] = list(s); if (parts.every(Boolean)) cb(mergeById(parts)); }, quiet));
    return () => unsubs.forEach((u) => u());
  }
  let pendingName = '';
  const getData = async (ref) => { const s = await fs.getDoc(ref); return s.exists() ? s.data() : null; };
  return {
    onUser(cb) {
      authM.onAuthStateChanged(auth, (u) => cb(u ? { uid: u.uid, name: u.displayName || pendingName || (u.email || '').split('@')[0], photo: u.photoURL || '' } : null));
    },
    // Email + password: for people whose Google account (e.g. a work account) can't use Google sign-in here.
    async emailSignIn(email, pw) { await authM.signInWithEmailAndPassword(auth, email, pw); },
    async emailSignUp(email, pw, name) {
      pendingName = name;
      const { user } = await authM.createUserWithEmailAndPassword(auth, email, pw);
      await authM.updateProfile(user, { displayName: name }).catch(() => {});
    },
    resetPassword: (email) => authM.sendPasswordResetEmail(auth, email),
    async signIn() {
      try { await authM.signInWithPopup(auth, provider); }
      catch (e) {
        if (['auth/popup-blocked', 'auth/operation-not-supported-in-this-environment', 'auth/web-storage-unsupported'].includes(e.code)) await authM.signInWithRedirect(auth, provider);
        else if (e.code !== 'auth/popup-closed-by-user' && e.code !== 'auth/cancelled-popup-request') throw e;
      }
    },
    signOut: () => authM.signOut(auth),
    // users/{uid}: private (crews, quick picks). profiles/{uid}: public name + portrait version. portraits/{uid}: the picture.
    getProfile: (uid) => getData(D('users', uid)),
    saveProfile: (uid, d) => fs.setDoc(D('users', uid), d, { merge: true }),
    dropProfileFields: (uid, keys) => fs.updateDoc(D('users', uid), Object.fromEntries(keys.map((k) => [k, fs.deleteField()]))),
    getPublic: (uid) => getData(D('profiles', uid)),
    savePublic: (uid, d) => fs.setDoc(D('profiles', uid), d, { merge: true }),
    watchPublic: (uid, cb) => fs.onSnapshot(D('profiles', uid), (s) => cb(s.exists() ? s.data() : null), () => cb(null)),
    getPortrait: async (uid) => (await getData(D('portraits', uid)))?.img || '',
    savePortrait: (uid, img) => fs.setDoc(D('portraits', uid), { img }),
    newCrewId: () => fs.doc(C('crews')).id,
    createCrew: (id, uid, d) => fs.setDoc(D('crews', id), { ...d, members: [uid], createdBy: uid, createdAt: now(), stats: {}, statsV: 1 }),
    updateCrew: (id, p) => fs.updateDoc(D('crews', id), p),
    addAch: (id, uid, titles) => fs.updateDoc(D('crews', id), { ['ach.' + uid]: fs.arrayUnion(...titles) }),
    bump: (id, uid, deltas) => fs.updateDoc(D('crews', id), Object.fromEntries(Object.entries(deltas).map(([k, v]) => [`stats.${uid}.${k}`, fs.increment(v)]))),
    addCrewRef: (uid, id) => fs.setDoc(D('users', uid), { crewIds: fs.arrayUnion(id) }, { merge: true }),
    removeCrewRef: (uid, id) => fs.setDoc(D('users', uid), { crewIds: fs.arrayRemove(id) }, { merge: true }),
    leaveCrew: (uid, id) => fs.updateDoc(D('crews', id), { members: fs.arrayRemove(uid) }),
    async joinCrew(uid, code) {
      const c = await getData(D('crews', code)).catch(() => null); // only members can read a crew
      if ((c?.members || []).includes(uid)) return code;
      if (c && c.members.length >= MAX_CREW) throw new Error('That crew is full.');
      try { await fs.updateDoc(D('crews', code), { members: fs.arrayUnion(uid) }); }
      catch { throw new Error("That invite doesn't work: the crew is gone, full, or the code is wrong."); }
      return code;
    },
    watchCrew: (id, cb) => fs.onSnapshot(D('crews', id), (s) => {
      const d = s.data();
      cb(d && (d.members || []).includes(auth.currentUser?.uid) ? { id: s.id, ...d } : null);
    }, (e) => (e.code === 'permission-denied' ? cb(null) : onErr(e))),
    watchMissions(id, since, cb) {
      const c = C('crews', id, 'missions');
      return merged([
        fs.query(c, fs.where('status', 'in', ['active', 'review'])),
        fs.query(c, fs.where('passedAt', '>=', since)),
        fs.query(c, fs.where('rewardState', 'in', ['earned', 'claimed'])),
      ], cb);
    },
    watchLocks: (id, cb) => fs.onSnapshot(C('crews', id, 'locks'), (s) => cb(list(s)), quiet),
    putLock: (id, lid, d) => fs.setDoc(D('crews', id, 'locks', lid), d, { merge: true }),
    olderMissions: async (id, before, n) => list(await fs.getDocs(fs.query(C('crews', id, 'missions'), fs.where('passedAt', '<', before), fs.orderBy('passedAt', 'desc'), fs.limit(n)))),
    watchShop: (id, cb) => fs.onSnapshot(C('crews', id, 'shop'), (s) => cb(list(s).sort(byNew)), quiet),
    watchPurchases(id, since, cb) {
      const c = C('crews', id, 'purchases');
      return merged([fs.query(c, fs.where('state', '==', 'bought')), fs.query(c, fs.where('createdAt', '>=', since))], cb);
    },
    // One-off full read, only to compute the running totals once for crews made before they existed.
    allHistory: (id) => Promise.all(['missions', 'purchases'].map(async (k) => list(await fs.getDocs(C('crews', id, k))))),
    addSub: (id, sub, d) => fs.addDoc(C('crews', id, sub), d),
    updSub: (id, sub, sid, p) => fs.updateDoc(D('crews', id, sub, sid), p),
    delSub: (id, sub, sid) => fs.deleteDoc(D('crews', id, sub, sid)),
    claimBounty: (id, mid, uid) => fs.runTransaction(db, async (tx) => {
      const ref = D('crews', id, 'missions', mid);
      const snap = await tx.get(ref);
      if (!snap.exists() || snap.data().assigneeUid) throw new Error('Too slow, someone already claimed it. 🏃');
      tx.update(ref, { assigneeUid: uid, claimedAt: now() });
    }),
    // Pass a mission and update the crew's running totals in one go.
    approve: (id, mid, patch, apply) => fs.runTransaction(db, async (tx) => {
      const cref = D('crews', id), mref = D('crews', id, 'missions', mid);
      const [c, m] = await Promise.all([tx.get(cref), tx.get(mref)]);
      if (!m.exists() || m.data().status !== 'review') throw new Error('Already handled.');
      tx.update(mref, patch);
      tx.update(cref, apply(c.data().stats || {}, { id: mid, ...m.data(), ...patch }));
    }),
    addMission: (id, m) => fs.addDoc(C('crews', id, 'missions'), m),
    updateMission: (id, mid, p) => fs.updateDoc(D('crews', id, 'missions', mid), p),
    deleteMission: (id, mid) => fs.deleteDoc(D('crews', id, 'missions', mid)),
  };
}

function makeLocal() {
  const K = 'missions-demo-v4';
  const listeners = new Set();
  const seed = () => {
    const t = now();
    const ms = [
      { title: 'Pick up the parcel', details: 'DHL slip is on the fridge. Packstation by the bakery.', location: 'Packstation 112', points: 50, reward: '🍺 Cold beer', due: t + 26 * HOUR, giverUid: 'alex', assigneeUid: 'sam', status: 'active', createdAt: t - 2 * HOUR },
      { title: 'Book the restaurant', details: 'Saturday, 8pm, somewhere with candles.', points: 120, reward: '💋 A kiss', due: t + 3 * DAY, giverUid: 'alex', assigneeUid: 'sam', status: 'active', createdAt: t - 5 * HOUR },
      { title: 'Take out the trash', points: 20, reward: '', due: t - 3 * HOUR, giverUid: 'alex', assigneeUid: 'sam', status: 'active', createdAt: t - DAY },
      { title: 'Grocery run', details: 'Oat milk, avocados, the good chocolate.', points: 80, reward: '📺 You pick the movie', due: t - 2 * DAY, giverUid: 'alex', assigneeUid: 'sam', status: 'passed', doneAt: t - 2.5 * DAY, passedAt: t - 2.4 * DAY, awarded: 80, rewardState: 'earned', createdAt: t - 3 * DAY },
      { title: 'Fix the wobbly shelf', points: 150, reward: '💆 Massage', due: t - 6 * DAY, giverUid: 'alex', assigneeUid: 'sam', status: 'passed', doneAt: t - 6.5 * DAY, passedAt: t - 6.4 * DAY, awarded: 150, rewardState: 'delivered', createdAt: t - 8 * DAY },
      { title: 'Laundry duty', points: 60, reward: '', due: t - 10 * DAY, giverUid: 'alex', assigneeUid: 'sam', status: 'passed', doneAt: t - 9 * DAY, passedAt: t - 9 * DAY, awarded: 30, rewardState: 'none', createdAt: t - 12 * DAY },
      { title: 'Clean the gutters', points: 200, reward: '', due: t - 80 * DAY, giverUid: 'alex', assigneeUid: 'sam', status: 'passed', doneAt: t - 81 * DAY, passedAt: t - 80 * DAY, awarded: 200, rewardState: 'none', createdAt: t - 85 * DAY },
    ].map((m, i) => ({ id: 'seed' + i, ...m }));
    const sis = [
      { title: 'Call Grandma back', points: 40, reward: '🍰 Dessert', due: t + 20 * HOUR, giverUid: 'nora', assigneeUid: 'alex', status: 'active', createdAt: t - HOUR },
      { title: 'Plan Mum\'s birthday', details: 'Ideas by Sunday please!', points: 150, reward: '', due: t + 4 * DAY, giverUid: 'alex', assigneeUid: 'mila', status: 'active', createdAt: t - 3 * HOUR },
      { title: 'Book the cabin for August', details: 'Whoever grabs this: find a cabin for the 4 of us.', points: 200, reward: '', due: t + 6 * DAY, giverUid: 'nora', assigneeUid: null, status: 'active', createdAt: t - 30 * 60e3 },
    ].map((m, i) => ({ id: 'sis' + i, ...m }));
    // Seeded like a crew from before encryption & running totals existed (so upgrading gets exercised).
    return {
      users: { alex: { crewIds: ['demo', 'sisters'] }, sam: { crewIds: ['demo'] }, nora: { crewIds: ['sisters'] }, mila: { crewIds: ['sisters'] } },
      profiles: { alex: { name: 'Alex' }, sam: { name: 'Sam' }, nora: { name: 'Nora' }, mila: { name: 'Mila' } },
      portraits: {},
      crews: {
        demo: { name: 'Alex & Sam', members: ['alex', 'sam'], createdBy: 'alex' },
        sisters: { name: 'Sisters', members: ['alex', 'nora', 'mila'], createdBy: 'alex' },
      },
      missions: { demo: Object.fromEntries(ms.map((m) => [m.id, m])), sisters: Object.fromEntries(sis.map((m) => [m.id, m])) },
      shop: { demo: {
        s1: { id: 's1', title: '😴 Lie-in on Sunday', price: 150, sellerUid: 'alex', createdAt: t - DAY },
        s2: { id: 's2', title: '🍝 Dinner of your choice', price: 250, sellerUid: 'alex', createdAt: t - DAY },
        s3: { id: 's3', title: '💆 Foot massage', price: 200, sellerUid: 'sam', createdAt: t - DAY },
      } },
      purchases: { demo: {} }, locks: {},
    };
  };
  let db = JSON.parse(localStorage.getItem(K) || 'null') || seed();
  const clone = (x) => JSON.parse(JSON.stringify(x ?? null));
  const save = () => { localStorage.setItem(K, JSON.stringify(db)); listeners.forEach((f) => f()); };
  window.addEventListener('storage', (e) => { if (e.key === K) { db = JSON.parse(e.newValue); listeners.forEach((f) => f()); } });
  const watch = (fn) => { listeners.add(fn); fn(); return () => listeners.delete(fn); };
  const uid = localStorage.getItem('demo-user') || 'alex';
  const arrAdd = (a, v) => [...new Set([...(a || []), ...[].concat(v)])];
  const setPath = (obj, path, fnv) => { const ks = path.split('.'); let o = obj; ks.slice(0, -1).forEach((k) => (o = o[k] ||= {})); o[ks.at(-1)] = fnv(o[ks.at(-1)]); };
  const sub = (c, s) => Object.values(db[s]?.[c] || {}).map(clone);
  return {
    demo: true,
    onUser(cb) { cb({ uid, name: db.profiles[uid].name, photo: '' }); },
    signIn() {}, signOut() { toast('Demo mode: nothing to sign out of.'); },
    switchUser() { localStorage.setItem('demo-user', uid === 'alex' ? 'sam' : 'alex'); location.reload(); },
    reset() { Object.keys(localStorage).filter((k) => /^(seen-|activeCrew-|ach-|pt-|crewKeys)/.test(k) || k === K).forEach((k) => localStorage.removeItem(k)); location.reload(); },
    async getProfile(u) { return u === uid ? clone(db.users[u]) : null; },
    async saveProfile(u, d) { db.users[u] = { ...db.users[u], ...d }; save(); },
    async dropProfileFields(u, keys) { keys.forEach((k) => delete db.users[u][k]); save(); },
    async getPublic(u) { return clone(db.profiles[u]); },
    async savePublic(u, d) { db.profiles[u] = { ...db.profiles[u], ...d }; save(); },
    watchPublic(u, cb) { let last; return watch(() => { const j = JSON.stringify(db.profiles[u] ?? null); if (j !== last) { last = j; cb(JSON.parse(j)); } }); },
    async getPortrait(u) { return db.portraits[u]?.img || ''; },
    async savePortrait(u, img) { db.portraits[u] = { img }; save(); },
    newCrewId: () => 'c' + now().toString(36) + Math.random().toString(36).slice(2, 6),
    async createCrew(id, u, d) { db.crews[id] = { ...d, members: [u], createdBy: u, stats: {}, statsV: 1 }; db.missions[id] = {}; save(); },
    async updateCrew(id, p) { Object.entries(p).forEach(([k, v]) => setPath(db.crews[id], k, () => v)); save(); },
    async addAch(id, u, titles) { setPath(db.crews[id], 'ach.' + u, (a) => arrAdd(a, titles)); save(); },
    async bump(id, u, deltas) { Object.entries(deltas).forEach(([k, v]) => setPath(db.crews[id], `stats.${u}.${k}`, (x) => (x || 0) + v)); save(); },
    async joinCrew(u, code) {
      const c = db.crews[code]; if (!c) throw new Error("That invite doesn't work: the crew is gone, full, or the code is wrong.");
      if (!c.members.includes(u)) { if (c.members.length >= MAX_CREW) throw new Error('That crew is full.'); c.members.push(u); save(); }
      return code;
    },
    async addCrewRef(u, id) { db.users[u].crewIds = arrAdd(db.users[u].crewIds, id); save(); },
    async removeCrewRef(u, id) { db.users[u].crewIds = (db.users[u].crewIds || []).filter((x) => x !== id); save(); },
    async leaveCrew(u, id) { db.crews[id].members = db.crews[id].members.filter((x) => x !== u); save(); },
    watchCrew(id, cb) { return watch(() => { const c = db.crews[id]; cb(c && c.members.includes(uid) ? { id, ...clone(c) } : null); }); },
    watchMissions(id, since, cb) { return watch(() => cb(sub(id, 'missions').filter((m) => inMissionWindow(m, since)).sort(byNew))); },
    watchLocks(id, cb) { let last; return watch(() => { const j = JSON.stringify(db.locks?.[id] || {}); if (j !== last) { last = j; cb(Object.values(JSON.parse(j))); } }); },
    async putLock(id, lid, d) { db.locks ||= {}; db.locks[id] ||= {}; db.locks[id][lid] = { id: lid, ...db.locks[id][lid], ...d }; save(); },
    async olderMissions(id, before, n) { return sub(id, 'missions').filter((m) => m.passedAt < before).sort((a, b) => b.passedAt - a.passedAt).slice(0, n); },
    watchShop(id, cb) { return watch(() => cb(sub(id, 'shop').sort(byNew))); },
    watchPurchases(id, since, cb) { return watch(() => cb(sub(id, 'purchases').filter((b) => inBuyWindow(b, since)).sort(byNew))); },
    async allHistory(id) { return [sub(id, 'missions'), sub(id, 'purchases')]; },
    async addSub(c, s, d) { db[s] ||= {}; db[s][c] ||= {}; const id = s[0] + now().toString(36) + Math.random().toString(36).slice(2, 5); db[s][c][id] = { id, ...d }; save(); },
    async updSub(c, s, id, p) { Object.assign(db[s][c][id], p); save(); },
    async delSub(c, s, id) { delete db[s][c][id]; save(); },
    async claimBounty(c, id, u) { const m = db.missions[c][id]; if (m.assigneeUid) throw new Error('Too slow, someone already claimed it. 🏃'); m.assigneeUid = u; m.claimedAt = now(); save(); },
    async approve(c, id, patch, apply) {
      const m = db.missions[c][id]; if (m.status !== 'review') throw new Error('Already handled.');
      Object.assign(m, patch);
      Object.entries(apply(db.crews[c].stats || {}, clone(m))).forEach(([k, v]) => setPath(db.crews[c], k, () => v));
      save();
    },
    async addMission(c, m) { const id = 'm' + now().toString(36) + Math.random().toString(36).slice(2, 5); db.missions[c][id] = { id, ...m }; save(); },
    async updateMission(c, id, p) { Object.assign(db.missions[c][id], p); save(); },
    async deleteMission(c, id) { delete db.missions[c][id]; save(); },
  };
}

/* ════════════════════════  STATE  ════════════════════════ */
const MAX_CREW = 25;
const S = {
  me: null, profile: null, locksBy: {}, crews: {}, missionsBy: {}, shopBy: {}, buysBy: {}, olderBy: {}, sinceBy: {}, activeCrew: null, profiles: {},
  get shop() { return this.shopBy[this.activeCrew] || []; },
  get buys() { return this.buysBy[this.activeCrew] || []; },
  get crew() { return this.crews[this.activeCrew] || null; },
  get missions() { return this.missionsBy[this.activeCrew] || []; },
  open: new Set(), shopView: 'shop', logN: 10, allAch: false, hideCharHint: false, nm: null, onb: 0,
  tab: 'missions', view: null, calPref: localStorage.getItem('calPref') || 'none',
  hideCalHint: localStorage.getItem('hideCalHint') === '1',
};
let B; let crewSubs = {}; let profSubs = {};
const nameOf = (uid) => S.profiles[uid]?.name || 'Someone';
const others = () => (S.crew?.members || []).filter((u) => u !== S.me.uid);
/* Every crew has its own colour, so you always see at a glance which crew you're in. */
const CREW_COLORS = ['#ff3d8b', '#2de2e6', '#ffd23f', '#5cdb5c', '#a66bff', '#ffa53d', '#4d8dff', '#ff5e5e'];
const crewColor = (c) => CREW_COLORS[Number.isInteger(c?.color) ? c.color % CREW_COLORS.length
  : [...String(c?.id || '')].reduce((a, ch) => (a * 31 + ch.charCodeAt(0)) >>> 0, 7) % CREW_COLORS.length];
const crewName = (c) => c?.name || (c?.members || []).map(nameOf).join(' & ') || 'My crew';
const crewTodo = (id) => (S.missionsBy[id] || []).filter((m) =>
  (m.assigneeUid === S.me.uid && m.status === 'active') || (m.giverUid === S.me.uid && m.status === 'review') ||
  (m.giverUid === S.me.uid && m.rewardState === 'claimed')).length
  + (S.buysBy[id] || []).filter((b) => b.sellerUid === S.me.uid && b.state === 'bought').length;

/* Running totals per crew member, kept in the crew document (so we don't need the whole history). */
const ZERO = { rp: 0, n: 0, ontime: 0, gave: 0, spent: 0, bounties: 0, cur: 0, best: 0 };
const statsOf = (uid, c = S.crew) => ({ ...ZERO, ...(c?.stats?.[uid] || {}) });
const pointsOf = (uid) => statsOf(uid).rp;
const spentOf = (uid) => statsOf(uid).spent;
const balanceOf = (uid) => pointsOf(uid) - spentOf(uid);
/* The crew-doc update for passing mission m (used live on approve and for the one-time recount). */
function applyPass(stats, m) {
  const a = { ...ZERO, ...(stats[m.assigneeUid] || {}) };
  const onTime = !m.due || m.doneAt <= m.due;
  a.rp += m.awarded || 0; a.n++;
  if (onTime) { a.ontime++; a.cur++; a.best = Math.max(a.best, a.cur); } else a.cur = 0;
  if (m.claimedAt) a.bounties++;
  const out = { ['stats.' + m.assigneeUid]: a };
  if (m.giverUid && m.giverUid !== m.assigneeUid) out['stats.' + m.giverUid] = { ...ZERO, ...(stats[m.giverUid] || {}), gave: (stats[m.giverUid]?.gave || 0) + 1 };
  return out;
}
function computeStats(missions, purchases) {
  const st = {};
  missions.filter((m) => m.status === 'passed' && m.assigneeUid).sort((a, b) => (a.doneAt || 0) - (b.doneAt || 0))
    .forEach((m) => Object.entries(applyPass(st, m)).forEach(([k, v]) => (st[k.slice(6)] = v)));
  purchases.forEach((b) => { st[b.buyerUid] = { ...ZERO, ...(st[b.buyerUid] || {}) }; st[b.buyerUid].spent += b.price || 0; });
  return st;
}
async function recount(crewId) {
  const [ms, ps] = await B.allHistory(crewId);
  await B.updateCrew(crewId, { stats: computeStats(ms, ps), statsV: 1 });
}

/* Achievements: from ONE crew only, so nothing leaks between crews. Once earned they're kept in the crew doc. */
function achievementsOf(uid) {
  const ms = S.missions, mine = ms.filter((m) => m.assigneeUid === uid && m.status === 'passed');
  const st = statsOf(uid), kept = new Set(S.crew?.ach?.[uid] || []);
  const hour = (t) => new Date(t).getHours();
  const givers = new Set(mine.map((m) => m.giverUid));
  const board = (S.crew?.members || []).map((u) => pointsOf(u)).sort((a, b) => b - a);
  return [
    ['🎯', 'First Blood', 'Pass your first mission', st.n >= 1],
    ['🧹', 'Ten Down', 'Pass 10 missions', st.n >= 10],
    ['🏅', 'Half Century', 'Pass 50 missions', st.n >= 50],
    ['🔥', 'On a Roll', '5 on-time missions in a row', st.best >= 5],
    ['💎', 'Unstoppable', '10 on-time missions in a row', st.best >= 10],
    ['⚡', 'Speed Demon', 'Finish a mission within 1 hour', mine.some((m) => m.doneAt - (m.claimedAt || m.createdAt) <= HOUR)],
    ['🌅', 'Early Bird', 'Finish a mission before 7 am', mine.some((m) => hour(m.doneAt) >= 4 && hour(m.doneAt) < 7)],
    ['🌙', 'Night Owl', 'Finish a mission after 11 pm', mine.some((m) => hour(m.doneAt) >= 23 || hour(m.doneAt) < 4)],
    ['💰', 'Bounty Hunter', 'Claim and pass 3 bounties', st.bounties >= 3],
    ['🤝', 'Team Player', 'Pass missions for 2 different people', givers.size >= 2],
    ['🎁', 'Quest Giver', 'Give 10 missions that got passed', st.gave >= 10],
    ['🛍️', 'Big Spender', 'Spend 500 RP in the shop', st.spent >= 500],
    ['👑', 'Top Dog', 'Lead the crew with 500+ RP', st.rp >= 500 && st.rp === board[0] && board.length > 1],
  ].map(([e, t, d, cond]) => ({ e, t, d, cond, on: cond || kept.has(t) }));
}
const isOverdue = (m) => m.status === 'active' && m.due && m.due < now();
const fmtNum = (n) => n.toLocaleString('en-US');
const portraitOf = (uid) => S.profiles[uid]?.portrait || '';
const avatar = (uid, size = 56) => {
  const src = portraitOf(uid);
  return src ? `<img class="portrait" style="width:${size}px;height:${Math.round(size * 1.25)}px" src="${src}" alt="${esc(nameOf(uid))}">`
    : `<span class="portrait ph" style="width:${size}px;height:${Math.round(size * 1.25)}px">${esc(nameOf(uid)[0] || '?')}</span>`;
};

/* Public profiles (name + portrait version) are watched once per person; portraits are cached on the
   device and only downloaded again when they change. */
async function portraitFor(uid, pv) {
  if (!pv) return '';
  try { const c = JSON.parse(localStorage.getItem('pt-' + uid) || 'null'); if (c?.v === pv) return c.img; } catch { /* ignore */ }
  const img = await B.getPortrait(uid).catch(() => '');
  try { localStorage.setItem('pt-' + uid, JSON.stringify({ v: pv, img })); } catch { /* storage full: just don't cache */ }
  return img;
}
function watchProfile(uid) {
  if (profSubs[uid]) return;
  profSubs[uid] = B.watchPublic(uid, async (p) => {
    let legacy = '';
    if (!p) { // crew-mate still on an older app version
      const old = await B.getProfile(uid).catch(() => null);
      p = { name: old?.name || 'Player' }; legacy = old?.portrait || '';
    }
    S.profiles[uid] = { name: p.name || 'Player', pv: p.pv || 0, portrait: legacy || await portraitFor(uid, p.pv) };
    render();
  });
}

function relDue(due) {
  if (!due) return null;
  const d = due - now(); const a = Math.abs(d);
  const s = a < HOUR ? `${Math.max(1, Math.round(a / 60e3))}m` : a < DAY ? `${Math.floor(a / HOUR)}h ${Math.floor((a % HOUR) / 60e3)}m` : `${Math.floor(a / DAY)}d ${Math.floor((a % DAY) / HOUR)}h`;
  return d >= 0 ? `Due in ${s}` : `Overdue ${s}`;
}
const fmtDate = (t) => new Date(t).toLocaleString('en-US', { weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
const fmtDay = (t) => new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });

/* ════════════════════════  BOOT  ════════════════════════ */
/* Invite links look like  …?join=CREWID#k=SECRETKEY  (the part after # never reaches a server). */
const codeFrom = (s) => (/join=/.test(s) ? s.replace(/#.*/, '').replace(/.*join=/, '').replace(/[^\w-].*$/, '') : '');
const keyFrom = (s) => (String(s).match(/[#&]k=([\w-]{43})/) || [])[1] || '';
async function storeKey(crewId, raw, expectKid) {
  if (!crewId || !validKey(raw)) return false;
  if (expectKid && expectKid !== await kidOf(raw)) return false;
  Keys.set(crewId, raw); return true;
}

async function boot() {
  try { B = secure(DEMO ? makeLocal() : await makeFirebase()); }
  catch (e) { $('#app').innerHTML = `<div class="hero"><div class="sub">Couldn't load. Check your connection.</div><p class="muted small">${esc(e.message)}</p></div>`; return; }
  B.onUser(async (u) => {
    Object.keys(crewSubs).forEach(stopCrew);
    Object.values(profSubs).forEach((f) => f && f()); profSubs = {};
    S.me = u; S.crews = {}; S.missionsBy = {}; S.activeCrew = null; S.profiles = {};
    if (!u) return renderLogin();
    const p = (await B.getProfile(u.uid)) || {};
    let pub = await B.getPublic(u.uid).catch(() => null);
    if (!pub) { // first visit, or moving an older profile to public (name, picture) + private (crews, lists) parts
      pub = { name: p.name || (u.name || 'Player').split(' ')[0], pv: 0 };
      try {
        if (p.portrait) { await B.savePortrait(u.uid, p.portrait); pub.pv = now(); }
        await B.savePublic(u.uid, pub);
        if (p.portrait !== undefined || p.photo !== undefined) B.dropProfileFields(u.uid, ['portrait', 'photo']).catch(() => {});
      } catch (e) { console.warn('Profile move postponed (database rules not updated yet?)', e); }
    }
    S.profile = { ...p, name: pub.name };
    S.hideCharHint = localStorage.getItem('hideCharHint-' + u.uid) === '1';
    S.profiles[u.uid] = { name: pub.name, pv: pub.pv || 0, portrait: p.portrait || '' };
    watchProfile(u.uid);
    // Crews this person belongs to (older profiles stored a single crewId).
    const ids = [...new Set([...(p.crewIds || []), ...(p.crewId ? [p.crewId] : [])])];
    if (p.crewId && !(p.crewIds || []).includes(p.crewId)) await B.addCrewRef(u.uid, p.crewId).catch(() => {});
    S.activeCrew = localStorage.getItem('activeCrew-' + u.uid);
    const join = new URLSearchParams(location.search).get('join');
    const key = keyFrom(location.hash);
    if (join || key) history.replaceState(null, '', location.pathname + (B.demo && new URLSearchParams(location.search).has('demo') ? '?demo' + (SEP_DEVICES ? '&devices' : '') : ''));
    if (join) {
      if (key) await storeKey(join, key);
      if (!ids.includes(join)) {
        try { await B.joinCrew(u.uid, join); await B.addCrewRef(u.uid, join); ids.push(join); toast("You're in the crew. 🤝"); }
        catch (e) { toast(e.message); }
      } else if (key) toast('Crew unlocked on this device. 🔓');
      if (ids.includes(join)) S.activeCrew = join;
    }
    if (!ids.includes(S.activeCrew)) S.activeCrew = ids[0] || null;
    if (!ids.length) return renderCrewSetup();
    ids.forEach(watchCrewAll);
  });
}

function setActive(id) {
  if (id !== S.activeCrew) setTimeout(() => crewFlash(S.crews[id]), 0);
  S.activeCrew = id; S.view = null;
  localStorage.setItem('activeCrew-' + S.me.uid, id);
  render(); window.scrollTo(0, 0);
}

function watchCrewAll(crewId) {
  if (crewSubs[crewId]) return;
  const since = S.sinceBy[crewId] = now() - WINDOW;
  let firstMissions = true, counting = false;
  const unsubCrew = B.watchCrew(crewId, (crew) => {
    if (!crew) { // deleted, or I'm no longer a member
      stopCrew(crewId); delete S.crews[crewId]; delete S.missionsBy[crewId];
      if (S.activeCrew === crewId) S.activeCrew = Object.keys(S.crews)[0] || null;
      return S.activeCrew ? render() : renderCrewSetup();
    }
    S.crews[crewId] = crew;
    crew.members.forEach(watchProfile);
    // Crews from before running totals existed: count the history once.
    if (!crew.statsV && !counting) { counting = true; recount(crewId).catch((e) => console.warn(e)).finally(() => (counting = false)); }
    // Crews from before encryption: switch it on automatically (once per session; fails quietly with old rules).
    if (!crew.e2e && CRYPTO_OK && !autoE2E[crewId]) {
      autoE2E[crewId] = true;
      B.enableE2E(crewId, crew.name || crewName(crew)).then(() => restartCrew(crewId)).catch((e) => console.warn('encryption not switched on yet', e));
    }
    keyExchange(crewId);
    if (!S.activeCrew) S.activeCrew = crewId;
    render();
  });
  const unsubMissions = B.watchMissions(crewId, since, (ms) => {
    S.missionsBy[crewId] = ms; checkPassed(crewId, firstMissions); firstMissions = false; render();
  });
  const unsubShop = B.watchShop(crewId, (items) => { S.shopBy[crewId] = items; render(); });
  const unsubBuys = B.watchPurchases(crewId, since, (buys) => { S.buysBy[crewId] = buys; render(); });
  const unsubLocks = CRYPTO_OK ? B.watchLocks(crewId, (locks) => { S.locksBy[crewId] = locks; keyExchange(crewId); render(); }) : null;
  crewSubs[crewId] = [unsubCrew, unsubMissions, unsubShop, unsubBuys, unsubLocks];
}
function stopCrew(crewId) { (crewSubs[crewId] || []).forEach((f) => f && f()); delete crewSubs[crewId]; }
const autoE2E = {}, handing = {};
/* Post this phone's public key to the crew, pick up the crew key if someone left it for us,
   and hand the key to every member phone that doesn't have it yet. */
async function keyExchange(crewId) {
  const crew = S.crews[crewId], locks = S.locksBy[crewId];
  if (!crew || !locks || !CRYPTO_OK || !S.me) return;
  const dev = await device(), lid = S.me.uid + '_' + dev.id;
  const mine = locks.find((l) => l.id === lid);
  if (!mine) { if (!handing[crewId + lid]) { handing[crewId + lid] = true; B.putLock(crewId, lid, { uid: S.me.uid, pub: dev.pub, dev: deviceName(), createdAt: now() }).catch(() => (handing[crewId + lid] = false)); } return; }
  const kid = crew.e2e; if (!kid) return;
  const have = (await Keys.id(crewId)) === kid;
  if (!have) {
    if (mine.key && mine.kid === kid) {
      try {
        const raw = await unwrapKey(dev.priv, mine.key, crewId);
        if ((await kidOf(raw)) === kid) { Keys.set(crewId, raw); restartCrew(crewId); toast('🔐 Crew unlocked.'); }
      } catch (e) { console.warn('key handover failed', e); }
    }
    return;
  }
  for (const l of locks) {
    if (l.kid === kid || !crew.members.includes(l.uid) || handing[crewId + l.id + kid]) continue;
    handing[crewId + l.id + kid] = true;
    try { await B.putLock(crewId, l.id, { key: await wrapKey(l.pub, Keys.raw[crewId], crewId), kid, by: S.me.uid }); }
    catch { handing[crewId + l.id + kid] = false; }
  }
}
const restartCrew = (id) => { stopCrew(id); delete S.olderBy[id]; watchCrewAll(id); };

/* Show "MISSION PASSED" once for each newly approved mission of mine. */
function checkPassed(crewId, initial) {
  const key = 'seen-' + S.me.uid + '-' + crewId;
  const stored = localStorage.getItem(key);
  const seen = new Set(JSON.parse(stored || '[]'));
  const all = S.missionsBy[crewId] || [];
  const mine = all.filter((m) => m.assigneeUid === S.me.uid && (m.status === 'passed' || m.note));
  const fresh = mine.filter((m) => !seen.has(m.id + m.status + (m.note || '')));
  mine.forEach((m) => seen.add(m.id + m.status + (m.note || '')));
  localStorage.setItem(key, JSON.stringify([...seen]));
  if (initial && stored === null) return; // first load of this crew on this device: don't replay history
  const passed = fresh.filter((m) => m.status === 'passed');
  const sentBack = fresh.filter((m) => m.status === 'active' && m.note);
  if (passed.length) showPassed(passed, crewId);
  else if (sentBack.length) showFailed(sentBack[0]);
}

/* ════════════════════════  RENDERING  ════════════════════════ */
const GOOGLE_SVG = '<svg width="20" height="20" viewBox="0 0 48 48"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/><path fill="#FF3D00" d="m6.3 14.7 6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/></svg>';
const memberRow = (u, size = 32) => `<div class="row"><div style="display:flex;gap:12px;align-items:center">${avatar(u, size)}<div class="t">${esc(nameOf(u))}${u === S.me.uid ? ' (you)' : ''}</div></div></div>`;

function renderLogin() {
  $('#app').className = '';
  $('#app').innerHTML = `
    <div class="hero">
      <div class="title"><span class="grad-text">Missions</span></div>
      <div class="sub">Someone will appreciate this.</div>
      <button class="btn google-btn" data-a="signin">${GOOGLE_SVG} Sign in with Google</button>
      <div class="or"><span>or with email</span></div>
      <form id="emailForm" class="email-form" autocomplete="on">
        <input class="input" id="lg-name" placeholder="Your first name" autocomplete="given-name" maxlength="40" hidden>
        <input class="input" id="lg-email" type="email" placeholder="Email" autocomplete="email" inputmode="email" required>
        <input class="input" id="lg-pw" type="password" placeholder="Password (6+ characters)" autocomplete="current-password" minlength="6" required>
        <button class="btn primary block" id="lg-go" type="submit">Sign in</button>
        <div class="email-links">
          <button type="button" class="linkbtn" data-a="emailMode" id="lg-mode">New here? Create an account</button>
          <button type="button" class="linkbtn" data-a="resetPw">Forgot password?</button>
        </div>
      </form>
      <p class="muted small" style="margin-top:28px">Hand out everyday missions. Earn respect. Collect rewards.</p>
    </div>`;
}

const AUTH_MSG = {
  'auth/invalid-credential': 'Email or password is wrong. New here? Tap "Create an account".',
  'auth/wrong-password': 'Wrong password. Tap "Forgot password?" to set a new one.',
  'auth/user-not-found': 'No account with that email yet. Tap "Create an account".',
  'auth/email-already-in-use': 'There is already an account with that email. Sign in instead.',
  'auth/weak-password': 'Pick a password with at least 6 characters.',
  'auth/invalid-email': "That email address doesn't look right.",
  'auth/too-many-requests': 'Too many tries. Wait a minute, then try again.',
  'auth/operation-not-allowed': 'Email sign-in is not switched on yet (Firebase console → Authentication → Sign-in method → Email/Password).',
  'auth/network-request-failed': 'No connection. Check your internet and try again.',
};
const authMsg = (e) => AUTH_MSG[e?.code] || e?.message || 'Something went wrong.';
let signUpMode = false;
async function submitEmail(ev) {
  ev.preventDefault();
  const email = $('#lg-email').value.trim(), pw = $('#lg-pw').value, name = $('#lg-name').value.trim();
  if (signUpMode && !name) { toast('What should your crew call you?'); $('#lg-name').focus(); return; }
  const btn = $('#lg-go'); btn.disabled = true; btn.textContent = '…';
  try { signUpMode ? await B.emailSignUp(email, pw, name) : await B.emailSignIn(email, pw); }
  catch (e) { toast(authMsg(e)); btn.disabled = false; btn.textContent = signUpMode ? 'Create account' : 'Sign in'; }
}

/* First visit (no crews yet): a short 3-step intro. Later (e.g. after leaving your last crew) straight to step 3. */
function renderCrewSetup() {
  $('#app').className = '';
  const step = (S.onb ||= localStorage.getItem('onb-' + S.me.uid) ? 3 : 1);
  const dots = `<div class="steps">${[1, 2, 3].map((i) => `<span class="${i === step ? 'on' : ''}"></span>`).join('')}</div>`;
  let body;
  if (step === 1) {
    body = `<div class="card onb">
      <h2 class="section" style="margin-top:0">Welcome, ${esc(S.profile.name)}!</h2>
      <div class="onb-list">
        <div><span>🎯</span><div><b>Hand out missions</b><p>Everyday jobs with points, a deadline and maybe a reward.</p></div></div>
        <div><span>⭐</span><div><b>Earn respect</b><p>Finished missions earn RP. Climb 10 ranks and unlock achievements.</p></div></div>
        <div><span>🛍️</span><div><b>Spend it</b><p>Swap RP for favours in your crew's shop.</p></div></div>
      </div>
      <button class="btn primary block big" data-a="onb" data-v="2">Let's go</button></div>`;
  } else if (step === 2) {
    const has = !!portraitOf(S.me.uid);
    body = `<div class="card onb" style="text-align:center">
      <h2 class="section" style="margin-top:0;justify-content:center">Create your character</h2>
      <p class="muted">Pick a selfie and your phone paints you into the sunset. Your character shows up on every mission you give.</p>
      <div style="margin:18px 0">${avatar(S.me.uid, 110)}</div>
      <label class="btn ${has ? 'ghost' : 'primary'} block big" for="photoIn">📸 ${has ? 'Try another photo' : 'Choose a selfie'}</label>
      <input type="file" id="photoIn" accept="image/*" hidden>
      <button class="btn ${has ? 'primary' : 'ghost'} block" style="margin-top:8px" data-a="onb" data-v="3">${has ? 'Next' : 'Skip for now'}</button></div>`;
  } else {
    body = `<div class="card">
      <h2 class="section" style="margin-top:0">Start your crew</h2>
      <p class="muted">A crew is a private group: your partner, your sisters, your friends. Only members see its missions. You can make as many crews as you like.</p>
      <input class="input" id="crewName" placeholder="Crew name, e.g. Sisters" maxlength="40">
      <div style="height:10px"></div>
      <button class="btn primary block big" data-a="createCrew">Create crew</button></div>
    <div class="card">
      <h2 class="section" style="margin-top:0">Got an invite?</h2>
      <p class="muted">Just open the invite link. Or paste it here:</p>
      <div style="display:flex;gap:8px"><input class="input" id="joinCode" placeholder="Invite link or code" autocapitalize="off" autocomplete="off"><button class="btn" data-a="joinCrew">Join</button></div></div>
    <button class="btn ghost block" data-a="signout">Sign out</button>`;
  }
  $('#app').innerHTML = `<div class="hud"><div class="brand"><span class="grad-text">Missions</span></div></div>${dots}${body}`;
}

const achSaving = {};
function checkAchievements() {
  if (!S.crew || S.crew.locked || !S.crew.statsV || !S.missionsBy[S.activeCrew]) return;
  const key = 'ach-' + S.me.uid + '-' + S.activeCrew;
  const stored = localStorage.getItem(key);
  const list = achievementsOf(S.me.uid);
  const on = list.filter((a) => a.on).map((a) => a.t);
  const kept = new Set(S.crew.ach?.[S.me.uid] || []);
  const toKeep = list.filter((a) => a.cond && !kept.has(a.t)).map((a) => a.t);
  if (toKeep.length && !achSaving[S.activeCrew]) {
    const id = S.activeCrew; achSaving[id] = true;
    B.addAch(id, S.me.uid, toKeep).catch(() => {}).finally(() => (achSaving[id] = false));
  }
  localStorage.setItem(key, JSON.stringify(on));
  if (stored === null) return;
  const before = new Set(JSON.parse(stored));
  const fresh = list.filter((a) => a.on && !before.has(a.t));
  if (fresh.length) setTimeout(() => toast(`🏆 Achievement unlocked: ${fresh[0].e} ${fresh[0].t}`), 1200);
}

/* Things waiting for me in the Shop tab's "Rewards" part. */
function rewardTodo() {
  const me = S.me.uid;
  return S.missions.filter((m) => (m.assigneeUid === me && m.rewardState === 'earned') || (m.giverUid === me && m.rewardState === 'claimed')).length
    + S.buys.filter((b) => b.sellerUid === me && b.state === 'bought').length;
}

function render() {
  if (!S.me || !S.crew) return;
  checkAchievements();
  const me = S.me.uid, rank = rankFor(pointsOf(me));
  const wanted = Math.min(5, S.missions.filter((m) => m.assigneeUid === me && isOverdue(m)).length);
  const missionTodo = S.missions.filter((m) => (m.giverUid === me && m.status === 'review') || (m.assigneeUid === me && m.status === 'active')).length;
  const otherTodo = Object.keys(S.crews).filter((id) => id !== S.activeCrew).reduce((a, id) => a + crewTodo(id), 0);
  const locked = S.crew.locked;
  const body = locked ? viewLocked() : { missions: viewMissions, rewards: viewShop, career: viewCareer, settings: viewSettings }[S.tab]();
  const showFab = !locked && S.tab === 'missions';
  const navBtn = (id, ico, label, badge) => `<button class="${S.tab === id ? 'active' : ''}" data-a="tab" data-v="${id}"><span class="ico">${ico}</span>${label}${badge ? `<span class="badge">${badge}</span>` : ''}</button>`;
  $('#app').className = showFab ? 'with-fab' : '';
  document.documentElement.style.setProperty('--cc', crewColor(S.crew));
  $('#app').innerHTML = `
    ${B.demo ? `<div class="demo-banner"><span><b>DEMO MODE</b> · playing as <b>${esc(nameOf(me))}</b></span><button data-a="switchUser">Switch to ${me === 'alex' ? 'Sam' : 'Alex'}</button></div>` : ''}
    <div class="hud">
      <div class="brand"><span class="grad-text">Missions</span></div>
      <div class="hud-right">
        <div class="money">$${fmtNum(balanceOf(me))}</div>
        <button class="rank-chip" data-a="tab" data-v="career">Lvl ${rank.level} · ${esc(rank.name)}</button>
        ${wanted ? `<button class="stars" data-a="wanted" aria-label="Wanted level ${wanted}">${'★'.repeat(wanted)}</button>` : ''}
      </div>
    </div>
    ${crewBar(otherTodo)}
    ${body}
    ${showFab ? '<button class="fab" data-a="new" aria-label="New mission">+</button>' : ''}
    ${locked ? '' : `<nav class="nav"><div class="nav-inner">
      ${navBtn('missions', '🎯', 'Missions', missionTodo || '')}
      ${navBtn('rewards', '🛍️', 'Shop', rewardTodo() || '')}
      ${navBtn('career', '🏆', 'Career')}
      ${navBtn('settings', '⚙️', 'Settings')}
    </div></nav>`}`;
}

function crewBar(otherTodo) {
  const c = S.crew, many = Object.keys(S.crews).length > 1;
  return `<button class="crew-bar" data-a="crews" aria-label="Crew: ${esc(crewName(c))}. Tap to switch.">
    <span class="cb-text"><span class="cb-label">${c.locked ? '🔒 ' : ''}Crew${many ? ` · ${Object.keys(S.crews).length} crews` : ''}</span><span class="cb-name">${esc(crewName(c))}</span></span>
    <span class="cb-faces">${c.members.slice(0, 4).map((u) => avatar(u, 26)).join('')}${c.members.length > 4 ? `<span class="more">+${c.members.length - 4}</span>` : ''}</span>
    <span class="cb-switch">${many ? 'Switch' : 'Crew'} ▾${otherTodo ? `<span class="badge">${otherTodo}</span>` : ''}</span>
  </button>`;
}
/* Big, short "Now in: <crew>" flash when you switch crews. */
function crewFlash(c) {
  if (!c) return;
  document.querySelector('.crew-flash')?.remove();
  const el = document.createElement('div');
  el.className = 'crew-flash'; el.style.setProperty('--cc', crewColor(c));
  el.innerHTML = `<small>Now in</small><b>${esc(crewName(c))}</b>`;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 1400);
}

/* Which crew-mates' phones hold the key (so new phones are visible to everyone). */
function devicesLine() {
  const kid = S.crew.e2e, by = {};
  (S.locksBy[S.crew.id] || []).filter((l) => l.kid === kid && S.crew.members.includes(l.uid)).forEach((l) => (by[l.uid] ||= []).push(l.dev || 'phone'));
  const parts = Object.entries(by).map(([u, d]) => `${esc(nameOf(u))} (${esc(d.join(', '))})`);
  return parts.length ? `<div class="small muted" style="margin-top:8px">Phones with the key: ${parts.join(' · ')}</div>` : '';
}

function viewLocked() {
  return `<div class="card">
      <h2 class="section" style="margin-top:0">🔐 Getting the key…</h2>
      <p class="muted">This crew's missions are private: only crew phones can read them. Your crew-mates' phones hand
        this phone the key automatically the next time one of them opens the app. Nothing to do here.</p>
      <div class="loading" style="font-size:28px;margin:8px 0">🔑</div>
    </div>
    <div class="card"><label class="f" style="margin-top:0">Members</label>${S.crew.members.map((u) => memberRow(u)).join('')}</div>
    <button class="btn warn block" data-a="leaveCrew">Leave this crew</button>`;
}

/* ── Missions ── */
const menuItems = (m) => {
  const items = [];
  if (m.due && m.status !== 'passed') items.push(['cal', '📅 Add to calendar']);
  if (m.location) items.push(['map', '📍 Open in Maps']);
  if (m.giverUid === S.me.uid && m.status === 'active') items.push(['cancel', '🗑️ Call it off', 'danger']);
  return items;
};

function missionCard(m) {
  const me = S.me.uid, mine = m.assigneeUid === me, bounty = !m.assigneeUid, giverMe = m.giverUid === me;
  const giver = nameOf(m.giverUid), open = S.open.has(m.id), overdue = isOverdue(m);
  const cls = ['card', 'mission', m.status, overdue ? 'overdue' : '', bounty ? 'bounty' : '', open ? 'open' : ''].join(' ');
  const who = bounty ? (giverMe ? 'Open to everyone' : `From ${esc(giver)}`) : mine ? `From ${esc(giver)}` : `For ${esc(nameOf(m.assigneeUid))}`;
  const kick = bounty ? '💰 Bounty' : m.status === 'review' ? (giverMe ? '⏳ Check it' : '⏳ Done, waiting for OK')
    : overdue ? '🚨 Overdue' : m.status === 'passed' ? '✅ Passed' : m.claimedAt ? '💰 Claimed bounty' : 'Mission';
  let status = '', actions = '';
  if (m.status === 'active' && bounty) {
    if (giverMe) status = 'Waiting for someone to claim it…';
    else actions = `<button class="btn primary" data-a="claimBounty" data-id="${m.id}">💰 Claim bounty</button>`;
  } else if (m.status === 'active') {
    if (mine) actions = `<button class="btn go" data-a="complete" data-id="${m.id}">✓ Mission complete</button>`;
    else status = 'In progress…';
  } else if (m.status === 'review') {
    if (giverMe) actions = `<button class="btn go" data-a="approve" data-id="${m.id}">✓ Mission passed</button><button class="btn warn" data-a="reject" data-id="${m.id}">✗ Send back</button>`;
    else status = `Waiting for ${esc(giver)} to check…`;
  } else if (m.status === 'passed') status = `<span style="color:var(--money)">Mission passed · +${m.awarded} RP · ${fmtDay(m.passedAt)}</span>`;
  const menu = menuItems(m).length ? `<button class="dots" data-a="menu" data-id="${m.id}" aria-label="More">⋯</button>` : '';
  const dueTxt = m.due && m.status !== 'passed' ? relDue(m.due) : '';
  return `<div class="${cls}" data-a="toggle" data-id="${m.id}">
    <div class="kicker"><span>${kick}</span><span class="kr">${who}${menu}</span></div>
    <div class="m-head">${avatar(m.giverUid, 34)}<h3>${esc(m.title)}</h3></div>
    <div class="meta">
      <span class="pill pts">+${m.points} RP</span>
      ${m.reward ? `<span class="pill reward">🎁 ${esc(m.reward)}</span>` : ''}
      ${dueTxt ? `<span class="pill ${overdue ? 'late' : 'due'}">⏱ ${dueTxt}</span>` : ''}
      <span class="chev">${open ? '▴' : '▾'}</span>
    </div>
    ${open ? `<div class="m-more">
      ${m.details ? `<div class="details">${esc(m.details)}</div>` : ''}
      <div class="meta">
        ${m.due ? `<span class="pill">📅 ${fmtDate(m.due)}</span>` : '<span class="pill">No deadline</span>'}
        ${m.location ? `<a class="pill" href="${mapUrl(m.location)}" target="_blank" rel="noopener">📍 ${esc(m.location)}</a>` : ''}
      </div>
      <div class="tagline grad-text">${esc(giver)} ${m.status === 'passed' ? 'appreciated that.' : 'will appreciate this.'}</div>
    </div>` : ''}
    ${m.note && m.status === 'active' ? `<div class="note">↩︎ Sent back: ${esc(m.note)}</div>` : ''}
    ${status ? `<div class="small muted m-status">${status}</div>` : ''}
    ${actions ? `<div class="actions">${actions}</div>` : ''}
  </div>`;
}
const mapUrl = (q) => 'https://maps.apple.com/?q=' + encodeURIComponent(q);

function viewMissions() {
  const me = S.me.uid, loaded = !!S.missionsBy[S.activeCrew];
  const forMe = S.missions.filter((m) => m.assigneeUid === me && m.status !== 'passed');
  const given = S.missions.filter((m) => m.giverUid === me && m.status !== 'passed');
  if (!S.view && loaded) S.view = forMe.length || !given.length ? 'me' : 'given'; // decide once the missions are here
  const view = S.view || 'me';
  const sortM = (a, b) => (b.status === 'review') - (a.status === 'review') || (a.due || Infinity) - (b.due || Infinity);
  const list = (view === 'me' ? forMe : given).sort(sortM);
  const team = others();
  const bounties = S.missions.filter((m) => !m.assigneeUid && m.status === 'active' && m.giverUid !== me);
  const reviewN = given.filter((m) => m.status === 'review').length;

  let html = `<div class="seg">
      <button class="${view === 'me' ? 'on' : ''}" data-a="view" data-v="me">For me (${forMe.length})</button>
      <button class="${view === 'given' ? 'on' : ''}" data-a="view" data-v="given">I gave (${given.length})${reviewN ? ` <span class="seg-badge">${reviewN}</span>` : ''}</button>
    </div>`;
  if (!loaded) return html + '<div class="loading" style="font-size:22px;margin:30px 0">…</div>';

  if (!team.length) {
    html += `<div class="card"><h2 class="section" style="margin-top:0">This crew is just you</h2>
      <p class="muted">Send the invite link to the people you want in <b>${esc(crewName(S.crew))}</b>.</p>
      <button class="btn primary block" data-a="invite">🔗 Send invite link</button></div>`;
  }
  if (!portraitOf(me) && !S.hideCharHint) {
    html += `<div class="card hint"><div style="display:flex;gap:12px;align-items:center">${avatar(me, 44)}
      <div><div class="t" style="font-weight:800">📸 Create your character</div><div class="small muted">Your face, GTA style, on every mission you give.</div></div></div>
      <div class="actions"><label class="btn primary" for="photoIn">Create</label><input type="file" id="photoIn" accept="image/*" hidden><button class="btn ghost" data-a="hideCharHint">Later</button></div></div>`;
  }
  if (view === 'me' && bounties.length) {
    html += `<h2 class="section">💰 Bounty board <span class="count">${bounties.length}</span></h2>
      <p class="small muted" style="margin:-4px 2px 10px">First to claim it gets it.</p>${bounties.map(missionCard).join('')}`;
    if (list.length) html += '<h2 class="section">Your missions</h2>';
  }
  if (!list.length && !(view === 'me' && bounties.length)) {
    const target = team.length === 1 ? esc(nameOf(team[0])) : 'someone';
    html += view === 'me'
      ? `<div class="empty card"><div class="big grad-text">All clear</div><p class="muted">No open missions for you. Enjoy it while it lasts.</p>
          ${team.length ? `<button class="btn primary" data-a="new">🎯 Send ${target} a mission</button>` : ''}</div>`
      : `<div class="empty card"><div class="big grad-text">Nothing out there</div><p class="muted">You haven't sent anyone on a mission.</p>
          ${team.length ? `<button class="btn primary" data-a="new">🎯 Send ${target} a mission</button>` : ''}</div>`;
  }
  return html + list.map(missionCard).join('');
}

/* ── Shop & rewards ── */
function viewShop() {
  const me = S.me.uid;
  const rewardsN = rewardTodo();
  const seg = `<div class="seg">
      <button class="${S.shopView === 'shop' ? 'on' : ''}" data-a="shopView" data-v="shop">🛍️ Shop</button>
      <button class="${S.shopView === 'rewards' ? 'on' : ''}" data-a="shopView" data-v="rewards">🎁 Rewards${rewardsN ? ` <span class="seg-badge">${rewardsN}</span>` : ''}</button>
    </div>`;
  if (S.shopView === 'rewards') return seg + viewRewardsList(me);
  const bal = balanceOf(me);
  const forSale = S.shop.filter((i) => i.sellerUid !== me && S.crew.members.includes(i.sellerUid));
  const myOffers = S.shop.filter((i) => i.sellerUid === me);
  const waiting = S.buys.filter((b) => b.buyerUid === me && b.state === 'bought');
  return `${seg}
    <div class="card wallet">
      <div><div class="lvl">Your wallet</div><div class="small muted">Earned ${fmtNum(pointsOf(me))} · spent ${fmtNum(spentOf(me))}</div></div>
      <div class="money">$${fmtNum(bal)}</div>
    </div>
    <h2 class="section">For sale</h2>
    <div class="card">${forSale.length ? forSale.map((i) => `<div class="row"><div><div class="t">${esc(i.title)}</div><div class="s">Offered by ${esc(nameOf(i.sellerUid))}</div></div>
        <button class="btn ${bal >= i.price ? 'primary' : 'ghost'} price" data-a="buy" data-id="${i.id}" ${bal >= i.price ? '' : 'disabled'}>$${fmtNum(i.price)}</button></div>`).join('')
      : '<p class="muted" style="margin:0">Nothing for sale yet. Ask your crew to offer something.</p>'}</div>
    ${waiting.length ? `<h2 class="section">Bought, on its way</h2><div class="card">${waiting.map((b) => `<div class="row"><div><div class="t">${esc(b.title)}</div><div class="s">Waiting for ${esc(nameOf(b.sellerUid))}</div></div><span class="pill reward">$${fmtNum(b.price)}</span></div>`).join('')}</div>` : ''}
    <h2 class="section">Your offers</h2>
    <div class="card">
      <p class="small muted" style="margin-top:0">Favours you'll do for the crew. You set the price; they pay with the RP they earned. Spending never lowers anyone's rank.</p>
      ${myOffers.map((i) => `<div class="row"><div class="t">${esc(i.title)} <span class="small" style="color:var(--money)">$${fmtNum(i.price)}</span></div><button class="btn ghost small-btn" data-a="delOffer" data-id="${i.id}" aria-label="Remove">✕</button></div>`).join('')}
      <button class="btn block" style="margin-top:10px" data-a="newOffer">＋ Offer something</button>
    </div>`;
}

function viewRewardsList(me) {
  const mine = S.missions.filter((m) => m.assigneeUid === me && m.status === 'passed' && m.reward);
  const owed = S.missions.filter((m) => m.giverUid === me && m.status === 'passed' && m.reward && m.rewardState !== 'delivered')
    .sort((a, b) => (b.rewardState === 'claimed') - (a.rewardState === 'claimed'));
  const toDeliver = S.buys.filter((b) => b.sellerUid === me && b.state === 'bought');
  const openMine = mine.filter((m) => m.rewardState !== 'delivered');
  const gotBuys = S.buys.filter((b) => b.buyerUid === me && b.state === 'delivered').slice(0, 10);
  const gotMine = mine.filter((m) => m.rewardState === 'delivered').slice(0, 10);
  const owedRow = (m) => `<div class="row"><div><div class="t">🎁 ${esc(m.reward)}</div><div class="s">For ${esc(nameOf(m.assigneeUid))} · ${esc(m.title)}</div></div>
    ${m.rewardState === 'claimed' ? `<button class="btn go" data-a="deliver" data-id="${m.id}">Delivered</button>` : '<span class="pill">Not claimed yet</span>'}</div>`;
  const mineRow = (m) => `<div class="row"><div><div class="t">🎁 ${esc(m.reward)}</div><div class="s">From ${esc(nameOf(m.giverUid))} · ${esc(m.title)}</div></div>
    ${m.rewardState === 'earned' ? `<button class="btn primary" data-a="claim" data-id="${m.id}">Cash in</button>` : m.rewardState === 'claimed' ? '<span class="pill reward">Requested</span>' : '<span class="pill pts">Enjoyed ✓</span>'}</div>`;
  const handOver = toDeliver.length + owed.length;
  let html = '';
  if (handOver) {
    html += `<h2 class="section">📦 You owe</h2><div class="card">
      ${toDeliver.map((b) => `<div class="row"><div><div class="t">${esc(b.title)}</div><div class="s">Bought by ${esc(nameOf(b.buyerUid))} · ${fmtDay(b.createdAt)}</div></div><button class="btn go" data-a="deliverBuy" data-id="${b.id}">Delivered</button></div>`).join('')}
      ${owed.map(owedRow).join('')}</div>`;
  }
  if (openMine.length) html += `<h2 class="section">🎁 Your rewards</h2><div class="card">${openMine.map(mineRow).join('')}</div>`;
  if (gotBuys.length || gotMine.length) {
    html += `<h2 class="section">Collected</h2><div class="card">
      ${gotBuys.map((b) => `<div class="row"><div><div class="t">${esc(b.title)}</div><div class="s">From ${esc(nameOf(b.sellerUid))}</div></div><span class="pill pts">Enjoyed ✓</span></div>`).join('')}
      ${gotMine.map(mineRow).join('')}</div>`;
  }
  return html || `<div class="empty card"><div class="big grad-text">No rewards yet</div><p class="muted">Rewards from missions and things you buy in the shop show up here.</p></div>`;
}

/* ── Career ── */
function viewCareer() {
  const me = S.me.uid, pts = pointsOf(me), st = statsOf(me), r = rankFor(pts);
  const older = S.olderBy[S.activeCrew];
  const passed = [...S.missions, ...(older?.list || [])].filter((m) => m.assigneeUid === me && m.status === 'passed').sort((a, b) => b.passedAt - a.passedAt);
  const shown = passed.slice(0, S.logN);
  const pct = st.n ? Math.round((st.ontime / st.n) * 100) : 0;
  const achs = achievementsOf(me), got = achs.filter((a) => a.on), next = achs.filter((a) => !a.on);
  const achList = S.allAch ? achs : [...got, ...next.slice(0, 3)];
  const board = (S.crew.members || []).map((u) => ({ u, p: pointsOf(u) })).sort((a, b) => b.p - a.p);
  const achCard = (a) => `<div class="ach ${a.on ? 'on' : ''}"><div class="e">${a.on ? a.e : '🔒'}</div><div class="t">${esc(a.t)}</div><div class="d">${esc(a.d)}</div></div>`;
  return `
    <div class="card rank-hero">
      <div class="lvl">Level ${r.level} of ${RANKS.length}</div>
      <div class="name grad-text">${esc(r.name)}</div>
      <div class="money">RP ${fmtNum(pts)}</div>
      <div class="bar"><div style="width:${Math.round(r.progress * 100)}%"></div></div>
      <div class="small muted">${r.next ? `${fmtNum(r.next - pts)} RP to <b>${esc(r.nextName)}</b>` : 'Top rank. Absolute legend.'}</div>
      ${Object.keys(S.crews).length > 1 ? `<div class="small muted" style="margin-top:6px">In ${esc(crewName(S.crew))} · all crews together: <b style="color:var(--money)">${fmtNum(Object.values(S.crews).reduce((a, c) => a + statsOf(me, c).rp, 0))} RP</b></div>` : ''}
    </div>
    <div class="grid3">
      <div class="stat"><b>${st.n}</b><span>Passed</span></div>
      <div class="stat"><b>${pct}%</b><span>On time</span></div>
      <div class="stat"><b>🔥 ${st.cur}</b><span>Streak</span></div>
    </div>
    <h2 class="section">Achievements <span class="count">${got.length}/${achs.length}</span></h2>
    ${!S.allAch && next.length ? `<p class="small muted" style="margin:-4px 2px 8px">${got.length ? 'Earned, and the next ones up:' : 'Your first ones to go for:'}</p>` : ''}
    <div class="ach-grid">${achList.map(achCard).join('')}</div>
    ${next.length > 3 ? `<button class="linkbtn" data-a="allAch">${S.allAch ? 'Show less' : `Show all ${achs.length}`}</button>` : ''}
    <p class="small muted" style="margin:6px 2px 0">Achievements count missions in ${esc(crewName(S.crew))} only.</p>
    <h2 class="section">Crew leaderboard</h2>
    <div class="card">${board.map((b, i) => `<div class="row"><div style="display:flex;gap:12px;align-items:center">${avatar(b.u, 36)}<div><div class="t">${i === 0 && b.p > 0 ? '👑 ' : ''}${esc(nameOf(b.u))}${b.u === me ? ' (you)' : ''}</div><div class="s">${esc(rankFor(b.p).name)}</div></div></div><div class="money" style="font-size:22px">${fmtNum(b.p)}</div></div>`).join('')}</div>
    <h2 class="section">Mission log</h2>
    <div class="card">${shown.length ? shown.map((m) => `<div class="row"><div><div class="t">${esc(m.title)}</div><div class="s">${fmtDay(m.passedAt)} · for ${esc(nameOf(m.giverUid))}${m.due && m.doneAt > m.due ? ' · late, half RP' : ''}</div></div><div style="color:var(--money);font-weight:800">+${m.awarded}</div></div>`).join('') : '<p class="muted" style="margin:0">No missions passed recently.</p>'}
      ${passed.length > shown.length || !older?.done ? '<button class="linkbtn" data-a="older">Show more</button>' : ''}</div>
    <details class="card fold"><summary>Rank ladder</summary>
      <div class="ladder">${RANKS.map(([p, n], i) => `<div class="row ${i + 1 === r.level ? 'cur' : pts < p ? 'locked' : ''}"><div class="t">${i + 1}. ${esc(n)}</div><div class="small">${fmtNum(p)} RP</div></div>`).join('')}</div>
      <p class="small muted" style="text-align:center">Missions finished after the deadline earn half RP.</p>
    </details>`;
}

/* ── Settings (personal things; crew things live in the crew panel) ── */
function viewSettings() {
  const opt = (id, ico, t, s) => `<button class="opt ${S.calPref === id ? 'on' : ''}" data-a="calPref" data-v="${id}"><span class="ico">${ico}</span><span><div class="t">${t}</div><div class="s">${s}</div></span></button>`;
  const open = S.missions.filter((m) => m.assigneeUid === S.me.uid && m.status === 'active' && m.due);
  return `
    <h2 class="section">Profile</h2>
    <div class="card">
      <label class="f" style="margin-top:0">Your name (as in "<i>Name</i> will appreciate this")</label>
      <div style="display:flex;gap:8px"><input class="input" id="nick" value="${esc(S.profile?.name || '')}" maxlength="24"><button class="btn primary" data-a="saveNick">Save</button></div>
      <label class="f">Your character (shown on every mission you give)</label>
      <div style="display:flex;gap:14px;align-items:center">
        ${avatar(S.me.uid, 72)}
        <div style="flex:1">
          <label class="btn primary block" for="photoIn">📸 ${portraitOf(S.me.uid) ? 'New character' : 'Create your character'}</label>
          <input type="file" id="photoIn" accept="image/*" hidden>
          ${portraitOf(S.me.uid) ? '<button class="btn ghost block" style="margin-top:8px" data-a="removePhoto">Remove</button>' : ''}
          <div class="small muted" style="margin-top:6px">Pick a selfie: your phone paints you into the sunset. Face the camera, good light, a smile helps.</div>
        </div>
      </div>
    </div>
    <h2 class="section">Crew</h2>
    <button class="opt" data-a="crews"><span class="ico">👥</span><span style="flex:1"><div class="t">${esc(crewName(S.crew))}</div><div class="s">Members, invite link, rename, other crews</div></span><span class="muted">›</span></button>
    <h2 class="section">Quick picks & rewards</h2>
    <div class="card">
      <p class="muted small" style="margin-top:0">Your own one-tap missions and rewards for the New mission screen. Tip: use the 😀 emoji keyboard.</p>
      <label class="f" style="margin-top:0">Your quick picks</label>
      ${(S.profile?.quickPicks || []).map((q, i) => `<div class="row"><div class="t">${esc(q.e || '⭐')} ${esc(q.t)} <span class="small" style="color:var(--money)">+${q.p} RP</span></div><button class="btn ghost small-btn" data-a="delPick" data-v="${i}" aria-label="Remove">✕</button></div>`).join('') || '<p class="small muted">None yet.</p>'}
      <div class="add-row">
        <input class="input emoji-in" id="qp-e" placeholder="📦" maxlength="8" aria-label="Emoji">
        <input class="input grow" id="qp-t" placeholder="Mission, e.g. Water the plants" maxlength="60">
        <input class="input pts-in" id="qp-p" type="number" inputmode="numeric" value="50" min="5" max="5000" step="5" aria-label="Points">
        <button class="btn primary" data-a="addPick">Add</button>
      </div>
      <label class="f">Your rewards</label>
      ${(S.profile?.rewards || []).map((r, i) => `<div class="row"><div class="t">${esc(r)}</div><button class="btn ghost small-btn" data-a="delReward" data-v="${i}" aria-label="Remove">✕</button></div>`).join('') || '<p class="small muted">None yet.</p>'}
      <div class="add-row">
        <input class="input emoji-in" id="rw-e" placeholder="🍦" maxlength="8" aria-label="Emoji">
        <input class="input grow" id="rw-t" placeholder="Reward, e.g. Ice cream date" maxlength="60">
        <button class="btn primary" data-a="addReward">Add</button>
      </div>
      <button class="opt ${S.profile?.hideDefaults ? 'on' : ''}" style="margin-top:14px" data-a="toggleDefaults"><span class="ico">${S.profile?.hideDefaults ? '✅' : '⬜️'}</span><span><div class="t">Only show my own</div><div class="s">Hide the built-in suggestions</div></span></button>
    </div>
    <h2 class="section">Calendar <span class="muted small" style="font-family:var(--body);letter-spacing:0;text-transform:none">optional</span></h2>
    <div class="card">
      <p class="muted small" style="margin-top:0">Where "📅 Add to calendar" (in a mission's ⋯ menu) puts your missions. Nothing is added unless you tap it.</p>
      ${opt('none', '🚫', 'Ask me', 'Choose each time')}
      ${opt('google', '🗓️', 'Google Calendar', 'Opens Google Calendar with the event filled in')}
      ${opt('fantastical', '🦄', 'Fantastical', 'Opens Fantastical with the mission and due time')}
      ${opt('ics', '🍎', 'Apple Calendar / other', 'Downloads an .ics event file')}
      ${open.length ? `<button class="btn block" style="margin-top:8px" data-a="exportAll">Add all ${open.length} open missions (.ics)</button>` : ''}
    </div>
    <h2 class="section">Share Missions</h2>
    <div class="card">${shareAppCard(true)}</div>
    <h2 class="section">Install on iPhone</h2>
    <div class="card small muted">Open this page in <b>Safari</b> → tap <b>Share</b> → <b>Add to Home Screen</b>. It then opens full-screen like a normal app.</div>
    ${B.demo ? '<button class="btn ghost block" data-a="reset" style="margin-bottom:10px">Reset demo data</button>' : ''}
    <button class="btn ghost block" data-a="signout">Sign out</button>
    <p class="small muted" style="text-align:center;margin-top:20px">A fan-made chore game. Not affiliated with any game publisher.</p>`;
}

/* ════════════════════════  SHEETS & DIALOGS  ════════════════════════ */
const closeModal = () => { $('#modal').hidden = true; $('#modal').innerHTML = ''; };
const openSheet = (html, cls = '') => { $('#modal').innerHTML = `<div class="sheet ${cls}" role="dialog">${html}</div>`; $('#modal').hidden = false; };
const sheetHead = (title, sub = '') => `<div class="sheet-top"><h2 class="grad-text">${title}</h2><button class="btn ghost small-btn" data-a="close" aria-label="Close">✕</button></div>${sub ? `<div class="muted small">${sub}</div>` : ''}`;

/* In-app replacement for confirm()/prompt(). Resolves true/false, or the typed text / null with `input`. */
function ask({ title, text = '', ok = 'OK', cancel = 'Cancel', danger = false, input = null }) {
  return new Promise((resolve) => {
    const el = document.createElement('div');
    el.className = 'ask-wrap';
    el.innerHTML = `<div class="ask" role="alertdialog" aria-label="${esc(title)}"><h3>${esc(title)}</h3>${text ? `<p>${esc(text)}</p>` : ''}
      ${input !== null ? `<input class="input" id="askIn" value="${esc(input)}" maxlength="120">` : ''}
      <div class="ask-btns"><button class="btn ghost" data-r="0">${esc(cancel)}</button><button class="btn ${danger ? 'danger' : 'primary'}" data-r="1">${esc(ok)}</button></div></div>`;
    document.body.appendChild(el);
    const done = (yes) => { const v = input !== null ? (yes ? el.querySelector('#askIn').value : null) : yes; el.remove(); resolve(v); };
    el.addEventListener('click', (e) => {
      e.stopPropagation();
      const b = e.target.closest('[data-r]');
      if (b) done(b.dataset.r === '1'); else if (e.target === el) done(false);
    });
    el.addEventListener('keydown', (e) => { if (e.key === 'Enter' && input !== null) done(true); });
    if (input !== null) setTimeout(() => el.querySelector('#askIn')?.select(), 50);
  });
}

/* ── New mission ── */
const atTime = (t, h) => { const d = new Date(t); d.setHours(h, 0, 0, 0); return d.getTime(); };
function duePresets() {
  const n = now(), soon = n + 30 * 60e3, out = [];
  if (atTime(n, 18) > soon) out.push(['today', 'Today 6 pm', atTime(n, 18)]);
  if (atTime(n, 21) > soon) out.push(['tonight', 'Tonight 9 pm', atTime(n, 21)]);
  out.push(['tomorrow', 'Tomorrow', atTime(n + DAY, 18)]);
  const dow = new Date(n).getDay(); // 0 = Sunday … 6 = Saturday
  let wk;
  if (dow === 6 && atTime(n, 12) > soon) wk = atTime(n, 12);           // Saturday morning → Saturday noon
  else if (dow === 6) wk = atTime(n + DAY, 18);                          // Saturday afternoon → Sunday 6 pm
  else if (dow === 0 && atTime(n, 18) > soon) wk = atTime(n, 18);        // Sunday daytime → Sunday 6 pm
  else wk = atTime(n + ((6 - dow + 7) % 7 || 7) * DAY, 12);              // otherwise the coming Saturday noon
  out.push(['weekend', 'This weekend', wk]);
  return out;
}
const toLocalInput = (t) => new Date(t - new Date(t).getTimezoneOffset() * 60e3).toISOString().slice(0, 16);

function openNew() {
  const team = others();
  if (!team.length) { toast('Invite someone to this crew first.'); return openCrews(); }
  const partner = team[0];
  const presets = duePresets();
  S.nm = { assignee: partner, due: presets.find((p) => p[0] === 'tomorrow')[2], dueKey: 'tomorrow' };
  openSheet(`
    ${sheetHead('New mission')}
    <div class="crew-tag" style="--cc:${crewColor(S.crew)}">👥 Crew: <b>${esc(crewName(S.crew))}</b>${Object.keys(S.crews).length > 1 ? '<button class="linkbtn" data-a="crews">change</button>' : ''}</div>
    <div class="sheet-body">
      <label class="f">Who gets it?</label>
      <div class="chips">${team.map((u) => `<button class="chip who ${u === partner ? 'on' : ''}" data-a="who" data-v="${esc(u)}">${avatar(u, 18)} ${esc(nameOf(u))}</button>`).join('')}<button class="chip who" data-a="who" data-v="">💰 Anyone (bounty)</button></div>
      <label class="f" for="f-title">Mission</label>
      <input class="input" id="f-title" placeholder="What needs doing?" maxlength="60">
      <div class="chips scroll" style="margin-top:8px">${myPicks().map(([e, t, p, own]) => `<button class="chip ${own ? 'own' : ''}" data-a="tpl" data-t="${esc(t)}" data-p="${p}">${esc(e)} ${esc(t)}</button>`).join('')}</div>
      <button class="linkbtn" data-a="savePick">⭐ Save as quick pick</button>
      <label class="f" for="f-pts">Value (RP)</label>
      <div class="pts-row"><div class="chips">${POINT_PRESETS.map((p) => `<button class="chip pts ${p === 50 ? 'on' : ''}" data-a="pts" data-v="${p}">${p}</button>`).join('')}</div>
        <input class="input" type="number" inputmode="numeric" id="f-pts" value="50" min="5" max="5000" step="5" aria-label="RP"></div>
      <label class="f">Deadline</label>
      <div class="chips">${presets.map(([k, l]) => `<button class="chip due ${k === 'tomorrow' ? 'on' : ''}" data-a="due" data-v="${k}">${l}</button>`).join('')}
        <button class="chip due" data-a="due" data-v="none">No deadline</button><button class="chip due" data-a="due" data-v="pick">📅 Pick date & time</button></div>
      <div class="due-line"><span id="dueTxt">${fmtDate(S.nm.due)}</span></div>
      <input class="input" type="datetime-local" id="f-due" value="${toLocalInput(S.nm.due)}" hidden>
      <details class="more" id="more"><summary>More details <span class="muted small">briefing · place · reward</span></summary>
        <label class="f" for="f-details">Briefing</label>
        <textarea class="input" id="f-details" placeholder="Details, codes, which shop…" maxlength="400"></textarea>
        <label class="f" for="f-loc">Place</label>
        <input class="input" id="f-loc" placeholder="Post office, Main St." maxlength="80">
        <label class="f" for="f-reward">Specific reward</label>
        <div class="small muted" style="margin:-2px 0 8px">Leave empty and they just get the RP to spend in the shop.</div>
        <input class="input" id="f-reward" placeholder="Massage, dinner of choice…" maxlength="60">
        <div class="chips scroll" style="margin-top:8px">${myRewards().map(([r, own]) => `<button class="chip ${own ? 'own' : ''}" data-a="rw" data-v="${esc(r)}">${esc(r)}</button>`).join('')}</div>
        <button class="linkbtn" data-a="saveReward">⭐ Save as reward</button>
      </details>
    </div>
    <div class="sheet-foot"><button class="btn primary block big" data-a="send" id="sendBtn">${sendLabel()}</button></div>`, 'split');
  $('#f-due').addEventListener('change', (e) => { S.nm.due = e.target.value ? new Date(e.target.value).getTime() : null; S.nm.dueKey = 'pick'; showDue(); });
  $('#f-pts').addEventListener('input', (e) => document.querySelectorAll('.chip.pts').forEach((c) => c.classList.toggle('on', c.dataset.v === e.target.value)));
}
const sendLabel = () => `Send to ${esc(S.nm.assignee ? nameOf(S.nm.assignee) : 'anyone')} in ${esc(crewName(S.crew))} 🎯`;
function showDue() {
  document.querySelectorAll('.chip.due').forEach((c) => c.classList.toggle('on', c.dataset.v === S.nm.dueKey));
  $('#dueTxt').textContent = S.nm.due ? fmtDate(S.nm.due) : 'No deadline';
}

async function sendMission() {
  const title = $('#f-title').value.trim();
  if (!title) { toast('Give the mission a name.'); return $('#f-title').focus(); }
  const m = {
    title, details: $('#f-details').value.trim(), location: $('#f-loc').value.trim(),
    points: clampPts($('#f-pts').value), reward: $('#f-reward').value.trim(), due: S.nm.due || null,
    giverUid: S.me.uid, assigneeUid: S.nm.assignee || null, status: 'active', createdAt: now(),
  };
  closeModal();
  await B.addMission(S.crew.id, m);
  S.view = 'given'; S.tab = 'missions';
  toast(m.assigneeUid ? `Sent to ${nameOf(m.assigneeUid)} in ${crewName(S.crew)}. 🎯` : `Bounty posted in ${crewName(S.crew)}. 💰`);
  render();
}

/* ── Mission ⋯ menu, calendar picker, new offer ── */
function openMenu(id) {
  const m = byId(id); if (!m) return;
  openSheet(`${sheetHead(esc(m.title))}
    <div style="margin-top:12px">${menuItems(m).map(([a, l, k]) => `<button class="opt ${k === 'danger' ? 'danger' : ''}" data-a="${a}" data-id="${m.id}">${l}</button>`).join('')}</div>`);
}
function openCalPick(id) {
  const o = (v, ico, t) => `<button class="opt" data-a="calPick" data-v="${v}" data-id="${id}"><span class="ico">${ico}</span><span class="t">${t}</span></button>`;
  openSheet(`${sheetHead('Add to which calendar?')}
    <p class="small muted">We'll remember your choice (change it in Settings).</p>
    ${o('google', '🗓️', 'Google Calendar')}${o('fantastical', '🦄', 'Fantastical')}${o('ics', '🍎', 'Apple Calendar / other')}`);
}
function openOffer() {
  openSheet(`${sheetHead('Offer something', 'A favour your crew can buy with their RP.')}
    <label class="f">What do you offer?</label>
    <div style="display:flex;gap:8px"><input class="input emoji-in" id="of-e" placeholder="😴" maxlength="8" aria-label="Emoji" style="width:58px;text-align:center"><input class="input" id="of-t" placeholder="e.g. Lie-in on Sunday" maxlength="60"></div>
    <label class="f">Price</label>
    <div class="pts-row"><div class="chips">${[50, 100, 200, 500].map((p) => `<button class="chip ${p === 200 ? 'on' : ''}" data-a="ofPrice" data-v="${p}">$${p}</button>`).join('')}</div>
      <input class="input" id="of-p" type="number" inputmode="numeric" value="200" min="5" max="100000" step="5" aria-label="Price"></div>
    <button class="btn primary block big" style="margin-top:18px" data-a="addOffer">Put it in the shop</button>`);
}

/* ── Crew panel: switch crews + everything about the current crew ── */
const shareAppCard = (top) => `<label class="f" ${top ? 'style="margin-top:0"' : ''}>Friends not on Missions yet?</label>
    <button class="btn block" data-a="shareApp">📲 Share the app</button>
    <p class="small muted" style="margin:6px 2px 0">A general link, not tied to a crew: they sign in with Google and start their own crews.</p>`;
function openCrews() {
  const ids = Object.keys(S.crews).sort((a, b) => crewName(S.crews[a]).localeCompare(crewName(S.crews[b])));
  const c = S.crew;
  openSheet(`${sheetHead('Your crews', 'Each crew is private: only its members see its missions.')}
    <div style="margin-top:12px">${ids.map((id) => {
      const x = S.crews[id], n = crewTodo(id);
      return `<button class="opt crew-opt ${id === S.activeCrew ? 'on' : ''}" style="--cc:${crewColor(x)}" data-a="pickCrew" data-v="${esc(id)}">
        <span class="ico">${x.locked ? '🔒' : '👥'}</span><span style="flex:1"><div class="t">${esc(crewName(x))}</div><div class="s">${x.members.map(nameOf).map(esc).join(', ')}</div></span>
        ${n ? `<span class="count-badge">${n}</span>` : ''}</button>`;
    }).join('')}</div>
    ${c ? `<div class="card crew-box">
      <label class="f" style="margin-top:0">This crew</label>
      <div style="display:flex;gap:8px"><input class="input" id="crewRename" value="${esc(crewName(c))}" maxlength="40" ${c.locked ? 'disabled' : ''}><button class="btn" data-a="renameCrew" ${c.locked ? 'disabled' : ''}>Rename</button></div>
      <label class="f">Colour</label>
      <div class="swatches">${CREW_COLORS.map((col, i) => `<button class="swatch ${crewColor(c) === col ? 'on' : ''}" style="background:${col}" data-a="crewColor" data-v="${i}" aria-label="Colour ${i + 1}"></button>`).join('')}</div>
      <label class="f">Members (${c.members.length})</label>
      ${c.members.map((u) => memberRow(u)).join('')}
      ${c.locked ? '' : `<button class="btn primary block" style="margin-top:10px" data-a="invite">🔗 Invite people to ${esc(crewName(c))}</button>
      <p class="small muted">Anyone with the invite link can join, so only send it to people you want in this crew.</p>`}
      ${c.e2e ? `<div class="e2e-note">🔐 <b>Private missions.</b> Mission names, briefings, places, rewards and notes are scrambled on your phone before they're saved, so nobody outside the crew can read them, not even whoever runs the server. Points and counts aren't scrambled.${devicesLine()}</div>` : ''}
      <button class="btn warn block" data-a="leaveCrew">Leave this crew</button>
    </div>` : ''}
    <label class="f">➕ Start a new crew</label>
    <div style="display:flex;gap:8px"><input class="input" id="crewName" placeholder="e.g. Sisters, Friends" maxlength="40"><button class="btn primary" data-a="createCrew">Create</button></div>
    <label class="f">Join a crew</label>
    <div style="display:flex;gap:8px"><input class="input" id="joinCode" placeholder="Paste invite link or code" autocapitalize="off" autocomplete="off"><button class="btn" data-a="joinCrew">Join</button></div>
    ${shareAppCard()}`);
}

/* ════════════════════════  CALENDAR  ════════════════════════ */
const icsDate = (t) => new Date(t).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
const icsEsc = (s) => String(s || '').replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/[,;]/g, (c) => '\\' + c);
function calText(m) { return [m.details, m.reward ? `Reward: ${m.reward}` : '', `+${m.points} RP · ${nameOf(m.giverUid)} will appreciate this.`].filter(Boolean).join('\n'); }
function icsEvent(m) {
  return ['BEGIN:VEVENT', `UID:${m.id}@missions`, `DTSTAMP:${icsDate(now())}`, `DTSTART:${icsDate(m.due - 30 * 60e3)}`, `DTEND:${icsDate(m.due)}`,
    `SUMMARY:${icsEsc('🎯 ' + m.title)}`, `DESCRIPTION:${icsEsc(calText(m))}`, m.location ? `LOCATION:${icsEsc(m.location)}` : '',
    'BEGIN:VALARM', 'TRIGGER:-PT1H', 'ACTION:DISPLAY', `DESCRIPTION:${icsEsc(m.title)}`, 'END:VALARM', 'END:VEVENT'].filter(Boolean).join('\r\n');
}
function downloadIcs(missions, name) {
  const ics = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Missions//EN', 'CALSCALE:GREGORIAN', ...missions.map(icsEvent), 'END:VCALENDAR'].join('\r\n');
  const url = 'data:text/calendar;charset=utf-8,' + encodeURIComponent(ics);
  if (/iPhone|iPad|iPod/.test(navigator.userAgent)) { location.href = url; return; }
  const a = document.createElement('a'); a.href = url; a.download = name + '.ics'; document.body.appendChild(a); a.click(); a.remove();
}
function addToCalendar(m) {
  if (!m.due) return toast('This mission has no deadline.');
  if (S.calPref === 'none') return openCalPick(m.id);
  if (S.calPref === 'google') {
    const p = new URLSearchParams({ action: 'TEMPLATE', text: '🎯 ' + m.title, dates: `${icsDate(m.due - 30 * 60e3)}/${icsDate(m.due)}`, details: calText(m), location: m.location || '' });
    window.open('https://calendar.google.com/calendar/render?' + p, '_blank');
  } else if (S.calPref === 'fantastical') {
    const when = new Date(m.due).toLocaleString('en-US', { month: 'long', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit' });
    location.href = `x-fantastical3://parse?sentence=${encodeURIComponent(`🎯 ${m.title} ${when}`)}&notes=${encodeURIComponent(calText(m) + (m.location ? '\n📍 ' + m.location : ''))}`;
  } else downloadIcs([m], m.title.replace(/[^\w]+/g, '-'));
}

/* ════════════════════════  OVERLAYS / TOAST  ════════════════════════ */
let toastT;
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => (t.hidden = true), 2800); }
function showPassed(ms, crewId) {
  const total = ms.reduce((a, m) => a + (m.awarded || 0), 0);
  const givers = [...new Set(ms.map((m) => nameOf(m.giverUid)))].join(' & ');
  const rewards = ms.filter((m) => m.reward).map((m) => m.reward);
  const o = $('#overlay');
  o.innerHTML = `${portraitOf(ms[0].giverUid) ? `<img class="portrait hero-portrait" src="${portraitOf(ms[0].giverUid)}" alt="">` : ''}<div class="big">Mission<br>passed!</div>
    <div class="respect">Respect <b>+${total}</b></div>
    <div class="who grad-text">${esc(givers)} appreciated that.</div>
    ${crewId && Object.keys(S.crews).length > 1 ? `<div class="small muted" style="margin-top:6px">👥 ${esc(crewName(S.crews[crewId]))}</div>` : ''}
    ${rewards.length ? `<div class="respect" style="font-size:20px;color:var(--gold)">Reward unlocked: ${esc(rewards.join(', '))}</div>` : ''}
    <div class="tap">Tap to continue</div>`;
  o.hidden = false;
  try { navigator.vibrate?.([60, 40, 120]); } catch { /* not allowed yet */ }
}
function showFailed(m) {
  const o = $('#overlay');
  o.innerHTML = `<div class="big fail">Not quite.</div>
    <div class="who grad-text">${esc(nameOf(m.giverUid))} sent "${esc(m.title)}" back.</div>
    <div class="respect" style="font-size:20px">${esc(m.note)}</div><div class="tap">Tap to continue</div>`;
  o.hidden = false;
}

/* ════════════════════════  ACTIONS  ════════════════════════ */
const byId = (id) => S.missions.find((m) => m.id === id);
const upd = (id, p) => B.updateMission(S.crew.id, id, p).catch((e) => toast(e.message));
const inviteUrl = () => `${location.origin}${location.pathname}?join=${S.crew.id}${S.crew.e2e && Keys.raw[S.crew.id] ? '#k=' + Keys.raw[S.crew.id] : ''}`;
async function share(text, url, copied) {
  if (navigator.share) { try { await navigator.share({ title: 'Missions', text, url }); } catch { /* cancelled */ } }
  else { await navigator.clipboard?.writeText(url); toast(copied); }
}
const doneOnboarding = () => localStorage.setItem('onb-' + S.me.uid, '1');

const ACTIONS = {
  signin: () => B.signIn().catch((e) => toast(e.message)),
  emailMode: () => {
    signUpMode = !signUpMode;
    $('#lg-name').hidden = !signUpMode;
    $('#lg-pw').autocomplete = signUpMode ? 'new-password' : 'current-password';
    $('#lg-go').textContent = signUpMode ? 'Create account' : 'Sign in';
    $('#lg-mode').textContent = signUpMode ? 'Have an account? Sign in' : 'New here? Create an account';
    if (signUpMode) $('#lg-name').focus();
  },
  async resetPw() {
    const email = $('#lg-email').value.trim();
    if (!email) { toast('Type your email first, then tap "Forgot password?" again.'); $('#lg-email').focus(); return; }
    try { await B.resetPassword(email); toast('Check your inbox for a link to set a new password.'); }
    catch (e) { toast(authMsg(e)); }
  },
  signout: () => B.signOut(),
  switchUser: () => B.switchUser(),
  async reset() { if (await ask({ title: 'Reset all demo data?', ok: 'Reset', danger: true })) B.reset(); },
  onb: (el) => { S.onb = +el.dataset.v; if (S.onb === 3) doneOnboarding(); renderCrewSetup(); },
  async createCrew() {
    const name = ($('#crewName')?.value || '').trim();
    if (!name) { toast('Give your crew a name.'); return $('#crewName')?.focus(); }
    const id = B.newCrewId();
    await B.createCrew(id, S.me.uid, name.slice(0, 40)); await B.addCrewRef(S.me.uid, id);
    doneOnboarding(); closeModal(); S.activeCrew = id; localStorage.setItem('activeCrew-' + S.me.uid, id); S.view = null; S.tab = 'missions';
    watchCrewAll(id); toast(`Crew "${name}" created. Now invite people. 🔗`);
  },
  async joinCrew() {
    const raw = ($('#joinCode')?.value || '').trim();
    const code = codeFrom(raw) || raw.replace(/[^\w-].*$/, '');
    if (!code) return toast('Paste the invite link or code first.');
    const key = keyFrom(raw);
    if (key) await storeKey(code, key);
    if (S.crews[code]) { closeModal(); if (key) restartCrew(code); return setActive(code); }
    try {
      await B.joinCrew(S.me.uid, code); await B.addCrewRef(S.me.uid, code);
      doneOnboarding(); closeModal(); S.activeCrew = code; localStorage.setItem('activeCrew-' + S.me.uid, code); S.view = null; S.tab = 'missions';
      watchCrewAll(code); toast("You're in the crew. 🤝");
    } catch (e) { toast(e.message); }
  },
  crews: () => { S.backToNew = !!$('#sendBtn'); openCrews(); },
  pickCrew: (el) => {
    const back = S.backToNew; S.backToNew = false; // came from "New mission": reopen it for the new crew
    closeModal(); setActive(el.dataset.v); if (back) openNew();
  },
  async crewColor(el) {
    const i = +el.dataset.v; S.crew.color = i; // show it right away; the database catches up
    await B.updateCrew(S.activeCrew, { color: i }); render(); openCrews();
  },
  async renameCrew() {
    const name = $('#crewRename').value.trim().slice(0, 40); if (!name) return;
    await B.renameCrew(S.activeCrew, name); closeModal(); toast('Crew renamed.');
  },
  async leaveCrew() {
    const c = S.crew; if (!c) return;
    if (!(await ask({ title: `Leave "${crewName(c)}"?`, text: "You'll stop seeing its missions. You can rejoin with an invite link.", ok: 'Leave', danger: true }))) return;
    const id = c.id;
    await B.leaveCrew(S.me.uid, id); await B.removeCrewRef(S.me.uid, id).catch(() => {});
    stopCrew(id); delete S.crews[id]; delete S.missionsBy[id];
    closeModal();
    S.activeCrew = Object.keys(S.crews)[0] || null; S.tab = 'missions';
    toast(`You left ${crewName(c)}.`);
    S.activeCrew ? setActive(S.activeCrew) : renderCrewSetup();
  },
  shareApp: () => share(`${S.profile?.name || 'A friend'} wants you on Missions: hand out everyday missions, earn respect, collect rewards. Sign in with Google and start your own crew:`,
    location.origin + location.pathname + (B.demo ? '?demo' : ''), 'App link copied.'),
  invite: () => share(`${S.profile.name} invited you to the crew "${crewName(S.crew)}" on Missions:`, inviteUrl(), 'Invite link copied.'),
  async older() {
    const id = S.activeCrew, o = S.olderBy[id] ||= { list: [], done: false };
    const mine = () => [...S.missions, ...o.list].filter((m) => m.assigneeUid === S.me.uid && m.status === 'passed').length;
    if (mine() <= S.logN && !o.done) {
      const before = Math.min(S.sinceBy[id], ...o.list.map((m) => m.passedAt));
      const more = await B.olderMissions(id, before, 30);
      o.list.push(...more); o.done = more.length < 30;
    }
    if (mine() <= S.logN && o.done) toast('That was everything.');
    S.logN += 10; render();
  },
  allAch: () => { S.allAch = !S.allAch; render(); },
  tab: (el) => { S.tab = el.dataset.v; render(); window.scrollTo(0, 0); },
  view: (el) => { S.view = el.dataset.v; render(); },
  shopView: (el) => { S.shopView = el.dataset.v; render(); },
  wanted: () => toast('★ Wanted level: one star for each of your overdue missions.'),
  toggle: (el) => { const id = el.dataset.id; S.open.has(id) ? S.open.delete(id) : S.open.add(id); render(); },
  menu: (el) => openMenu(el.dataset.id),
  map: (el) => { closeModal(); window.open(mapUrl(byId(el.dataset.id).location), '_blank'); },
  hideCharHint: () => { S.hideCharHint = true; localStorage.setItem('hideCharHint-' + S.me.uid, '1'); render(); },
  new: openNew, close: closeModal, send: sendMission,
  tpl: (el) => { $('#f-title').value = el.dataset.t; $('#f-pts').value = el.dataset.p; $('#f-pts').dispatchEvent(new Event('input')); },
  pts: (el) => { $('#f-pts').value = el.dataset.v; $('#f-pts').dispatchEvent(new Event('input')); },
  due: (el) => {
    const k = el.dataset.v;
    if (k === 'pick') {
      const inp = $('#f-due'); inp.hidden = false; if (S.nm.due) inp.value = toLocalInput(S.nm.due);
      S.nm.dueKey = 'pick'; showDue();
      try { inp.showPicker?.(); } catch { inp.focus(); }
      return;
    }
    $('#f-due').hidden = true;
    S.nm.dueKey = k; S.nm.due = k === 'none' ? null : duePresets().find((p) => p[0] === k)[2]; showDue();
  },
  rw: (el) => { $('#f-reward').value = el.dataset.v; },
  who: (el) => { S.nm.assignee = el.dataset.v; document.querySelectorAll('.chip.who').forEach((c) => c.classList.toggle('on', c === el)); $('#sendBtn').innerHTML = sendLabel(); },
  async claimBounty(el) {
    try { await B.claimBounty(S.activeCrew, el.dataset.id, S.me.uid); toast("It's yours. Go get it! 💰"); }
    catch (e) { toast(e.message); }
  },
  async buy(el) {
    const i = S.shop.find((x) => x.id === el.dataset.id); if (!i) return;
    if (balanceOf(S.me.uid) < i.price) return toast('Not enough cash. Time for some missions. 💸');
    if (!(await ask({ title: `Buy "${i.title}"?`, text: `${nameOf(i.sellerUid)} will owe you this. Costs $${fmtNum(i.price)}.`, ok: `Buy for $${fmtNum(i.price)}` }))) return;
    await B.addSub(S.activeCrew, 'purchases', { itemId: i.id, title: i.title, price: i.price, sellerUid: i.sellerUid, buyerUid: S.me.uid, state: 'bought', createdAt: now() });
    await B.bump(S.activeCrew, S.me.uid, { spent: i.price });
    toast(`Bought! ${nameOf(i.sellerUid)} owes you. 🛍️`);
  },
  deliverBuy: (el) => B.updSub(S.activeCrew, 'purchases', el.dataset.id, { state: 'delivered', deliveredAt: now() }),
  newOffer: openOffer,
  ofPrice: (el) => { $('#of-p').value = el.dataset.v; document.querySelectorAll('[data-a=ofPrice]').forEach((c) => c.classList.toggle('on', c === el)); },
  async addOffer() {
    const t = $('#of-t').value.trim(); if (!t) { toast('What are you offering?'); return $('#of-t').focus(); }
    const e = $('#of-e').value.trim();
    const price = Math.max(5, Math.min(100000, parseInt($('#of-p').value, 10) || 100));
    await B.addSub(S.activeCrew, 'shop', { title: e ? `${e} ${t}` : t, price, sellerUid: S.me.uid, createdAt: now() });
    closeModal(); toast('Added to the shop. 🛍️');
  },
  async delOffer(el) { if (await ask({ title: 'Remove this from the shop?', ok: 'Remove', danger: true })) B.delSub(S.activeCrew, 'shop', el.dataset.id); },
  async addPick() {
    const t = $('#qp-t').value.trim(); if (!t) return toast('Type the mission first.');
    const [e2, t2] = splitEmoji(t);
    const pick = { e: $('#qp-e').value.trim() || e2 || '⭐', t: t2 || t, p: clampPts($('#qp-p').value) };
    await saveList('quickPicks', [pick, ...(S.profile.quickPicks || [])]); toast('Quick pick added. ⭐');
  },
  async addReward() {
    const t = $('#rw-t').value.trim(); if (!t) return toast('Type the reward first.');
    const e = $('#rw-e').value.trim(); const r = e ? `${e} ${t}` : t;
    await saveList('rewards', [r, ...(S.profile.rewards || []).filter((x) => x !== r)]); toast('Reward added. 🎁');
  },
  delPick: (el) => saveList('quickPicks', (S.profile.quickPicks || []).filter((_, i) => i !== +el.dataset.v)),
  delReward: (el) => saveList('rewards', (S.profile.rewards || []).filter((_, i) => i !== +el.dataset.v)),
  toggleDefaults: async () => { S.profile.hideDefaults = !S.profile.hideDefaults; await B.saveProfile(S.me.uid, { hideDefaults: S.profile.hideDefaults }); render(); },
  async savePick() {
    const raw = $('#f-title').value.trim(); if (!raw) return toast('Type a mission first, then save it.');
    const [e, t] = splitEmoji(raw);
    const pick = { e: e || '⭐', t: t || raw, p: clampPts($('#f-pts').value) };
    await saveList('quickPicks', [pick, ...(S.profile.quickPicks || []).filter((q) => q.t !== pick.t)], false);
    toast(`Saved "${pick.t}" as a quick pick. ⭐`);
  },
  async saveReward() {
    const r = $('#f-reward').value.trim(); if (!r) return toast('Type a reward first, then save it.');
    await saveList('rewards', [r, ...(S.profile.rewards || []).filter((x) => x !== r)], false);
    toast('Reward saved. 🎁');
  },
  complete: (el) => upd(el.dataset.id, { status: 'review', doneAt: now(), note: '' }).then(() => toast('Nice. Waiting for the OK…')),
  async approve(el) {
    const m = byId(el.dataset.id);
    const awarded = m.due && m.doneAt > m.due ? Math.round(m.points / 2) : m.points;
    await B.approve(S.crew.id, m.id, { status: 'passed', passedAt: now(), awarded, rewardState: m.reward ? 'earned' : 'none' }, applyPass);
    toast(`+${awarded} RP for ${nameOf(m.assigneeUid)}${awarded < m.points ? ' (late: half)' : ''}`);
  },
  async reject(el) {
    const m = byId(el.dataset.id);
    const note = await ask({ title: 'Send it back?', text: `Tell ${nameOf(m.assigneeUid)} what still needs doing.`, input: 'Not done yet.', ok: 'Send back' });
    if (note !== null) upd(m.id, { status: 'active', note: note.trim() || 'Not done yet.', doneAt: null });
  },
  async cancel(el) {
    const m = byId(el.dataset.id); closeModal();
    if (await ask({ title: 'Call off this mission?', text: `"${m.title}" will be deleted.`, ok: 'Call it off', cancel: 'Keep it', danger: true })) B.deleteMission(S.crew.id, m.id);
  },
  claim: (el) => upd(el.dataset.id, { rewardState: 'claimed' }).then(() => toast(`Request sent to ${nameOf(byId(el.dataset.id).giverUid)}.`)),
  deliver: (el) => upd(el.dataset.id, { rewardState: 'delivered' }),
  cal: (el) => { closeModal(); addToCalendar(byId(el.dataset.id)); },
  calPick: (el) => { S.calPref = el.dataset.v; localStorage.setItem('calPref', S.calPref); closeModal(); addToCalendar(byId(el.dataset.id)); },
  calPref: (el) => { S.calPref = el.dataset.v; localStorage.setItem('calPref', S.calPref); render(); },
  exportAll: () => downloadIcs(S.missions.filter((m) => m.assigneeUid === S.me.uid && m.status === 'active' && m.due), 'missions'),
  async removePhoto() { if (await ask({ title: 'Remove your character?', ok: 'Remove', danger: true })) await savePortrait(''); },
  async usePortrait() { if (!pendingPortrait) return; const p = pendingPortrait; pendingPortrait = null; closeModal(); await savePortrait(p); toast('Looking dangerous. 🔥'); },
  async saveNick() {
    const name = $('#nick').value.trim(); if (!name) return;
    await B.savePublic(S.me.uid, { name }); S.profile.name = name; S.profiles[S.me.uid] = { ...S.profiles[S.me.uid], name };
    toast('Saved.'); render();
  },
};

const clampPts = (v) => Math.max(5, Math.min(5000, parseInt(v, 10) || 50));
async function saveList(key, list, rerender = true) {
  list = list.slice(0, MAX_CUSTOM);
  S.profile[key] = list; await B.saveProfile(S.me.uid, { [key]: list });
  if (rerender) render();
}
async function savePortrait(portrait) {
  const pv = portrait ? now() : 0;
  await B.savePortrait(S.me.uid, portrait);
  try { localStorage.setItem('pt-' + S.me.uid, JSON.stringify({ v: pv, img: portrait })); } catch { /* ignore */ }
  S.profiles[S.me.uid] = { ...S.profiles[S.me.uid], pv, portrait };
  await B.savePublic(S.me.uid, { pv });
  S.crew ? render() : renderCrewSetup();
}
let pendingPortrait = null;
document.addEventListener('change', async (e) => {
  if (!['photoIn', 'photoIn2'].includes(e.target.id) || !e.target.files[0]) return;
  const file = e.target.files[0]; e.target.value = '';
  openSheet(`<div style="text-align:center"><h2 class="grad-text">Creating character…</h2>
    <p class="muted small">Painting you into the sunset. The first time takes a few seconds.</p><div class="loading" style="margin:40px 0;font-size:28px">🎨</div></div>`);
  try {
    const { makeCharacter } = await import('./character.js');
    const r = await makeCharacter(file, { width: 480, height: 600 });
    pendingPortrait = r.dataUrl;
    openSheet(`<div style="text-align:center">
      <h2 class="grad-text">Your character</h2>
      <img src="${r.dataUrl}" alt="" class="portrait" style="width:min(70vw,300px);height:auto;transform:rotate(-2deg);margin:14px 0 6px">
      <div class="display grad-text" style="font-size:26px;margin:10px 0 4px">${esc(S.profile?.name || '')} will appreciate this.</div>
      ${r.segmented ? '' : '<p class="small muted">Couldn\'t cut out the background on this one. Try a photo with a plain wall behind you.</p>'}
      <div class="actions" style="justify-content:center">
        <button class="btn primary big" data-a="usePortrait">🔥 Use this</button>
        <label class="btn ghost big" for="photoIn2">Try another</label><input type="file" id="photoIn2" accept="image/*" hidden>
      </div></div>`);
  } catch (err) { closeModal(); toast('Could not create character: ' + err.message); }
});
document.addEventListener('submit', (e) => { if (e.target.id === 'emailForm') submitEmail(e); });
document.addEventListener('click', (e) => {
  if (e.target.id === 'overlay' || e.target.closest('#overlay')) { $('#overlay').hidden = true; return; }
  if (e.target.id === 'modal') return closeModal();
  if (e.target.closest('a[href], label[for]')) return; // links & file pickers behave normally
  const el = e.target.closest('[data-a]');
  if (!el) return;
  const fn = ACTIONS[el.dataset.a];
  if (fn) { e.preventDefault(); Promise.resolve(fn(el)).catch((err) => toast(err.message)); }
});
// Keep countdowns fresh, but never while someone is typing or a sheet/dialog is open.
/* Pick up new versions by itself: iPhone keeps a home-screen app frozen in memory, so "reopening" it can run
   yesterday's code. Whenever the app comes back to the screen, check whether app.js changed and reload if so. */
const appTag = async () => { try { const r = await fetch('app.js', { method: 'HEAD', cache: 'no-store' }); return r.ok ? (r.headers.get('etag') || r.headers.get('last-modified')) : null; } catch { return null; } };
let loadedTag = null; appTag().then((t) => { loadedTag = t; });
async function checkForUpdate() {
  if (DEMO || !loadedTag || !navigator.onLine) return;
  const t = await appTag();
  const busy = !$('#modal').hidden || document.querySelector('.ask-wrap') || ['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName);
  if (t && t !== loadedTag && !busy) location.reload();
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') checkForUpdate(); });
setInterval(checkForUpdate, 10 * 60e3);
setInterval(() => { if ($('#modal').hidden && !document.querySelector('.ask-wrap') && S.crew && !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)) render(); }, 60e3);

if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
boot();
