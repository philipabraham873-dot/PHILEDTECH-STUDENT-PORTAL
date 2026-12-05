// netlify/functions/verify-login.js   (hardened version)
//
// Verifies Staff ID+PIN / Student ID+password / Admin Key login server-side,
// then mints a Firebase custom auth token carrying the school's syncCode and
// the caller's role as claims. Firestore rules read those claims.
//
// What changed from the previous version
//   1. The ADMIN login no longer accepts the Portal/Sync Code as its
//      credential once a school has an Admin Key. The Portal Code is shared
//      with every teacher, so before this anyone holding it could ask this
//      function for an "admin" token and bypass every Firestore rule.
//   2. New action "set-admin-key" creates or changes a school's Admin Key.
//      First-time creation needs the SETUP_TOKEN Netlify environment variable
//      (only you know it). Changing it later needs the current Admin Key.
//   3. Failed-attempt counting is atomic and happens BEFORE the secret is
//      checked, so many parallel guesses can no longer slip past the limit.
//      Each account has its own small document (no shared hot spot).
//   4. Secrets are compared in constant time and capped in length.
//
// Environment variables (Netlify > Site configuration > Environment variables)
//   FIREBASE_SERVICE_ACCOUNT  full JSON of the Firebase service account key
//   SETUP_TOKEN               long random string; needed to create a school's
//                             first Admin Key (keep it secret)
//   ALLOW_LEGACY_ADMIN        "true" (default) = a school that has NOT set an
//                             Admin Key yet can still connect with its Portal
//                             Code, as before. Set to "false" once every school
//                             you run has an Admin Key.
//
// Server-only storage (clients can never read or write these paths because
// your Firestore rules only match /schools/{code}/data/{doc}):
//   schools/{code}/private/admin            { keyHash, keySalt, updatedAt }
//   schools/{code}/loginAttempts/{account}  { count, windowStart, lockedUntil }

const crypto = require("crypto");
const admin = require("firebase-admin");

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT))
  });
}
const db = admin.firestore();

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

// Must match the browser's Web Crypto PBKDF2 params exactly:
// PBKDF2-HMAC-SHA256, 210,000 iterations, 256-bit (32-byte) output.
const PBKDF2_ITERATIONS = 210000;

function pbkdf2Hex(secret, saltBuf) {
  return crypto.pbkdf2Sync(String(secret), saltBuf, PBKDF2_ITERATIONS, 32, "sha256").toString("hex");
}

function safeEqualText(a, b) {
  const x = Buffer.from(String(a), "utf8");
  const y = Buffer.from(String(b), "utf8");
  if (x.length !== y.length) return false;
  return crypto.timingSafeEqual(x, y);
}

function verifyPbkdf2(secret, saltHex, expectedHashHex) {
  if (!saltHex || !expectedHashHex) return false;
  return safeEqualText(pbkdf2Hex(secret, Buffer.from(saltHex, "hex")), expectedHashHex);
}

function newHash(secret) {
  const salt = crypto.randomBytes(16);
  return { hash: pbkdf2Hex(secret, salt), salt: salt.toString("hex") };
}

// ===== Brute-force lockout =====
// One small document per account. Every attempt is counted atomically BEFORE
// the secret is checked; a correct login clears the counter. 5 tries per 15
// minutes, then that account is locked for 15 minutes.
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 15 * 60 * 1000;
const LOCK_MS = 15 * 60 * 1000;

function attemptRef(syncCode, key) {
  return db.collection("schools").doc(syncCode).collection("loginAttempts").doc(encodeURIComponent(key));
}

// Returns 0 when the attempt may go ahead, otherwise the seconds still locked.
async function reserveAttempt(syncCode, key) {
  const ref = attemptRef(syncCode, key);
  return db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const now = Date.now();
    let e = snap.exists ? snap.data() : null;
    if (e && e.lockedUntil && now < e.lockedUntil) {
      return Math.ceil((e.lockedUntil - now) / 1000);
    }
    if (!e || !e.windowStart || now - e.windowStart > WINDOW_MS) {
      e = { count: 0, windowStart: now, lockedUntil: 0 };
    }
    e.count += 1;
    if (e.count > MAX_ATTEMPTS) {
      e.lockedUntil = now + LOCK_MS;
      tx.set(ref, e);
      return Math.ceil(LOCK_MS / 1000);
    }
    tx.set(ref, e);
    return 0;
  });
}

async function clearAttempts(syncCode, key) {
  try {
    await attemptRef(syncCode, key).delete();
  } catch (err) {
    console.error("clearAttempts failed (non-fatal):", err);
  }
}

function json(statusCode, obj) {
  return { statusCode, headers: CORS_HEADERS, body: JSON.stringify(obj) };
}

function lockedResponse(seconds) {
  const minutes = Math.ceil(seconds / 60);
  return json(429, { error: `Too many incorrect attempts. Try again in about ${minutes} minute${minutes === 1 ? "" : "s"}.` });
}

function clientIp(event) {
  const h = event.headers || {};
  return String(h["x-nf-client-connection-ip"] || h["client-ip"] || (h["x-forwarded-for"] || "").split(",")[0] || "unknown").trim();
}

exports.handler = async (event) => {
  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers: CORS_HEADERS, body: "" };
  }
  if (event.httpMethod !== "POST") {
    return json(405, { error: "Method not allowed." });
  }

  let body;
  try {
    body = JSON.parse(event.body || "{}");
  } catch {
    return json(400, { error: "Invalid request body." });
  }

  const { syncCode, actorType, id, secret, newKey } = body;
  if (!syncCode || !actorType || !secret) {
    return json(400, { error: "Missing required fields." });
  }
  if (typeof syncCode !== "string" || syncCode.length > 60 || syncCode.includes("/")) {
    return json(400, { error: "Invalid Portal Code." });
  }
  if (String(secret).length > 200) {
    return json(400, { error: "Invalid credentials." });
  }
  if ((actorType === "teacher" || actorType === "student") && (!id || String(id).length > 60)) {
    return json(400, { error: "Missing required fields." });
  }

  try {
    const schoolRef = db.collection("schools").doc(syncCode);
    const dataRef = schoolRef.collection("data");
    const adminKeyRef = schoolRef.collection("private").doc("admin");

    // ---- Admin device --------------------------------------------------
    if (actorType === "admin") {
      // Per account AND per caller address: the Admin Key is long, so guessing
      // is hopeless, and this stops a stranger locking the real admin out.
      const lockKey = "admin:" + clientIp(event);
      const lockedFor = await reserveAttempt(syncCode, lockKey);
      if (lockedFor > 0) return lockedResponse(lockedFor);

      const keySnap = await adminKeyRef.get();
      let ok = false;
      if (keySnap.exists && keySnap.data().keyHash) {
        // This school has an Admin Key: the Portal Code alone is NOT enough.
        ok = verifyPbkdf2(secret, keySnap.data().keySalt, keySnap.data().keyHash);
      } else if (process.env.ALLOW_LEGACY_ADMIN !== "false") {
        // Transition mode for schools that have not set an Admin Key yet.
        ok = safeEqualText(secret, syncCode);
      } else {
        return json(401, {
          error: "This school has no Admin Key yet. Create one in Settings > Multi-Device Sync.",
          code: "admin_key_required"
        });
      }
      if (!ok) {
        return json(401, {
          error: keySnap.exists ? "Incorrect Admin Key." : "Incorrect Portal/Sync Code.",
          code: keySnap.exists ? "admin_key_required" : undefined
        });
      }
      await clearAttempts(syncCode, lockKey);
      const token = await admin.auth().createCustomToken("admin-" + syncCode, {
        schoolCode: syncCode,
        role: "admin"
      });
      return json(200, { token });
    }

    // ---- Create / change the Admin Key ---------------------------------
    // secret = the SETUP_TOKEN (first time) or the current Admin Key (change).
    if (actorType === "set-admin-key") {
      if (typeof newKey !== "string" || newKey.length < 12 || newKey.length > 200) {
        return json(400, { error: "The new Admin Key must be at least 12 characters." });
      }
      const lockKey = "setkey:" + clientIp(event);
      const lockedFor = await reserveAttempt(syncCode, lockKey);
      if (lockedFor > 0) return lockedResponse(lockedFor);

      const keySnap = await adminKeyRef.get();
      let ok = false;
      if (keySnap.exists && keySnap.data().keyHash) {
        ok = verifyPbkdf2(secret, keySnap.data().keySalt, keySnap.data().keyHash);
      } else {
        const setup = process.env.SETUP_TOKEN;
        if (!setup || setup.length < 16) {
          // Not a secret: tells the owner the server setup is incomplete.
          return json(503, { error: "The server has no valid SETUP_TOKEN yet (it must exist and be at least 16 characters). Add or fix it in Netlify > Environment variables, then deploy the site again." });
        }
        ok = safeEqualText(secret, setup);
      }
      if (!ok) {
        return json(401, { error: keySnap.exists ? "Current Admin Key is incorrect." : "Setup token is incorrect." });
      }
      const { hash, salt } = newHash(newKey);
      await adminKeyRef.set({ keyHash: hash, keySalt: salt, updatedAt: admin.firestore.FieldValue.serverTimestamp() });
      await clearAttempts(syncCode, lockKey);
      return json(200, { ok: true });
    }

    // ---- Sign everyone out ----------------------------------------------
    // Needs the Admin Key. Cancels the logins of this school's admin devices
    // and all staff, so anything issued earlier (for example by someone who
    // used the old Portal-Code-only admin login) stops working within the hour.
    // Staff and the admin simply log in again.
    if (actorType === "revoke-sessions") {
      const lockKey = "revoke:" + clientIp(event);
      const lockedFor = await reserveAttempt(syncCode, lockKey);
      if (lockedFor > 0) return lockedResponse(lockedFor);

      const keySnap = await adminKeyRef.get();
      if (!keySnap.exists || !keySnap.data().keyHash ||
          !verifyPbkdf2(secret, keySnap.data().keySalt, keySnap.data().keyHash)) {
        return json(401, { error: "Incorrect Admin Key." });
      }
      await clearAttempts(syncCode, lockKey);
      const acctSnap = await dataRef.doc("teacherAccounts").get();
      const accounts = acctSnap.exists ? (acctSnap.data().teacherAccounts || []) : [];
      const uids = ["admin-" + syncCode].concat(accounts.map(t => "teacher-" + syncCode + "-" + t.id));
      let revoked = 0;
      await Promise.all(uids.map(uid =>
        admin.auth().revokeRefreshTokens(uid).then(() => { revoked++; }).catch(() => {})
      ));
      return json(200, { ok: true, revoked });
    }

    // ---- Teacher / leadership / bursar ---------------------------------
    // Verified against the hashed PIN stored in teacherAccounts. Falls back to
    // legacy plaintext PINs and migrates them to a hash on success.
    if (actorType === "teacher") {
      const lockKey = "teacher:" + id;
      const lockedFor = await reserveAttempt(syncCode, lockKey);
      if (lockedFor > 0) return lockedResponse(lockedFor);

      const acctRef = dataRef.doc("teacherAccounts");
      const acctSnap = await acctRef.get();
      const accounts = acctSnap.exists ? (acctSnap.data().teacherAccounts || []) : [];
      const teacher = accounts.find(t => t.id === id);
      if (!teacher) {
        return json(401, { error: "Incorrect Staff ID or PIN." });
      }
      let verified = false;
      if (teacher.pinHash && teacher.pinSalt) {
        verified = verifyPbkdf2(secret, teacher.pinSalt, teacher.pinHash);
      } else if (teacher.pin !== undefined && safeEqualText(secret, teacher.pin)) {
        verified = true;
        const { hash, salt } = newHash(secret);
        teacher.pinHash = hash;
        teacher.pinSalt = salt;
        delete teacher.pin;
        await acctRef.set({ teacherAccounts: accounts }, { merge: true });
      }
      if (!verified) {
        return json(401, { error: "Incorrect Staff ID or PIN." });
      }
      await clearAttempts(syncCode, lockKey);
      const token = await admin.auth().createCustomToken("teacher-" + syncCode + "-" + id, {
        schoolCode: syncCode,
        role: teacher.role || "teacher",
        staffId: id
      });
      return json(200, { token });
    }

    // ---- Student -------------------------------------------------------
    if (actorType === "student") {
      const lockKey = "student:" + id;
      const lockedFor = await reserveAttempt(syncCode, lockKey);
      if (lockedFor > 0) return lockedResponse(lockedFor);

      const coreRef = dataRef.doc("core");
      const coreSnap = await coreRef.get();
      const coreData = coreSnap.exists ? coreSnap.data() : {};
      const students = coreData.students || [];
      const student = students.find(s => s.id === id);
      if (!student) {
        return json(401, { error: "Incorrect Student ID or password." });
      }
      let verified = false;
      if (student.passwordHash && student.passwordSalt) {
        verified = verifyPbkdf2(secret, student.passwordSalt, student.passwordHash);
      } else if (student.password !== undefined && safeEqualText(secret, student.password)) {
        verified = true;
        const { hash, salt } = newHash(secret);
        student.passwordHash = hash;
        student.passwordSalt = salt;
        delete student.password;
        await coreRef.set({ students }, { merge: true });
      }
      if (!verified) {
        return json(401, { error: "Incorrect Student ID or password." });
      }
      await clearAttempts(syncCode, lockKey);
      const token = await admin.auth().createCustomToken("student-" + syncCode + "-" + id, {
        schoolCode: syncCode,
        role: "student",
        studentId: id
      });
      return json(200, { token });
    }

    return json(400, { error: "Unknown login type." });
  } catch (err) {
    console.error(err);
    return json(500, { error: "Server error. Try again." });
  }
};
