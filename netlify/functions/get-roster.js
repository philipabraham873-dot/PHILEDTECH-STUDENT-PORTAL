// netlify/functions/get-roster.js
//
// Returns the staff roster (names, roles, assignments) for a signed-in
// teacher/leadership/bursar session, WITHOUT the PIN hash/salt fields.
//
// Why this exists: the Teachers Portal used to read the whole
// `teacherAccounts` Firestore document straight from the client to show
// names, roles and class assignments. That document also holds every staff
// member's PIN hash and salt, so every teacher's browser received the
// Principal's hash along with everyone else's. This function fetches the
// same document with the admin SDK (server-side, bypasses no rule) and
// strips the secret fields before sending anything to the browser.
//
// The caller must present a valid Firebase ID token (from signing in via
// verify-login's custom token) whose schoolCode claim matches syncCode. That
// proves they are a real signed-in staff member of this school — not proof
// of which staff member, since this data has nothing in it worth hiding
// between teachers once the PIN fields are gone.
//
// Env vars needed: FIREBASE_SERVICE_ACCOUNT (same as your other functions).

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
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(statusCode, obj) {
  return { statusCode, headers: CORS_HEADERS, body: JSON.stringify(obj) };
}

// Fields that must never leave this function.
const SECRET_FIELDS = ["pin", "pinHash", "pinSalt"];

function stripSecrets(teacher) {
  const copy = Object.assign({}, teacher);
  SECRET_FIELDS.forEach(f => delete copy[f]);
  return copy;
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

  const { syncCode } = body;
  const authHeader = (event.headers && (event.headers.authorization || event.headers.Authorization)) || "";
  const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";

  if (!syncCode || !idToken) {
    return json(400, { error: "Missing required fields." });
  }

  let decoded;
  try {
    decoded = await admin.auth().verifyIdToken(idToken);
  } catch (err) {
    return json(401, { error: "Session expired. Please log in again." });
  }

  if (decoded.schoolCode !== syncCode) {
    return json(403, { error: "This session is not for this school." });
  }
  const staffRoles = ["admin", "principal", "vice_principal", "head_teacher", "teacher", "bursar"];
  if (!staffRoles.includes(decoded.role)) {
    return json(403, { error: "Not authorized." });
  }

  try {
    const acctRef = db.collection("schools").doc(syncCode).collection("data").doc("teacherAccounts");
    const snap = await acctRef.get();
    const accounts = snap.exists ? (snap.data().teacherAccounts || []) : [];
    return json(200, { teacherAccounts: accounts.map(stripSecrets) });
  } catch (err) {
    console.error(err);
    return json(500, { error: "Server error. Try again." });
  }
};
