// netlify/functions/record-payment.js
//
// Records a fee payment or sets/removes a discount for ONE student.
// Replaces a direct client write to the shared `fees` document, which let
// the bursar role overwrite the WHOLE document from the browser — every
// student's balance and every discount at once — because Firestore rules
// can only allow or deny write access to the whole document.
//
// This function only ever merges one student's payment total or one
// student's discount, inside a transaction, so two payments recorded at the
// same moment (two devices, or a double-click) can't overwrite each other.
// It also re-derives amounts from server-received numbers only, never
// trusting a client-sent "new total".
//
// actions:
//   "payment"  { amount }            adds amount to the student's fees[id]
//   "discount" { amount, reason }    sets (amount>0) or clears (amount===0)
//                                    discounts[id]
//
// Env vars needed: FIREBASE_SERVICE_ACCOUNT.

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

  const { syncCode, studentId, action, amount, reason } = body;
  const authHeader = (event.headers && (event.headers.authorization || event.headers.Authorization)) || "";
  const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";

  if (!syncCode || !studentId || !action || !idToken) {
    return json(400, { error: "Missing required fields." });
  }
  if (!["payment", "discount"].includes(action)) {
    return json(400, { error: "Unknown action." });
  }
  const amt = parseFloat(amount);
  if (isNaN(amt) || amt < 0 || (action === "payment" && amt <= 0)) {
    return json(400, { error: "Enter a valid amount." });
  }
  if (typeof reason === "string" && reason.length > 200) {
    return json(400, { error: "Reason is too long." });
  }

  let decoded;
  try {
    decoded = await admin.auth().verifyIdToken(idToken);
  } catch {
    return json(401, { error: "Session expired. Please log in again." });
  }
  if (decoded.schoolCode !== syncCode) {
    return json(403, { error: "Not authorized." });
  }
  // Only the bursar or leadership record money. Ordinary subject teachers do not.
  const allowed = ["admin", "principal", "vice_principal", "head_teacher", "bursar"];
  if (!allowed.includes(decoded.role)) {
    return json(403, { error: "You are not authorized to record payments." });
  }

  try {
    const dataRef = db.collection("schools").doc(syncCode).collection("data");

    const coreSnap = await dataRef.doc("core").get();
    const students = coreSnap.exists ? (coreSnap.data().students || []) : [];
    if (!students.some(s => s.id === studentId)) {
      return json(404, { error: "Student not found." });
    }

    const feesRef = dataRef.doc("fees");
    const result = await db.runTransaction(async (tx) => {
      const snap = await tx.get(feesRef);
      const data = snap.exists ? snap.data() : {};
      const fees = Object.assign({}, data.fees || {});
      const discounts = Object.assign({}, data.discounts || {});

      let newValue;
      if (action === "payment") {
        fees[studentId] = (fees[studentId] || 0) + amt;
        newValue = fees[studentId];
      } else {
        if (amt === 0) {
          delete discounts[studentId];
          newValue = 0;
        } else {
          discounts[studentId] = { amount: amt, reason: (reason || "").trim() };
          newValue = amt;
        }
      }

      tx.set(feesRef, {
        fees,
        discounts,
        feeStructure: data.feeStructure || {},
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        updatedBy: (decoded.role === "bursar" ? "bursar_" : "staff_") + (decoded.staffId || decoded.uid)
      }, { merge: true });

      return newValue;
    });

    return json(200, { success: true, action, studentId, value: result });
  } catch (err) {
    console.error(err);
    return json(500, { error: "Server error. Try again." });
  }
};
