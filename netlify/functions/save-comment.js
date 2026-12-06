// netlify/functions/save-comment.js
//
// Saves one student's Class Teacher or Head Teacher/Principal comment.
// Replaces a direct client write to the shared `comments` document, which let
// ANY signed-in teacher overwrite ANY student's comment (including faking
// the Principal's), because Firestore rules can only allow or deny write
// access to the whole document, not to one student's one slot inside it.
//
// This function re-derives, server-side, which single slot (if any) the
// calling teacher is allowed to touch for the named student — using the
// SAME rule the Teachers Portal UI uses (myCommentRole in teacher_new.html)
// — and only ever merges that one slot. It also stamps `by`/`byId` itself
// from the verified session, instead of trusting whatever name the client
// sends, so a comment can no longer be attributed to someone else.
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

// Mirrors isPrimarySection(cls) in both portals.
const EARLY_YEARS_RX = /^\s*(creche|crèche|prep(?:aratory)?(?![a-z])|day\s?care|play\s?group|pre[\s-]?(nursery|school|k)|kg(?![a-z])|k\.g|kindergarten|reception|nursery|primary|pry(?![a-z])|basic\s*[1-6](?!\d)|grade\s*[1-6](?!\d))/i;
function isPrimarySection(cls) { return EARLY_YEARS_RX.test(String(cls || "")); }

// Mirrors myCommentRole(cls) in teacher_new.html, but takes the teacher
// record as an argument instead of reading a global.
function commentRoleFor(teacher, cls, stream) {
  const r = teacher.role;
  if (r === "head_teacher") return isPrimarySection(cls) ? "principal" : null;
  if (r === "principal") return isPrimarySection(cls) ? null : "principal";
  if (["admin", "vice_principal", "bursar", "head_teacher", "principal"].includes(r)) return null;
  // The Teachers Portal UI only ever lets a class teacher OPEN a comment
  // box for their own class, so it never checked the class matched here —
  // it didn't need to. A direct request to this function is not limited by
  // that UI, so here it must actually be checked against the student's
  // own class (and stream, since two classes can share a plain name).
  if (!teacher.classTeacherOf) return null;
  const want = String(teacher.classTeacherOf);
  const got = stream ? `${cls}|${stream}` : String(cls);
  return (want === String(cls) || want === got) ? "classTeacher" : null;
}

function commentsKey(term, session) {
  return String(term).replace(/\s+/g, "") + "_" + String(session).replace(/\//g, "-");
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

  const { syncCode, studentId, term, session, text } = body;
  const authHeader = (event.headers && (event.headers.authorization || event.headers.Authorization)) || "";
  const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";

  if (!syncCode || !studentId || !term || !session || !idToken) {
    return json(400, { error: "Missing required fields." });
  }
  if (typeof text === "string" && text.length > 1000) {
    return json(400, { error: "Comment is too long." });
  }

  let decoded;
  try {
    decoded = await admin.auth().verifyIdToken(idToken);
  } catch {
    return json(401, { error: "Session expired. Please log in again." });
  }
  if (decoded.schoolCode !== syncCode || !decoded.staffId) {
    return json(403, { error: "Not authorized." });
  }

  try {
    const dataRef = db.collection("schools").doc(syncCode).collection("data");

    const [acctSnap, coreSnap] = await Promise.all([
      dataRef.doc("teacherAccounts").get(),
      dataRef.doc("core").get()
    ]);
    const accounts = acctSnap.exists ? (acctSnap.data().teacherAccounts || []) : [];
    const teacher = accounts.find(t => t.id === decoded.staffId);
    if (!teacher) return json(403, { error: "Staff record not found." });

    const students = coreSnap.exists ? (coreSnap.data().students || []) : [];
    const student = students.find(s => s.id === studentId);
    if (!student) return json(404, { error: "Student not found." });

    const role = commentRoleFor(teacher, student.className, student.stream);
    if (!role) {
      return json(403, { error: "You are not assigned to comment on this student." });
    }

    const key = commentsKey(term, session);
    const trimmed = typeof text === "string" ? text.trim() : "";
    const entry = trimmed
      ? { text: trimmed, by: teacher.name, byId: teacher.id, at: new Date().toISOString() }
      : admin.firestore.FieldValue.delete(); // blank clears this one slot

    await dataRef.doc("comments").set({
      comments: { [key]: { [studentId]: { [role]: entry } } },
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedBy: "teacher_" + teacher.id
    }, { merge: true });

    return json(200, {
      success: true,
      role,
      entry: trimmed ? { text: trimmed, by: teacher.name, byId: teacher.id } : null
    });
  } catch (err) {
    console.error(err);
    return json(500, { error: "Server error. Try again." });
  }
};
