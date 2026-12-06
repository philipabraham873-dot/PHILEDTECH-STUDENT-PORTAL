// netlify/functions/get-my-results.js
//
// Returns ONLY the logged-in student's own data, plus a small set of
// precomputed class-ranking numbers (position, out-of, highest/lowest-in-
// class per subject) for terms the school has published.
//
// Why this exists: the Student Portal used to read the whole `core` and
// `fees` Firestore documents straight from the client to compute class rank
// — which meant every student's browser downloaded every OTHER student's
// scores and fee balance too, just to work out one student's position. This
// function does that same ranking math server-side (it has to read the
// whole roster to do it) and sends back only the resulting NUMBERS: a
// position, an "out of", a highest/lowest score per subject. No other
// student's name, ID, score list or fee balance ever leaves the server.
//
// This mirrors the exact ranking rules already used by the Student Portal
// and admin app (same tie-break, same subject pool rules, same core/elective
// handling) so the numbers it returns match what those already show.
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

const DEFAULT_SESSION = "2025/2026";

// ===== Ported, unchanged, from student_new.html / work.html so the numbers
// this returns always match what the portals already compute. =====

function classUsesStreams(cls) { return cls.startsWith("SSS2") || cls.startsWith("SSS3"); }

function classSubjectKey(cls, stream) {
  if (classUsesStreams(cls) && stream) return `${cls}|${stream}`;
  if (/^JSS[123]/.test(cls)) return cls.slice(0, 4);
  return cls;
}

const subjectStructure = {
  Primary: ["Mathematics","English Studies","Basic Science and Technology","National Values Education","Cultural and Creative Arts","Quantitative Reasoning","Verbal Reasoning","Christian Religious Studies","Handwriting"],
  JSS: ["Mathematics","English","Basic Science","Digital Tech","CCA","National Value","CRS","History","Business Studies","PHE","Prevocational Studies"],
  SSS: ["Mathematics","English","Civic Education","Further Math","Computer"],
  SSS_Science: ["Physics","Chemistry","Biology","Agricultural Science"],
  SSS_Art: ["Literature in English","Government","History","CRK","IRK","Fine Art"],
  SSS_Commercial: ["Government","Economics","Commerce","Financial Accounting","Office Practice"]
};

function getSubjectsForClassStream(cls, stream, classSubjects) {
  const key = classSubjectKey(cls, stream);
  if (classSubjects[key] && classSubjects[key].length) return classSubjects[key];
  let defaults;
  if (!classUsesStreams(cls)) {
    defaults = cls.startsWith("JSS") ? subjectStructure.JSS
      : (cls.startsWith("Primary") || cls.startsWith("Nursery")) ? subjectStructure.Primary
      : subjectStructure.SSS;
  } else if (stream === "Science") { defaults = [...subjectStructure.SSS, ...subjectStructure.SSS_Science]; }
  else if (stream === "Art") { defaults = [...subjectStructure.SSS, ...subjectStructure.SSS_Art]; }
  else if (stream === "Commercial") { defaults = [...subjectStructure.SSS, ...subjectStructure.SSS_Commercial]; }
  else { defaults = subjectStructure.SSS; }
  return defaults;
}

const CORE_SUBJECT_RX = /^(mathematics|maths?|english( studies| language)?|civic education)$/i;
function isCoreSubject(cls, sub, stream, classCore) {
  const ck = classSubjectKey(cls, stream);
  if (Array.isArray(classCore[ck])) return classCore[ck].includes(sub);
  if (!/^SSS/.test(cls)) return true;
  return CORE_SUBJECT_RX.test(String(sub).trim());
}

function getSubjectsForClass(stu, classSubjects, classCore) {
  const skip = Array.isArray(stu.skipSubjects) ? stu.skipSubjects : [];
  return getSubjectsForClassStream(stu.className, stu.stream, classSubjects)
    .filter(sub => isCoreSubject(stu.className, sub, stu.stream, classCore) || !skip.includes(sub));
}

function sameTermSession(rec, term, session) {
  return rec.term === term && (rec.session || DEFAULT_SESSION) === session;
}

function computeRanks(sortedList) {
  let rank = 1;
  return sortedList.map((r, i) => {
    if (i > 0) {
      const prev = sortedList[i - 1];
      const tied = parseFloat(r.total) === parseFloat(prev.total) && parseFloat(r.avg) === parseFloat(prev.avg);
      if (!tied) rank = i + 1;
    }
    return rank;
  });
}

function ordinal(n) {
  const s = ["th", "st", "nd", "rd"], v = n % 100;
  return n + (s[(v - 20) % 10] || s[v] || s[0]);
}

const EARLY_YEARS_RX = /^\s*(creche|crèche|prep(?:aratory)?(?![a-z])|day\s?care|play\s?group|pre[\s-]?(nursery|school|k)|kg(?![a-z])|k\.g|kindergarten|reception|nursery|primary|pry(?![a-z])|basic\s*[1-6](?!\d)|grade\s*[1-6](?!\d))/i;

function attendanceDayRecord(attendance, date, currentTerm, currentSession) {
  const rec = attendance[date];
  if (!rec) return null;
  if (rec.marks) return rec;
  return { term: currentTerm, session: currentSession, marks: rec };
}

function attendanceStatsFor(attendance, classStudentIds, term, session, currentTerm, currentSession) {
  const ids = new Set(classStudentIds);
  let daysOpened = 0;
  const presentCount = {};
  classStudentIds.forEach(id => presentCount[id] = 0);
  Object.keys(attendance).forEach(date => {
    const rec = attendanceDayRecord(attendance, date, currentTerm, currentSession);
    if (!rec || rec.term !== term || (rec.session || DEFAULT_SESSION) !== session) return;
    const markedForClass = Object.keys(rec.marks).some(id => ids.has(id));
    if (!markedForClass) return;
    daysOpened++;
    classStudentIds.forEach(id => {
      const st = rec.marks[id];
      if (st === "Present" || st === "Late") presentCount[id]++;
    });
  });
  return { daysOpened, presentCount };
}

function attendanceForReport(stuId, term, session, rem, attRaw, manualMap) {
  const has = v => v !== undefined && v !== null && String(v).trim() !== "";
  const m = (manualMap && manualMap[term + "|" + session]) || {};
  const opened = has(rem && rem.timesOpened) ? rem.timesOpened : (has(m.opened) ? m.opened : (attRaw.daysOpened || ""));
  const present = has(rem && rem.timesPresent) ? rem.timesPresent : (attRaw.daysOpened ? (attRaw.presentCount[stuId] || 0) : "");
  return { daysOpened: opened, timesPresent: present };
}

const TERM_ORDER = ["1st Term", "2nd Term", "3rd Term"];

function studentPercentageForTerm(student, scores, classSubjects, classCore, term, session) {
  const subs = getSubjectsForClass(student, classSubjects, classCore);
  const scs = scores.filter(sc => sc.studentId === student.id && sameTermSession(sc, term, session) && subs.includes(sc.subject));
  if (!scs.length) return null;
  const total = scs.reduce((a, b) => a + (parseFloat(b.total) || 0), 0);
  return (total / (subs.length * 100)) * 100;
}

function cumulativeAverageForTerm(student, scores, classSubjects, classCore, term, session, enabled) {
  if (!enabled) return null;
  const idx = TERM_ORDER.indexOf(term);
  if (idx <= 0) return null;
  const termsSoFar = TERM_ORDER.slice(0, idx + 1);
  const pcts = termsSoFar.map(t => studentPercentageForTerm(student, scores, classSubjects, classCore, t, session)).filter(p => p !== null);
  if (!pcts.length) return null;
  return { value: pcts.reduce((a, b) => a + b, 0) / pcts.length, termsIncluded: termsSoFar.filter(t => studentPercentageForTerm(student, scores, classSubjects, classCore, t, session) !== null) };
}

// ===== The one computation that needs the whole class — kept entirely on
// the server. Returns only numbers, never another student's record. =====
function classAggregateFor(student, allStudents, allScores, classSubjects, classCore, term, session) {
  const isSenior = student.className.startsWith("SSS");
  const classStudents = allStudents.filter(s =>
    s.className === student.className &&
    (!classUsesStreams(student.className) || !student.stream || s.stream === student.stream)
  );

  const ranked = classStudents.map(s => {
    const sSubs = getSubjectsForClass(s, classSubjects, classCore);
    const sScores = allScores.filter(sc => sc.studentId === s.id && sameTermSession(sc, term, session) && sSubs.includes(sc.subject));
    const total = sScores.reduce((a, b) => a + (parseFloat(b.total) || 0), 0);
    return { id: s.id, total, avg: sSubs.length > 0 ? total / sSubs.length : 0 };
  }).sort((a, b) => isSenior ? (b.avg - a.avg || b.total - a.total) : (b.total - a.total));

  const myIdx = ranked.findIndex(r => r.id === student.id);
  const position = myIdx === -1 ? null : computeRanks(ranked)[myIdx];

  const mySubs = getSubjectsForClass(student, classSubjects, classCore);
  const subjectPositions = {};
  mySubs.forEach(sub => {
    const subRanked = classStudents.map(s => {
      const sc = allScores.find(x => x.studentId === s.id && x.subject === sub && sameTermSession(x, term, session));
      return { id: s.id, total: sc ? (parseFloat(sc.total) || 0) : null };
    }).filter(r => r.total !== null).sort((a, b) => b.total - a.total);
    const idx = subRanked.findIndex(r => r.id === student.id);
    const highest = subRanked.length ? subRanked[0].total : null;
    const lowest = subRanked.length ? subRanked[subRanked.length - 1].total : null;
    let pos = null;
    if (idx !== -1) {
      const myTotal = subRanked[idx].total;
      const ahead = subRanked.filter(r => r.total > myTotal).length;
      pos = ordinal(ahead + 1);
    }
    subjectPositions[sub] = { highest, lowest, position: pos };
  });

  return {
    classSize: classStudents.length,
    position,
    outOf: ranked.length,
    subjectPositions,
    classStudentIds: classStudents.map(s => s.id) // used only inside this function's own attendance calc below
  };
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
  } catch {
    return json(401, { error: "Session expired. Please log in again." });
  }
  if (decoded.schoolCode !== syncCode || decoded.role !== "student" || !decoded.studentId) {
    return json(403, { error: "Not authorized." });
  }
  const studentId = decoded.studentId;

  try {
    const dataRef = db.collection("schools").doc(syncCode).collection("data");
    const [coreSnap, settingsSnap, subjectsSnap, feesSnap, attendanceSnap] = await Promise.all([
      dataRef.doc("core").get(),
      dataRef.doc("settings").get(),
      dataRef.doc("subjects").get(),
      dataRef.doc("fees").get(),
      dataRef.doc("attendance").get()
    ]);
    if (!coreSnap.exists) return json(404, { error: "School data not found." });

    const core = coreSnap.data() || {};
    const settings = settingsSnap.exists ? settingsSnap.data() : {};
    const subjectsDoc = subjectsSnap.exists ? subjectsSnap.data() : {};
    const feesDoc = feesSnap.exists ? feesSnap.data() : {};
    const attendanceDoc = attendanceSnap.exists ? (attendanceSnap.data().attendance || {}) : {};

    const allStudents = core.students || [];
    const student = allStudents.find(s => s.id === studentId);
    if (!student) return json(404, { error: "Student record not found." });

    const allScores = core.scores || [];
    const classSubjects = subjectsDoc.classSubjects || {};
    const classCore = subjectsDoc.classCore || {};
    const currentTerm = settings.currentTerm || "";
    const currentSession = settings.currentSession || "";
    const resultsPublished = settings.resultsPublished || {};
    const cumulativeEnabled = !!settings.cumulativeAverageEnabled;
    const manualTermAttendance = settings.manualTermAttendance || {};

    const myScores = allScores.filter(sc => sc.studentId === studentId);
    const myRemarks = (core.remarks || []).filter(r => r.studentId === studentId);
    const mySkills = (core.skills || []).filter(sk => sk.studentId === studentId);

    // One aggregate bundle per (term, session) this student has a score in —
    // but only for terms the school has actually published, so a student
    // can't fish for next term's rank before it's released.
    const termSessionKeys = new Set();
    myScores.forEach(sc => termSessionKeys.add((sc.term || "") + "|" + (sc.session || DEFAULT_SESSION)));
    if (currentTerm && currentSession) termSessionKeys.add(currentTerm + "|" + currentSession);

    const results = {};
    termSessionKeys.forEach(key => {
      const [term, session] = key.split("|");
      if (!term || !resultsPublished[key]) return;
      const agg = classAggregateFor(student, allStudents, allScores, classSubjects, classCore, term, session);
      const attRaw = attendanceStatsFor(attendanceDoc, agg.classStudentIds, term, session, currentTerm, currentSession);
      const rem = myRemarks.find(r => sameTermSession(r, term, session)) || {};
      const attStats = attendanceForReport(studentId, term, session, rem, attRaw, manualTermAttendance);
      const cumAvg = cumulativeAverageForTerm(student, allScores.filter(sc => sc.studentId === studentId), classSubjects, classCore, term, session, cumulativeEnabled);

      results[key] = {
        classSize: agg.classSize,
        position: agg.position,
        outOf: agg.outOf,
        subjectPositions: agg.subjectPositions,
        attendance: attStats,
        cumulativeAverage: cumAvg
      };
    });

    return json(200, {
      student,
      scores: myScores,
      remarks: myRemarks,
      skills: mySkills,
      classSubjects,
      classCore,
      fees: { [studentId]: (feesDoc.fees || {})[studentId] || 0 },
      feeStructure: feesDoc.feeStructure || {},
      discounts: (feesDoc.discounts || {})[studentId] ? { [studentId]: feesDoc.discounts[studentId] } : {},
      results
    });
  } catch (err) {
    console.error(err);
    return json(500, { error: "Server error. Try again." });
  }
};
