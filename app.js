// ======================================================
// SCHOOL REGISTRATION WEBSITE
// CLOUDFLARE WORKERS BACKEND
// No Puter, subscriptions, trials, payments or expiry.
// ======================================================

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    }
  });

const P = "schoolreg:";

const clean = (v, max = 150) =>
  String(v ?? "")
    .replace(/[\u0000-\u001f<>]/g, "")
    .trim()
    .slice(0, max);

const normReg = v =>
  String(v ?? "").trim().toUpperCase().replace(/\s+/g, "");

const REG_RE = /^[A-Z0-9][A-Z0-9-/.]{2,29}$/;

const now = () => new Date().toISOString();

const slugify = s =>
  clean(s, 150)
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);

function randomToken() {
  return crypto.randomUUID() + crypto.randomUUID().replace(/-/g, "");
}

function bytesHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function salt() {
  return bytesHex(crypto.getRandomValues(new Uint8Array(16)));
}

async function hashPassword(password, saltHex) {
  const raw = new Uint8Array(
    saltHex.match(/.{2}/g).map(x => parseInt(x, 16))
  );

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: raw,
    iterations: 150000,
    hash: "SHA-256"
  }, key, 256);

  return bytesHex(new Uint8Array(bits));
}

async function passwordRecord(password) {
  const s = salt();

  return {
    salt: s,
    hash: await hashPassword(password, s)
  };
}

async function verifyPassword(password, record) {
  if (!record?.salt || !record?.hash) return false;

  const hash = await hashPassword(password, record.salt);

  return hash === record.hash;
}

// ======================================================
// CLOUDFLARE KV STORAGE
// ======================================================

function db(env) {
  if (!env.DB) {
    throw new Error(
      "Cloudflare KV binding DB is missing. Configure it in Workers settings."
    );
  }

  return env.DB;
}

async function get(env, key) {
  return db(env).get(P + key, "json");
}

async function set(env, key, value) {
  return db(env).put(P + key, JSON.stringify(value));
}

async function del(env, key) {
  return db(env).delete(P + key);
}

async function list(env, prefix) {
  const store = db(env);
  const results = [];
  let cursor;

  do {
    const page = await store.list({
      prefix: P + prefix,
      cursor,
      limit: 1000
    });

    for (const item of page.keys) {
      const value = await store.get(item.name, "json");
      if (value) results.push(value);
    }

    cursor = page.list_complete ? undefined : page.cursor;

  } while (cursor);

  return results;
}

async function schoolRecords(env, kind, schoolId) {
  const records = await list(env, kind + ":");

  return records.filter(r => r.schoolId === schoolId);
}

// ======================================================
// REQUEST HELPERS
// ======================================================

async function bodyJson(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

function bearer(request) {
  return (request.headers.get("Authorization") || "")
    .replace(/^Bearer\s+/i, "")
    .trim();
}

async function readRequestBody(request) {
  const type = request.headers.get("Content-Type") || "";

  if (!type.includes("multipart/form-data")) {
    return await bodyJson(request);
  }

  const fd = await request.formData();
  const obj = {};

  for (const [k, v] of fd.entries()) {
    if (
      k === "photo" &&
      v &&
      typeof v.arrayBuffer === "function"
    ) {
      if (v.size > 5 * 1024 * 1024) {
        throw new Error("Photograph must not exceed 5 MB.");
      }

      if (![
        "image/jpeg",
        "image/png",
        "image/webp"
      ].includes(v.type)) {
        throw new Error("Use a JPG, PNG or WEBP photograph.");
      }

      const bytes = new Uint8Array(await v.arrayBuffer());

      let binary = "";

      for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(
          ...bytes.subarray(i, i + 0x8000)
        );
      }

      obj.photo = "data:" + v.type + ";base64," + btoa(binary);

    } else {
      obj[k] = String(v);
    }
  }

  return obj;
}

// ======================================================
// AUTHENTICATION
// ======================================================

async function adminSession(env, request) {
  const token = bearer(request);

  if (!token) return null;

  const session = await get(env, "admin-session:" + token);

  if (!session || session.expiresAt < Date.now()) return null;

  return session;
}

async function teacherSession(env, request) {
  const token = bearer(request);

  if (!token) return null;

  const session = await get(env, "teacher-session:" + token);

  if (!session || session.expiresAt < Date.now()) return null;

  return session;
}

async function requireAdmin(env, request) {
  const session = await adminSession(env, request);

  if (!session) {
    return {
      error: json({
        error: "Please sign in as a school administrator."
      }, 401)
    };
  }

  return { session };
}

async function requireTeacher(env, request) {
  const session = await teacherSession(env, request);

  if (!session) {
    return {
      error: json({
        error: "Teacher login required. Please sign in again."
      }, 401)
    };
  }

  return { session };
}

// ======================================================
// SCHOOL REGISTRATION
// ======================================================

async function schoolRegister(request, env) {
  const b = await bodyJson(request);

  const schoolName = clean(b.schoolName, 150);
  const username = clean(b.username, 60).toLowerCase();
  const password = String(b.password || "");

  if (schoolName.length < 2) {
    return json({ error: "Enter the school name." }, 400);
  }

  if (!/^[a-z0-9_.-]{4,60}$/.test(username)) {
    return json({ error: "Username must be 4–60 characters." }, 400);
  }

  if (password.length < 10 || password.length > 128) {
    return json({ error: "Password must be at least 10 characters." }, 400);
  }

  const schoolId = slugify(schoolName);

  if (await get(env, "admin-user:" + username)) {
    return json({ error: "Administrator username already exists." }, 409);
  }

  if (await get(env, "school:" + schoolId)) {
    return json({ error: "This school is already registered." }, 409);
  }

  const school = {
    id: schoolId,
    name: schoolName,
    createdAt: now()
  };

  await set(env, "school:" + schoolId, school);

  await set(env, "admin-user:" + username, {
    username,
    schoolId,
    fullName: username,
    password: await passwordRecord(password),
    createdAt: now(),
    active: true
  });

  const token = randomToken();

  await set(env, "admin-session:" + token, {
    username,
    schoolId,
    expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000
  });

  return json({
    ok: true,
    message: "School account created successfully.",
    token,
    school
  });
}

// ======================================================
// ADMIN LOGIN
// ======================================================

async function adminLogin(request, env) {
  const b = await bodyJson(request);

  const username = clean(b.username, 60).toLowerCase();
  const password = String(b.password || "");

  const user = await get(env, "admin-user:" + username);

  if (
    !user ||
    !user.active ||
    !(await verifyPassword(password, user.password))
  ) {
    return json({ error: "Invalid username or password." }, 401);
  }

  const school = await get(env, "school:" + user.schoolId);

  if (!school) {
    return json({ error: "School account not found." }, 404);
  }

  const token = randomToken();

  await set(env, "admin-session:" + token, {
    username,
    schoolId: user.schoolId,
    expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000
  });

  return json({ ok: true, token, school });
}

// ======================================================
// STUDENT REGISTRATION
// ======================================================

async function studentRegistration(request, env) {
  let b;

  try {
    b = await readRequestBody(request);
  } catch (e) {
    return json({ error: e.message }, 400);
  }

  const studentName = clean(b.studentName || b.fullName, 100);
  const school = clean(b.school || b.schoolName, 150);

  const age = clean(b.age, 3);
  const gender = clean(b.gender, 20);
  const formerSchool = clean(b.formerSchool, 150);
  const className = clean(b.className, 60);
  const phone = clean(b.phone, 30);
  const photo = String(b.photo || "");

  if (studentName.length < 3) {
    return json({ error: "Enter the student's full name." }, 400);
  }

  if (school.length < 2) {
    return json({ error: "Enter the school name." }, 400);
  }

  if (!/^\d{1,3}$/.test(age) || Number(age) < 1 || Number(age) > 100) {
    return json({ error: "Enter a valid age." }, 400);
  }

  if (!className || !gender) {
    return json({ error: "Complete the class and gender fields." }, 400);
  }

  if (!photo.startsWith("data:image/")) {
    return json({ error: "Please upload the student's photograph." }, 400);
  }

  const schoolId = slugify(school);
  const schoolRecord = await get(env, "school:" + schoolId);

  if (!schoolRecord) {
    return json({ error: "This school is not registered." }, 404);
  }

  let regNo = normReg(b.regNo);

  // Automatically generate a registration number.
  if (!regNo) {
    let unique = false;

    while (!unique) {
      regNo = "SR-" + crypto.randomUUID()
        .replace(/-/g, "")
        .slice(0, 10)
        .toUpperCase();

      if (!(await get(env, "student:" + regNo))) {
        unique = true;
      }
    }
  }

  if (!REG_RE.test(regNo)) {
    return json({ error: "Invalid registration number." }, 400);
  }

  const key = "student:" + regNo;

  if (await get(env, key)) {
    return json({ error: "Registration number already exists." }, 409);
  }

  const record = {
    type: "student",
    regNo,
    studentName,
    age,
    gender,
    formerSchool,
    className,
    phone,
    school,
    schoolId,
    photo,
    status: "Pending",
    submittedAt: now(),
    reviewedAt: null,
    reviewedBy: null
  };

  await set(env, key, record);

  return json({
    ok: true,
    message: "Student registration submitted successfully.",
    regNo,
    status: "Pending"
  });
}

// ======================================================
// PARENT REGISTRATION
// ======================================================

async function parentRegister(request, env) {
  const b = await bodyJson(request);

  const fullName = clean(b.fullName, 100);
  const phone = clean(b.phone, 30);
  const email = clean(b.email, 120);
  const school = clean(b.school || b.schoolName, 150);
  const studentRegNo = normReg(b.studentRegNo);
  const homeAddress = clean(b.homeAddress, 300);
  const relationship = clean(b.relationship, 60);

  if (fullName.length < 3) {
    return json({ error: "Enter your full name." }, 400);
  }

  if (!/^\+?[0-9 ()-]{7,30}$/.test(phone)) {
    return json({ error: "Enter a valid phone number." }, 400);
  }

  if (!school || !REG_RE.test(studentRegNo)) {
    return json({
      error: "Enter the school name and student's registration number."
    }, 400);
  }

  const student = await get(env, "student:" + studentRegNo);

  if (!student || student.schoolId !== slugify(school)) {
    return json({ error: "Student registration not found in this school." }, 404);
  }

  const id = crypto.randomUUID();

  await set(env, "parent:" + id, {
    id,
    type: "parent",
    fullName,
    phone,
    email,
    school,
    schoolId: slugify(school),
    studentRegNo,
    homeAddress,
    relationship,
    submittedAt: now()
  });

  return json({
    ok: true,
    message: "Parent registration submitted successfully.",
    id
  });
}

// ======================================================
// GUIDANCE REGISTRATION
// ======================================================

async function guidanceRegister(request, env) {
  const b = await bodyJson(request);

  const fullName = clean(b.fullName, 100);
  const phone = clean(b.phone, 30);
  const email = clean(b.email, 120);
  const school = clean(b.school, 150);
  const relationship = clean(b.relationship, 80);
  const studentRegNo = normReg(b.studentRegNo);

  if (fullName.length < 3) {
    return json({ error: "Enter your full name." }, 400);
  }

  if (!/^\+?[0-9 ()-]{7,30}$/.test(phone)) {
    return json({ error: "Enter a valid phone number." }, 400);
  }

  if (!REG_RE.test(studentRegNo) || !school) {
    return json({ error: "Enter the school and student registration number." }, 400);
  }

  const student = await get(env, "student:" + studentRegNo);

  if (!student || student.schoolId !== slugify(school)) {
    return json({ error: "Student registration not found." }, 404);
  }

  const id = crypto.randomUUID();

  await set(env, "guidance:" + id, {
    id,
    type: "guidance",
    fullName,
    phone,
    email,
    school,
    schoolId: slugify(school),
    relationship,
    studentRegNo,
    submittedAt: now()
  });

  return json({ ok: true, id });
}

// ======================================================
// CHECK REGISTRATION STATUS
// ======================================================

async function checkStatus(request, env) {
  const regNo = normReg(
    new URL(request.url).searchParams.get("reg")
  );

  if (!REG_RE.test(regNo)) {
    return json({ error: "Enter a valid registration number." }, 400);
  }

  const r = await get(env, "student:" + regNo);

  if (!r) {
    return json({
      error: "No registration found with this registration number."
    }, 404);
  }

  return json({
    regNo: r.regNo,
    status: r.status,
    submittedAt: r.submittedAt,
    reviewedAt: r.reviewedAt
  });
}

// ======================================================
// ADMIN PROFILE
// ======================================================

async function adminMe(request, env) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  const school = await get(env, "school:" + a.session.schoolId);

  return json({
    username: a.session.username,
    isAdmin: true,
    school: school?.name || null
  });
}

// ======================================================
// ADMIN SUMMARY
// ======================================================

async function adminSummary(request, env) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  const id = a.session.schoolId;

  const [
    students,
    parents,
    guidance,
    teachers,
    attendance,
    results
  ] = await Promise.all([
    schoolRecords(env, "student", id),
    schoolRecords(env, "parent", id),
    schoolRecords(env, "guidance", id),
    schoolRecords(env, "teacher", id),
    schoolRecords(env, "attendance", id),
    schoolRecords(env, "result", id)
  ]);

  return json({
    students: students.length,
    parents: parents.length,
    guidance: guidance.length,
    teachers: teachers.length,
    attendance: attendance.length,
    results: results.length
  });
}

// ======================================================
// ADMIN STUDENT RECORDS
// ======================================================

async function adminRegistrations(request, env) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  const records = await schoolRecords(
    env, "student", a.session.schoolId
  );

  records.sort((x, y) =>
    y.submittedAt.localeCompare(x.submittedAt)
  );

  return json({ registrations: records });
}

// ======================================================
// APPROVE OR REJECT STUDENTS
// ======================================================

async function adminDecision(request, env) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  const b = await bodyJson(request);
  const regNo = normReg(b.regNo);

  if (
    !REG_RE.test(regNo) ||
    !["Pending", "Approved", "Rejected"].includes(b.status)
  ) {
    return json({ error: "Invalid registration number or status." }, 400);
  }

  const r = await get(env, "student:" + regNo);

  if (!r) {
    return json({ error: "Student registration not found." }, 404);
  }

  if (r.schoolId !== a.session.schoolId) {
    return json({ error: "You cannot modify another school's record." }, 403);
  }

  r.status = b.status;
  r.reviewedAt = now();
  r.reviewedBy = a.session.username;

  await set(env, "student:" + regNo, r);

  return json({ ok: true, registration: r });
}

// ======================================================
// DELETE STUDENT
// ======================================================

async function adminDelete(request, env) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  const b = await bodyJson(request);
  const regNo = normReg(b.regNo);

  const r = await get(env, "student:" + regNo);

  if (!r) {
    return json({ error: "Registration not found." }, 404);
  }

  if (r.schoolId !== a.session.schoolId) {
    return json({ error: "You cannot delete another school's record." }, 403);
  }

  await del(env, "student:" + regNo);

  return json({ ok: true });
}

// ======================================================
// ADMIN PARENTS, GUIDANCE, ATTENDANCE
// ======================================================

async function adminList(request, env, kind, keyName) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  const records = await schoolRecords(
    env, kind, a.session.schoolId
  );

  records.sort((x, y) =>
    String(y.submittedAt || y.date || "")
      .localeCompare(String(x.submittedAt || x.date || ""))
  );

  return json({ [keyName]: records });
}

// ======================================================
// CREATE TEACHER ACCOUNT
// ======================================================

async function createTeacher(request, env) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  const b = await bodyJson(request);

  const username = clean(b.username, 60).toLowerCase();
  const password = String(b.password || "");
  const fullName = clean(b.fullName, 100);

  if (!/^[a-z0-9_.-]{3,60}$/.test(username)) {
    return json({ error: "Enter a valid teacher username." }, 400);
  }

  if (password.length < 8 || password.length > 128) {
    return json({ error: "Teacher password must be at least 8 characters." }, 400);
  }

  if (fullName.length < 3) {
    return json({ error: "Enter the teacher's full name." }, 400);
  }

  const key = "teacher-user:" + username;

  if (await get(env, key)) {
    return json({ error: "Teacher username already exists." }, 409);
  }

  const id = crypto.randomUUID();

  const teacher = {
    id,
    username,
    fullName,
    schoolId: a.session.schoolId,
    startTime: clean(b.startTime, 40),
    yearsAtSchool: clean(b.yearsAtSchool, 20),
    createdAt: now(),
    active: true
  };

  await set(env, key, {
    ...teacher,
    password: await passwordRecord(password)
  });

  await set(env, "teacher:" + id, teacher);

  return json({
    ok: true,
    message: "Teacher account created successfully.",
    teacher
  });
}

// ======================================================
// TEACHER LOGIN
// ======================================================

async function teacherLogin(request, env) {
  const b = await bodyJson(request);

  const username = clean(b.username, 60).toLowerCase(
  const username = clean(b.username, 60).toLowerCase();
  const password = String(b.password || "");

  const user = await get(env, "teacher-user:" + username);

  if (
    !user ||
    !user.active ||
    !(await verifyPassword(password, user.password))
  ) {
    return json({ error: "Invalid teacher username or password." }, 401);
  }

  const token = randomToken();

  await set(env, "teacher-session:" + token, {
    username,
    teacherId: user.id,
    schoolId: user.schoolId,
    fullName: user.fullName,
    expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000
  });

  return json({
    ok: true,
    token,
    teacher: {
      id: user.id,
      username: user.username,
      fullName: user.fullName
    }
  });
}

// ======================================================
// TEACHER PROFILE
// ======================================================

async function teacherMe(request, env) {
  const a = await requireTeacher(env, request);
  if (a.error) return a.error;

  return json({
    ok: true,
    teacher: {
      username: a.session.username,
      fullName: a.session.fullName
    }
  });
}

// ======================================================
// TEACHER ATTENDANCE
// ======================================================

async function teacherAttendance(request, env) {
  const a = await requireTeacher(env, request);
  if (a.error) return a.error;

  const b = await bodyJson(request);

  const status = clean(b.status, 30);

  const allowed = [
    "Present",
    "Absent",
    "Late",
    "On Leave"
  ];

  if (!allowed.includes(status)) {
    return json({ error: "Invalid attendance status." }, 400);
  }

  const date = new Date().toISOString().slice(0, 10);

  const id = a.session.teacherId + ":" + date;

  const record = {
    id,
    teacherId: a.session.teacherId,
    teacherName: a.session.fullName,
    username: a.session.username,
    schoolId: a.session.schoolId,
    date,
    status,
    submittedAt: now()
  };

  await set(env, "attendance:" + id, record);

  return json({
    ok: true,
    message: "Attendance submitted successfully.",
    attendance: record
  });
}

// ======================================================
// EXAMINATION RESULTS
// ======================================================

async function saveResult(request, env) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  const b = await bodyJson(request);

  const regNo = normReg(b.regNo);
  const subject = clean(b.subject, 100);
  const term = clean(b.term, 50);
  const session = clean(b.session, 30);
  const score = Number(b.score);

  if (!REG_RE.test(regNo) || !subject || !term || !session) {
    return json({ error: "Complete all examination result fields." }, 400);
  }

  if (!Number.isFinite(score) || score < 0 || score > 100) {
    return json({ error: "Score must be between 0 and 100." }, 400);
  }

  const student = await get(env, "student:" + regNo);

  if (!student || student.schoolId !== a.session.schoolId) {
    return json({ error: "Student not found in your school." }, 404);
  }

  const id = crypto.randomUUID();

  const result = {
    id,
    regNo,
    studentName: student.studentName,
    subject,
    term,
    session,
    score,
    schoolId: a.session.schoolId,
    submittedAt: now()
  };

  await set(env, "result:" + id, result);

  return json({
    ok: true,
    message: "Examination result saved successfully.",
    result
  });
}

// ======================================================
// ADMIN LOGOUT
// ======================================================

async function adminLogout(request, env) {
  const token = bearer(request);

  if (token) {
    await del(env, "admin-session:" + token);
  }

  return json({ ok: true, message: "Administrator logged out." });
}

// ======================================================
// TEACHER LOGOUT
// ======================================================

async function teacherLogout(request, env) {
  const token = bearer(request);

  if (token) {
    await del(env, "teacher-session:" + token);
  }

  return json({ ok: true, message: "Teacher logged out." });
}

// ======================================================
// MAIN CLOUDFLARE WORKER ROUTER
// ======================================================

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return json({ ok: true });
    }

    try {

      // PUBLIC ROUTES

      if (method === "POST" && path === "/school/register")
        return await schoolRegister(request, env);

      if (method === "POST" && path === "/admin/login")
        return await adminLogin(request, env);

      if (method === "POST" && path === "/student/register")
        return await studentRegistration(request, env);

      if (method === "POST" && path === "/parent/register")
        return await parentRegister(request, env);

      if (method === "POST" && path === "/guidance/register")
        return await guidanceRegister(request, env);

      if (method === "GET" && path === "/status")
        return await checkStatus(request, env);

      // ADMIN ROUTES

      if (method === "GET" && path === "/admin/me")
        return await adminMe(request, env);

      if (method === "GET" && path === "/admin/summary")
        return await adminSummary(request, env);

      if (method === "GET" && path === "/admin/registrations")
        return await adminRegistrations(request, env);

      if (method === "POST" && path === "/admin/decision")
        return await adminDecision(request, env);

      if (method === "POST" && path === "/admin/delete")
        return await adminDelete(request, env);

      if (method === "GET" && path === "/admin/parents")
        return await adminList(request, env, "parent", "parents");

      if (method === "GET" && path === "/admin/guidance")
        return await adminList(request, env, "guidance", "guidance");

      if (method === "GET" && path === "/admin/teachers")
        return await adminList(request, env, "teacher", "teachers");

      if (method === "GET" && path === "/admin/attendance")
        return await adminList(request, env, "attendance", "attendance");

      if (method === "GET" && path === "/admin/results")
        return await adminList(request, env, "result", "results");

      if (method === "POST" && path === "/admin/teacher/create")
        return await createTeacher(request, env);

      if (method === "POST" && path === "/admin/result/save")
        return await saveResult(request, env);

      if (method === "POST" && path === "/admin/logout")
        return await adminLogout(request, env);

      // TEACHER ROUTES

      if (method === "POST" && path === "/teacher/login")
        return await teacherLogin(request, env);

      if (method === "GET" && path === "/teacher/me")
        return await teacherMe(request, env);

      if (method === "POST" && path === "/teacher/attendance")
        return await teacherAttendance(request, env);

      if (method === "POST" && path === "/teacher/logout")
        return await teacherLogout(request, env);

      return json({
        error: "API route not found.",
        path
      }, 404);

    } catch (error) {
      return json({
        error: error.message || "Internal server error."
      }, 500);
    }
  }
};
