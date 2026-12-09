// ======================================================
// SCHOOL REGISTRATION
// Backend: app.js
// ======================================================

const P = 'schoolreg:';

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });

const clean = (v, max = 150) =>
  String(v ?? '')
    .replace(/[\u0000-\u001f<>]/g, '')
    .trim()
    .slice(0, max);

const normReg = v =>
  String(v ?? '').trim().toUpperCase().replace(/\s+/g, '');

const REG_RE = /^[A-Z0-9][A-Z0-9\-/.]{2,29}$/;


// ======================================================
// AUTHENTICATION
// ======================================================

async function getOwner() {
  try {
    return await me.puter.getUser();
  } catch (e) {
    try {
      return await me.puter.auth.getUser();
    } catch (e2) {
      return null;
    }
  }
}

async function identify(user) {
  try {
    if (!user || !user.puter) return null;

    const u = await user.puter.getUser();

    if (!u || !u.uuid) return null;

    return u;
  } catch (e) {
    return null;
  }
}

async function adminCheck(user) {
  const u = await identify(user);

  if (!u) {
    return {
      error: json({
        error: 'Please sign in as a school administrator.'
      }, 401)
    };
  }

  const owner = await getOwner();

  const isOwner = !!(
    owner &&
    owner.uuid &&
    owner.uuid === u.uuid
  );

  const admins =
    await me.puter.kv.get(P + 'admins') || [];

  const isAdmin =
    isOwner ||
    admins.some(a =>
      String(a).toLowerCase() ===
      String(u.username || '').toLowerCase()
    );

  return {
    u,
    isOwner,
    isAdmin,
    admins
  };
}

function requireAdmin(c) {
  if (!c || !c.isAdmin) {
    return json({
      error: 'Administrator access required.'
    }, 403);
  }

  return null;
}


// ======================================================
// SCHOOL RECORDS
// ======================================================

function schoolKey(name) {
  return clean(name, 100)
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

async function getSchoolForAdmin(username) {
  const slug = await me.puter.kv.get(
    P + 'admin-school:' + String(username).toLowerCase()
  );

  if (!slug) return null;

  return await me.puter.kv.get(P + 'school:' + slug);
}

async function checkSchoolAccess(c) {
  if (!c || !c.isAdmin) {
    return {
      error: json({
        error: 'Administrator access required.'
      }, 403)
    };
  }

  if (c.isOwner) {
    return { owner: true };
  }

  const school = await getSchoolForAdmin(c.u.username);

  if (!school) {
    return {
      error: json({
        error: 'Your administrator account is not linked to a school.'
      }, 403)
    };
  }

  return { school };
}


// ======================================================
// STUDENT REGISTRATION
// ======================================================

async function studentRegistration({ request }) {
  let body;

  try {
    body = await request.json();
  } catch (e) {
    return json({ error: 'Invalid registration information.' }, 400);
  }

  const studentName = clean(body.studentName || body.fullName, 100);
  const age = clean(body.age, 5);
  const formerSchool = clean(body.formerSchool, 120);
  const className = clean(body.className || body.class, 50);
  const phone = clean(body.phone, 25);
  const school = clean(body.school, 100);
  const regNo = normReg(body.regNo);

  if (studentName.length < 3) {
    return json({ error: 'Enter the student full name.' }, 400);
  }

  if (!REG_RE.test(regNo)) {
    return json({ error: 'Enter a valid registration number.' }, 400);
  }

  if (!school || school.length < 2) {
    return json({ error: 'Enter the school name.' }, 400);
  }

  if (!age || !/^\d{1,2}$/.test(age)) {
    return json({ error: 'Enter a valid student age.' }, 400);
  }

  if (!className) {
    return json({ error: 'Select the student class.' }, 400);
  }

  const key = P + 'student:' + regNo;

  const existing = await me.puter.kv.get(key);

  if (existing) {
    return json({
      error: 'This registration number already exists.'
    }, 409);
  }

  const record = {
    type: 'student',
    regNo,
    studentName,
    age,
    formerSchool,
    className,
    phone,
    school,
    status: 'Pending',
    submittedAt: new Date().toISOString(),
    reviewedAt: null,
    reviewedBy: null
  };

  await me.puter.kv.set(key, record);

  return {
    ok: true,
    message: 'Student registration submitted successfully.',
    regNo,
    status: 'Pending'
  };
}

router.post('/register', studentRegistration);
router.post('/student/register', studentRegistration);


// ======================================================
// PARENT REGISTRATION
// ======================================================

router.post('/parent/register', async ({ request }) => {
  let body;

  try {
    body = await request.json();
  } catch (e) {
    return json({ error: 'Invalid information.' }, 400);
  }

  const fullName = clean(body.fullName, 100);
  const phone = clean(body.phone, 25);
  const email = clean(body.email, 120);
  const school = clean(body.school, 100);
  const studentRegNo = normReg(body.studentRegNo);

  if (fullName.length < 3) {
    return json({ error: 'Enter your full name.' }, 400);
  }

  if (!/^\+?[0-9 ()-]{7,25}$/.test(phone)) {
    return json({ error: 'Enter a valid phone number.' }, 400);
  }

  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return json({ error: 'Enter a valid email address.' }, 400);
  }

  if (!school) {
    return json({ error: 'Enter the school name.' }, 400);
  }

  if (!REG_RE.test(studentRegNo)) {
    return json({ error: 'Enter the student registration number.' }, 400);
  }

  const id = crypto.randomUUID();

  const record = {
    id,
    type: 'parent',
    fullName,
    phone,
    email,
    school,
    studentRegNo,
    submittedAt: new Date().toISOString()
  };

  await me.puter.kv.set(P + 'parent:' + id, record);

  return {
    ok: true,
    message: 'Parent registration submitted successfully.',
    id
  };
});


// ======================================================
// GUIDANCE REGISTRATION
// ======================================================

router.post('/guidance/register', async ({ request }) => {
  let body;

  try {
    body = await request.json();
  } catch (e) {
    return json({ error: 'Invalid information.' }, 400);
  }

  const fullName = clean(body.fullName, 100);
  const phone = clean(body.phone, 25);
  const email = clean(body.email, 120);
  const school = clean(body.school, 100);
  const relationship = clean(body.relationship, 80);
  const studentRegNo = normReg(body.studentRegNo);

  if (fullName.length < 3) {
    return json({ error: 'Enter your full name.' }, 400);
  }

  if (!/^\+?[0-9 ()-]{7,25}$/.test(phone)) {
    return json({ error: 'Enter a valid phone number.' }, 400);
  }

  if (!REG_RE.test(studentRegNo)) {
    return json({ error: 'Enter the student registration number.' }, 400);
  }

  if (!school) {
    return json({ error: 'Enter the school name.' }, 400);
  }

  const id = crypto.randomUUID();

  const record = {
    id,
    type: 'guidance',
    fullName,
    phone,
    email,
    school,
    relationship,
    studentRegNo,
    submittedAt: new Date().toISOString()
  };

  await me.puter.kv.set(P + 'guidance:' + id, record);

  return {
    ok: true,
    message: 'Guidance registration submitted successfully.',
    id
  };
});


// ======================================================
// CHECK STUDENT REGISTRATION STATUS
// REGISTRATION NUMBER ONLY
// ======================================================

router.get('/status', async ({ request }) => {
  const regNo = normReg(
    new URL(request.url).searchParams.get('reg')
  );

  if (!REG_RE.test(regNo)) {
    return json({
      error: 'Enter your registration number.'
    }, 400);
  }

  const record = await me.puter.kv.get(
    P + 'student:' + regNo
  );

  if (!record) {
    return json({
      error: 'No registration found with this registration number.'
    }, 404);
  }

  return {
    regNo: record.regNo,
    status: record.status,
    submittedAt: record.submittedAt,
    reviewedAt: record.reviewedAt
  };
});


// ======================================================
// TEACHER ACCOUNT SECURITY
// ======================================================

async function hashPassword(password, salt) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );

  const bits = await crypto.subtle.deriveBits({
    name: 'PBKDF2',
    salt,
    iterations: 100000,
    hash: 'SHA-256'
  }, key, 256);

  return Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

function randomSalt() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));

  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}


// Admin creates teacher accounts.

router.post('/admin/teachers/create', async ({ request, user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  const access = await checkSchoolAccess(c);
  if (access.error) return access.error;

  const body = await request.json().catch(() => ({}));

  const username = clean(body.username, 60).toLowerCase();
  const password = String(body.password || '');
  const fullName = clean(body.fullName, 100);

  if (!/^[a-z0-9_.-]{3,60}$/.test(username)) {
    return json({ error: 'Enter a valid teacher username.' }, 400);
  }

  if (password.length < 8 || password.length > 128) {
    return json({
      error: 'Teacher password must be at least 8 characters.'
    }, 400);
  }

  if (fullName.length < 3) {
    return json({ error: 'Enter the teacher full name.' }, 400);
  }

  const key = P + 'teacher:' + username;

  if (await me.puter.kv.get(key)) {
    return json({ error: 'This teacher username already exists.' }, 409);
  }

  const salt = randomSalt();
  const passwordHash = await hashPassword(password, salt);

  await me.puter.kv.set(key, {
    username,
    fullName,
    salt,
    passwordHash,
    school: c.isOwner ? clean(body.school, 100) : access.school.name,
    active: true,
    createdAt: new Date().toISOString()
  });

  return {
    ok: true,
    message: 'Teacher account created successfully.',
    username
  };
});


// Teacher login.

router.post('/teacher/login', async ({ request }) => {
  const body = await request.json().catch(() => ({}));

  const username = clean(body.username, 60).toLowerCase();
  const password = String(body.password || '');

  if (!username || !password) {
    return json({ error: 'Enter your username and password.' }, 400);
  }

  const teacher = await me.puter.kv.get(
    P + 'teacher:' + username
  );

  if (!teacher || !teacher.active) {
    return json({ error: 'Invalid username or password.' }, 401);
  }

  const passwordHash = await hashPassword(
    password,
    teacher.salt
  );

  if (passwordHash !== teacher.passwordHash) {
    return json({ error: 'Invalid username or password.' }, 401);
  }

  const token = crypto.randomUUID();

  await me.puter.kv.set(P + 'teacher-session:' + token, {
    username,
    school: teacher.school,
    createdAt: new Date().toISOString()
  });

  return {
    ok: true,
    token,
    username,
    fullName: teacher.fullName
  };
});


// Teacher submits only their own attendance.

router.post('/teacher/attendance', async ({ request }) => {
  const token = String(
    request.headers.get('Authorization') || ''
  ).replace(/^Bearer\s+/i, '');

  if (!token) {
    return json({ error: 'Teacher login required.' }, 401);
  }

  const session = await me.puter.kv.get(
    P + 'teacher-session:' + token
  );

  if (!session) {
    return json({ error: 'Please log in again.' }, 401);
  }

  const body = await request.json().catch(() => ({}));

  const date = clean(body.date, 20);
  const attendanceStatus = clean(body.status, 20);

  if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return json({ error: 'Invalid attendance date.' }, 400);
  }

  if (!['Present', 'Absent', 'Late'].includes(attendanceStatus)) {
    return json({ error: 'Invalid attendance status.' }, 400);
  }

  const key =
    P + 'attendance:' +
    session.school + ':' +
    session.username + ':' +
    date;

  const existing = await me.puter.kv.get(key);

  if (existing) {
    return json({
      error: 'You have already submitted attendance for this date.'
    }, 409);
  }

  const record = {
    username: session.username,
    school: session.school,
    date,
    status: attendanceStatus,
    submittedAt: new Date().toISOString()
  };

  await me.puter.kv.set(key, record);

  return {
    ok: true,
    message: 'Your attendance has been submitted.'
  };
});


// ======================================================
// ADMIN DASHBOARD
// ======================================================

router.get('/admin/me', async ({ user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  if (!c.isAdmin) {
    return json({ error: 'Administrator access required.' }, 403);
  }

  const school = c.isOwner
    ? null
    : await getSchoolForAdmin(c.u.username);

  return {
    username: c.u.username,
    isAdmin: true,
    isOwner: c.isOwner,
    school: school ? school.name : null
  };
});


// ======================================================
// VIEW STUDENT REGISTRATIONS
// ======================================================

router.get('/admin/registrations', async ({ user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  const access = await checkSchoolAccess(c);
  if (access.error) return access.error;

  const items = await me.puter.kv.list(
    P + 'student:*',
    true
  );

  let list = (items || [])
    .map(i => i.value)
    .filter(Boolean);

  if (!c.isOwner) {
    list = list.filter(r =>
      schoolKey(r.school) === schoolKey(access.school.name)
    );
  }

  list.sort((a, b) =>
    String(b.submittedAt).localeCompare(String(a.submittedAt))
  );

  return { registrations: list };
});


// ======================================================
// APPROVE / REJECT STUDENT REGISTRATION
// ======================================================

router.post('/admin/decision', async ({ request, user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  const access = await checkSchoolAccess(c);
  if (access.error) return access.error;

  const body = await request.json().catch(() => ({}));

  const regNo = normReg(body.regNo);
  const status = body.status;

  if (!['Approved', 'Rejected', 'Pending'].includes(status)) {
    return json({ error: 'Invalid registration status.' }, 400);
  }

  if (!REG_RE.test(regNo)) {
    return json({ error: 'Invalid registration number.' }, 400);
  }

  const key = P + 'student:' + regNo;

  const record = await me.puter.kv.get(key);

  if (!record) {
    return json({ error: 'Student registration not found.' }, 404);
  }

  if (!c.isOwner &&
      schoolKey(record.school) !== schoolKey(access.school.name)) {
    return json({ error: 'You cannot modify another school record.' }, 403);
  }

  record.status = status;
  record.reviewedAt = new Date().toISOString();
  record.reviewedBy = c.u.username;

  await me.puter.kv.set(key, record);

  return {
    ok: true,
    registration: record
  };
});


// ======================================================
// DELETE STUDENT REGISTRATION
// ======================================================

router.post('/admin/delete', async ({ request, user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  const access = await checkSchoolAccess(c);
  if (access.error) return access.error;

  const body = await request.json().catch(() => ({}));

  const regNo = normReg(body.regNo);

  if (!REG_RE.test(regNo)) {
    return json({ error: 'Invalid registration number.' }, 400);
  }

  const key = P + 'student:' + regNo;
  const record = await me.puter.kv.get(key);

  if (!record) {
    return json({ error: 'Registration not found.' }, 404);
  }

  if (!c.isOwner &&
      schoolKey(record.school) !== schoolKey(access.school.name)) {
    return json({ error: 'You cannot delete another school record.' }, 403);
  }

  await me.puter.kv.del(key);

  return { ok: true };
});


// ======================================================
// VIEW PARENT REGISTRATIONS
// ======================================================

router.get('/admin/parents', async ({ user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  const access = await checkSchoolAccess(c);
  if (access.error) return access.error;

  const items = await me.puter.kv.list(P + 'parent:*', true);

  let records = (items || [])
    .map(i => i.value)
    .filter(Boolean);

  if (!c.isOwner) {
    records = records.filter(r =>
      schoolKey(r.school) === schoolKey(access.school.name)
    );
  }

  return { parents: records };
});


// ======================================================
// VIEW GUIDANCE REGISTRATIONS
// ======================================================

router.get('/admin/guidance', async ({ user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  const access = await checkSchoolAccess(c);
  if (access.error) return access.error;

  const items = await me.puter.kv.list(P + 'guidance:*', true);

  let records = (items || [])
    .map(i => i.value)
    .filter(Boolean);

  if (!c.isOwner) {
    records = records.filter(r =>
      schoolKey(r.school) === schoolKey(access.school.name)
    );
  }

  return { guidance: records };
});


// ======================================================
// MANAGE SCHOOL ADMINISTRATORS
// ======================================================

router.get('/admin/admins', async ({ user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  if (!c.isOwner) {
    return json({ error: 'Owner access required.' }, 403);
  }

  return { admins: c.admins };
});

router.post('/admin/admins', async ({ request, user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  if (!c.isOwner) {
    return json({ error: 'Only the platform owner can manage administrators.' }, 403);
  }

  const body = await request.json().catch(() => ({}));

  const username = clean(body.username, 60).replace(/^@/, '');

  if (!/^[A-Za-z0-9_.-]{2,60}$/.test(username)) {
    return json({ error: 'Invalid administrator username.' }, 400);
  }

  let admins = c.admins.filter(a =>
    a.toLowerCase() !== username.toLowerCase()
  );

  if (body.action !== 'remove') {
    admins.push(username);
  }

  await me.puter.kv.set(P + 'admins', admins);

  return { ok: true, admins };
});


// ======================================================
// LINK SCHOOL ADMINISTRATORS TO SCHOOLS
// ======================================================

router.post('/admin/school-admins', async ({ request, user }) => {
  const c = await adminCheck(user);
  if (c.error) return c.error;

  if (!c.isOwner) {
    return json({ error: 'Owner access required.' }, 403);
  }

  const body = await request.json().catch(() => ({}));

  const username = clean(body.username, 60).toLowerCase();
  const school = clean(body.schoolName, 100);
  const slug = schoolKey(school);

  if (!username || !slug) {
    return json({ error: 'Enter the username and school name.' }, 400);
  }

  const admins = c.admins || [];

  if (!admins.some(a => a.toLowerCase() === username)) {
    return json({ error: 'This username is not an authorized administrator.' }, 400);
  }

  let schoolRecord = await me.puter.kv.get(
    P + 'school:' + slug
  );

  if (!schoolRecord) {
    schoolRecord = {
      id: slug,
      name: school,
  
