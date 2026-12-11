// SCHOOL REGISTRATION WEBSITE BACKEND
// No subscriptions, trials, payments, or expiry restrictions.

const P = "schoolreg:";

const json = (data, status = 200) => new Response(
    JSON.stringify(data),
    {
        status,
        headers: {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
        }
    }
);

const clean = (v, max = 150) =>
    String(v ?? "")
        .replace(/[\u0000-\u001f<>]/g, "")
        .trim()
        .slice(0, max);

const normReg = v =>
    String(v ?? "").trim().toUpperCase().replace(/\s+/g, "");

const REG_RE = /^[A-Z0-9][A-Z0-9\-/.]{2,29}$/;

const now = () => new Date().toISOString();

const slugify = s => clean(s, 150)
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);

const get = key => me.puter.kv.get(P + key);
const set = (key, val) => me.puter.kv.set(P + key, val);
const del = key => me.puter.kv.del(P + key);

const list = async pattern =>
    (await me.puter.kv.list(P + pattern, true) || [])
        .map(x => x.value)
        .filter(Boolean);

function randomToken() {
    return crypto.randomUUID() +
        crypto.randomUUID().replace(/-/g, "");
}

function bytesHex(bytes) {
    return Array.from(bytes)
        .map(b => b.toString(16).padStart(2, "0"))
        .join("");
}

function salt() {
    return bytesHex(
        crypto.getRandomValues(new Uint8Array(16))
    );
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
    return !!record &&
        (await hashPassword(password, record.salt)) === record.hash;
}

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

async function adminSession(request) {
    const token = bearer(request);

    if (!token) return null;

    const session = await get("admin-session:" + token);

    if (!session || session.expiresAt < Date.now()) {
        return null;
    }

    return session;
}

async function teacherSession(request) {
    const token = bearer(request);

    if (!token) return null;

    const session = await get("teacher-session:" + token);

    if (!session || session.expiresAt < Date.now()) {
        return null;
    }

    return session;
}

async function requireAdmin(request) {
    const s = await adminSession(request);

    if (!s) {
        return {
            error: json({
                error: "Please sign in as a school administrator."
            }, 401)
        };
    }

    return { session: s };
}

async function requireTeacher(request) {
    const s = await teacherSession(request);

    if (!s) {
        return {
            error: json({
                error: "Teacher login required. Please sign in again."
            }, 401)
        };
    }

    return { session: s };
}

async function schoolRecords(kind, schoolId) {
    return (await list(kind + ":*"))
        .filter(r => r.schoolId === schoolId);
}


// ======================================================
// IMAGE UPLOAD
// ======================================================

async function readRequestBody(request) {
    const type = request.headers.get("Content-Type") || "";

    if (type.includes("multipart/form-data")) {
        const fd = await request.formData();
        const obj = {};

        for (const [k, v] of fd.entries()) {
            if (k === "photo" &&
                v &&
                typeof v.arrayBuffer === "function") {

                if (v.size > 5 * 1024 * 1024) {
                    throw new Error(
                        "Photograph must not exceed 5 MB."
                    );
                }

                if (![
                    "image/jpeg",
                    "image/png",
                    "image/webp"
                ].includes(v.type)) {
                    throw new Error(
                        "Use a JPG, PNG or WEBP photograph."
                    );
                }

                const bytes = new Uint8Array(
                    await v.arrayBuffer()
                );

                let binary = "";

                for (let i = 0; i < bytes.length; i += 0x8000) {
                    binary += String.fromCharCode(
                        ...bytes.subarray(i, i + 0x8000)
                    );
                }

                obj.photo =
                    "data:" + v.type + ";base64," + btoa(binary);

            } else {
                obj[k] = String(v);
            }
        }

        return obj;
    }

    return await bodyJson(request);
}


// ======================================================
// SCHOOL REGISTRATION
// ======================================================

router.post("/school/register", async ({ request }) => {

    const b = await readRequestBody(request);

    const schoolName = clean(b.schoolName, 150);
    const username = clean(b.username, 60).toLowerCase();
    const password = String(b.password || "");

    if (schoolName.length < 2) {
        return json({
            error: "Enter the school name."
        }, 400);
    }

    if (!/^[a-z0-9_.-]{4,60}$/.test(username)) {
        return json({
            error: "Username must be 4–60 characters."
        }, 400);
    }

    if (password.length < 10 || password.length > 128) {
        return json({
            error: "Password must be at least 10 characters."
        }, 400);
    }

    const schoolId = slugify(schoolName);

    if (!schoolId) {
        return json({
            error: "Invalid school name."
        }, 400);
    }

    if (await get("admin-user:" + username)) {
        return json({
            error: "That administrator username is already in use."
        }, 409);
    }

    if (await get("school:" + schoolId)) {
        return json({
            error: "A school with that name is already registered."
        }, 409);
    }

    const pass = await passwordRecord(password);

    const school = {
        id: schoolId,
        name: schoolName,
        createdAt: now()
    };

    await set("school:" + schoolId, school);

    await set("admin-user:" + username, {
        username,
        schoolId,
        fullName: username,
        password: pass,
        createdAt: now(),
        active: true
    });

    const token = randomToken();

    await set("admin-session:" + token, {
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
});


// ======================================================
// ADMIN LOGIN
// ======================================================

router.post("/admin/login", async ({ request }) => {

    const b = await bodyJson(request);

    const username = clean(b.username, 60).toLowerCase();
    const password = String(b.password || "");

    const user = await get("admin-user:" + username);

    if (
        !user ||
        !user.active ||
        !(await verifyPassword(password, user.password))
    ) {
        return json({
            error: "Invalid username or password."
        }, 401);
    }

    const school = await get("school:" + user.schoolId);

    if (!school) {
        return json({
            error: "School account not found."
        }, 404);
    }

    const token = randomToken();

    await set("admin-session:" + token, {
        username,
        schoolId: user.schoolId,
        expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000
    });

    return json({
        ok: true,
        token,
        school
    });
});


// ======================================================
// ADMIN PROFILE
// ======================================================

router.get("/admin/me", async ({ request }) => {

    const a = await requireAdmin(request);

    if (a.error) return a.error;

    const school = await get(
        "school:" + a.session.schoolId
    );

    return json({
        username: a.session.username,
        isAdmin: true,
        school: school?.name || null
    });
});


// ======================================================
// STUDENT REGISTRATION
// ======================================================

async function studentRegistration({ request }) {

    let b;

    try {
        b = await readRequestBody(request);
    } catch (e) {
        return json({ error: e.message }, 400);
    }

    const studentName = clean(
        b.studentName || b.fullName, 100
    );

    const regNo = normReg(b.regNo);

    const school = clean(
        b.school || b.schoolName, 150
    );

    const age = clean(b.age, 3);
    const gender = clean(b.gender, 20);
    const formerSchool = clean(b.formerSchool, 150);
    const className = clean(b.className, 60);
    const phone = clean(b.phone, 30);
    const photo = String(b.photo || "");

    if (studentName.length < 3) {
        return json({
            error: "Enter the student's full name."
        }, 400);
    }

    if (!REG_RE.test(regNo)) {
        return json({
            error: "Enter a valid registration number."
        }, 400);
    }

    if (school.length < 2) {
        return json({
            error: "Enter the school name."
        }, 400);
    }

    if (!/^\d{1,3}$/.test(age) ||
        Number(age) < 1 ||
        Number(age) > 100) {
        return json({
            error: "Enter a valid age."
        }, 400);
    }

    if (!className || !gender) {
        return json({
            error: "Complete the class and gender fields."
        }, 400);
    }

    if (!photo.startsWith("data:image/")) {
        return json({
            error: "Please upload the student's photograph."
        }, 400);
    }

    const key = "student:" + regNo;

    if (await get(key)) {
        return json({
            error: "This registration number already exists."
        }, 409);
    }

    const schoolId = slugify(school);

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

    await set(key, record);

    return json({
        ok: true,
        message: "Student registration submitted successfully.",
        regNo,
        status: "Pending"
    });
}

router.post("/student/register", studentRegistration);
router.post("/register", studentRegistration);


// ======================================================
// PARENT REGISTRATION
// ======================================================

router.post("/parent/register", async ({ request }) => {

    const b = await bodyJson(request);

    const fullName = clean(b.fullName, 100);
    const phone = clean(b.phone, 30);
    const email = clean(b.email, 120);
    const school = clean(b.school, 150);
    const studentRegNo = normReg(b.studentRegNo);
    const homeAddress = clean(b.homeAddress, 300);
    const relationship = clean(b.relationship, 60);

    if (fullName.length < 3) {
        return json({
            error: "Enter your full name."
        }, 400);
    }

    if (!/^\+?[0-9 ()-]{7,30}$/.test(phone)) {
        return json({
            error: "Enter a valid phone number."
        }, 400);
    }

    if (!school || !REG_RE.test(studentRegNo)) {
        return json({
            error: "Enter the school name and student's registration number."
        }, 400);
    }

    const id = crypto.randomUUID();

    await set("parent:" + id, {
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
});


// ======================================================
// GUIDANCE REGISTRATION
// ======================================================

router.post("/guidance/register", async ({ request }) => {

    const b = await bodyJson(request);

    const fullName = clean(b.fullName, 100);
    const phone = clean(b.phone, 30);
    const email = clean(b.email, 120);
    const school = clean(b.school, 150);
    const relationship = clean(b.relationship, 80);
    const studentRegNo = normReg(b.studentRegNo);

    if (fullName.length < 3) {
        return json({
            error: "Enter your full name."
        }, 400);
    }

    if (!/^\+?[0-9 ()-]{7,30}$/.test(phone)) {
        return json({
            error: "Enter a valid phone number."
        }, 400);
    }

    if (!REG_RE.test(studentRegNo) || !school) {
        return json({
            error: "Enter the school name and student's registration number."
        }, 400);
    }

    const id = crypto.randomUUID();

    await set("guidance:" + id, {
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

    return json({
        ok: true,
        message: "Guidance registration submitted successfully.",
        id
    });
});


// ======================================================
// CHECK REGISTRATION STATUS
// ======================================================

router.get("/status", async ({ request }) => {

    const regNo = normReg(
        new URL(request.url).searchParams.get("reg")
    );

    if (!REG_RE.test(regNo)) {
        return json({
            error: "Enter a valid registration number."
        }, 400);
    }

    const r = await get("student:" + regNo);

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
});


// ======================================================
// ADMIN DASHBOARD SUMMARY
// ======================================================

router.get("/admin/summary", async ({ request }) => {

    const a = await requireAdmin(request);

    if (a.error) return a.error;

    const id = a.session.schoolId;

    const [
        students,
        parents,
        guidance,
        teachers,
        attendance
    ] = await Promise.all([
        schoolRecords("student", id),
        schoolRecords("parent", id),
        schoolRecords("guidance", id),
        schoolRecords("teacher", id),
        schoolRecords("attendance", id)
    ]);

    return json({
        students: students.length,
        parents: parents.length,
        guidance: guidance.length,
        teachers: teachers.length,
        attendance: attendance.length
    });
});


// ======================================================
// VIEW STUDENT RECORDS
// ======================================================

router.get("/admin/registrations", async ({ request }) => {

    const a = await requireAdmin(request);

    if (a.error) return a.error;

    const records = (
        await schoolRecords("student", a.session.schoolId)
    ).sort((x, y) =>
        y.submittedAt.localeCompare(x.submittedAt)
    );

    return json({
        registrations: records
    });
});


// ======================================================
// APPROVE OR REJECT STUDENTS
// ======================================================

router.post("/admin/decision", async ({ request }) => {

    const a = await requireAdmin(request);

    if (a.error) return a.error;

    const b = await bodyJson(request);

    const regNo = normReg(b.regNo);

    if (
        !REG_RE.test(regNo) ||
        !["Pending", "Approved", "Rejected"].includes(b.status)
    ) {
        return json({
            error: "Invalid registration number or status."
        }, 400);
    }

    const r = await get("student:" + regNo);

    if (!r) {
        return json({
            error: "Student registration not found."
        }, 404);
    }

    if (r.schoolId !== a.session.schoolId) {
        return json({
            error: "You cannot modify another school's record."
        }, 403);
    }

    r.status = b.status;
    r.reviewedAt = now();
    r.reviewedBy = a.session.username;

    await set("student:" + regNo, r);

    return json({
        ok: true,
        registration: r
    });
});


// ======================================================
// DELETE STUDENT RECORD
// ======================================================

router.post("/admin/delete", async ({ request }) => {

    const a = await requireAdmin(request);

    if (a.error) return a.error;

    const b = await bodyJson(request);
    const regNo = normReg(b.regNo);

    const r = await get("student:" + regNo);

    if (!r) {
        return json({
            error: "Registration not found."
        }, 404);
    }

    if (r.schoolId !== a.session.schoolId) {
        return json({
            error: "You cannot delete another school's record."
        }, 403);
    }

    await del("student:" + regNo);

    return json({ ok: true });
});


// ======================================================
// PARENT, GUIDANCE AND ATTENDANCE RECORDS
// ======================================================

for (const [route, kind, keyName] of [
    ["parents", "parent", "parents"],
    ["guidance", "guidance", "guidance"],
    ["attendance", "attendance", "attendance"]
]) {

    router.get("/admin/" + route, async ({ request }) => {

        const a = await requireAdmin(request);

        if (a.error) return a.error;

        const records = await schoolRecords(
            kind,
            a.session.schoolId
        );

        records.sort((x, y) =>
            String(y.submittedAt || y.date || "")
                .localeCompare(String(x.submittedAt || x.date || ""))
        );

        return json({
            [keyName]: records
        });
    });
}


// ======================================================
// CREATE TEACHER ACCOUNT
// ======================================================

router.post("/admin/teachers/create", async ({ request }) => {

    const a = await requireAdmin(request);

    if (a.error) return a.error;

    const b = await bodyJson(request);

    const username = clean(b.username, 60).toLowerCase();
    const password = String(b.password || "");
    const fullName = clean(b.fullName, 100);

    if (!/^[a-z0-9_.-]{3,60}$/.test(username)) {
        return json({
            error: "Enter a valid teacher username."
        }, 400);
    }

    if (password.length < 8 || password.length > 128) {
        return json({
            error: "Teacher password must be at least 8 characters."
        }, 400);
    }

    if (fullName.length < 3) {
        return json({
            error: "Enter the teacher's full name."
        }, 400);
    }

    const key = "teacher-user:" + u
