// ============================================
// SCHOOL REGISTRATION WEBSITE
// CLOUDFLARE WORKERS BACKEND
// ============================================

// No subscriptions
// No trials
// No payments
// No expiry restrictions

const PREFIX = "schoolreg:";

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

function normalize(value) {
    return String(value || "").trim().toLowerCase();
}

function generateId() {
    return crypto.randomUUID();
}

function generateRegistrationNumber() {
    return "SR" +
        new Date().getFullYear() +
        "-" +
        crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase();
}

async function hashPassword(password) {
    const encoder = new TextEncoder();

    const salt = crypto.getRandomValues(new Uint8Array(16));

    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    const hash = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt,
            iterations: 100000,
            hash: "SHA-256"
        },
        key,
        256
    );

    return {
        salt: Array.from(salt),
        hash: Array.from(new Uint8Array(hash))
    };
}

async function verifyPassword(password, stored) {
    if (!stored || !stored.salt || !stored.hash) {
        return false;
    }

    const encoder = new TextEncoder();

    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    const hash = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: new Uint8Array(stored.salt),
            iterations: 100000,
            hash: "SHA-256"
        },
        key,
        256
    );

    const result = Array.from(new Uint8Array(hash));

    return result.every((value, index) =>
        value === stored.hash[index]
    );
}

async function readJSON(request) {
    return request.json();
}

async function save(db, key, value) {
    await db.put(
        PREFIX + key,
        JSON.stringify(value)
    );
}

async function get(db, key) {
    const value = await db.get(PREFIX + key);

    return value ? JSON.parse(value) : null;
}

async function getAll(db, prefix) {
    const result = await db.list({
        prefix: PREFIX + prefix
    });

    const records = [];

    for (const item of result.keys) {
        const record = await get(
            db,
            item.name.slice(PREFIX.length)
        );

        if (record) records.push(record);
    }

    return records;
}

function getToken(request) {
    const authorization =
        request.headers.get("Authorization") || "";

    return authorization.startsWith("Bearer ")
        ? authorization.slice(7)
        : "";
}

async function requireAdmin(request, db) {
    const token = getToken(request);

    if (!token) return null;

    const session = await get(db, "admin_session:" + token);

    if (!session) return null;

    return session;
}

async function requireTeacher(request, db) {
    const token = getToken(request);

    if (!token) return null;

    const session = await get(db, "teacher_session:" + token);

    if (!session) return null;

    return session;
}

function sameSchool(record, session) {
    return record.schoolId === session.schoolId;
}


// ============================================
// MAIN WORKER
// ============================================

export default {

async fetch(request, env) {

    if (request.method === "OPTIONS") {
        return new Response(null, {
            status: 204,
            headers: {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Headers":
                    "Content-Type, Authorization",
                "Access-Control-Allow-Methods":
                    "GET, POST, OPTIONS"
            }
        });
    }

    const db = env.SCHOOL_DATA;

    if (!db) {
        return json({
            success: false,
            message: "Database connection is missing. Check your Cloudflare KV configuration."
        }, 500);
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    try {

        // ====================================
        // SCHOOL REGISTRATION
        // ====================================

        if (
            path === "/school/register" &&
            method === "POST"
        ) {

            const body = await readJSON(request);

            if (
                !body.schoolName ||
                !body.username ||
                !body.password ||
                !body.adminName
            ) {
                return json({
                    success: false,
                    message: "Complete all required school details."
                }, 400);
            }

            if (body.password.length < 8) {
                return json({
                    success: false,
                    message: "Password must contain at least 8 characters."
                }, 400);
            }

            const schools = await getAll(db, "school:");

            const exists = schools.some(school =>
                normalize(school.schoolName) ===
                normalize(body.schoolName)
            );

            if (exists) {
                return json({
                    success: false,
                    message: "This school is already registered."
                }, 409);
            }

            const usernameExists = schools.some(school =>
                normalize(school.username) ===
                normalize(body.username)
            );

            if (usernameExists) {
                return json({
                    success: false,
                    message: "This administrator username is already in use."
                }, 409);
            }

            const schoolId = generateId();

            const password = await hashPassword(body.password);

            const school = {
                id: schoolId,
                schoolName: body.schoolName,
                address: body.address || "",
                adminName: body.adminName,
                username: body.username,
                password,
                createdAt: new Date().toISOString()
            };

            await save(db, "school:" + schoolId, school);

            const token = generateId();

            await save(db, "admin_session:" + token, {
                schoolId,
                username: body.username,
                createdAt: Date.now()
            });

            return json({
                success: true,
                message: "School registered successfully.",
                token,
                school: {
                    schoolId,
                    schoolName: school.schoolName,
                    adminName: school.adminName
                }
            });

        }


        // ====================================
        // ADMIN LOGIN
        // ====================================

        if (
            path === "/admin/login" &&
            method === "POST"
        ) {

            const body = await readJSON(request);

            const schools = await getAll(db, "school:");

            const school = schools.find(item =>
                normalize(item.username) ===
                normalize(body.username)
            );

            if (
                !school ||
                !(await verifyPassword(
                    body.password,
                    school.password
                ))
            ) {
                return json({
                    success: false,
                    message: "Incorrect username or password."
                }, 401);
            }

            const token = generateId();

            await save(db, "admin_session:" + token, {
                schoolId: school.id,
                username: school.username,
                createdAt: Date.now()
            });

            return json({
                success: true,
                message: "Login successful.",
                token,
                school: {
                    schoolName: school.schoolName,
                    adminName: school.adminName
                }
            });

        }


        // ====================================
        // ADMIN LOGOUT
        // ====================================

        if (
            path === "/admin/logout" &&
            method === "POST"
        ) {

            const token = getToken(request);

            if (token) {
                await db.delete(
                    PREFIX + "admin_session:" + token
                );
            }

            return json({
                success: true,
                message: "Logged out successfully."
            });

        }


        // ====================================
        // STUDENT REGISTRATION
        // ====================================

        if (
            (
                path === "/student/register" ||
                path === "/register"
            ) &&
            method === "POST"
        ) {

            const form = await request.formData();

            const fullName = form.get("fullName");
            const age = form.get("age");
            const gender = form.get("gender");
            const schoolName = form.get("schoolName");
            const phone = form.get("phone");
            const className = form.get("className");

            if (
                !fullName ||
                !age ||
                !gender ||
                !schoolName ||
                !phone ||
                !className
            ) {
                return json({
                    success: false,
                    message: "Complete all required student details."
                }, 400);
            }

            const schools = await getAll(db, "school:");

            const school = schools.find(item =>
                normalize(item.schoolName) ===
                normalize(schoolName)
            );

            if (!school) {
                return json({
                    success: false,
                    message: "School not found. Check the school name."
                }, 404);
            }

            const photo = form.get("photo");

            if (
                !photo ||
                typeof photo === "string" ||
                !photo.size
            ) {
                return json({
                    success: false,
                    message: "A student photograph is required."
                }, 400);
            }

            if (photo.size > 5 * 1024 * 1024) {
                return json({
                    success: false,
                    message: "Student photograph must not exceed 5 MB."
                }, 400);
            }

            if (![
                "image/jpeg",
                "image/png",
                "image/webp"
            ].includes(photo.type)) {
                return json({
                    success: false,
                    message: "Upload a JPG, PNG or WEBP photograph."
                }, 400);
            }

            const registrations = await getAll(
                db,
                "student:"
            );

            const registrationNumber =
                generateRegistrationNumber();

            const student = {
                id: generateId(),
                schoolId: school.id,
                registrationNumber,
                fullName,
                age,
                gender,
                formerSchool: form.get("formerSchool") || "",
                className,
                schoolName: school.schoolName,
                phone,
                photo: {
                    type: photo.type,
                    data: Array.from(
                        new Uint8Array(await photo.arrayBuffer())
                    )
                },
                status: "Registered",
                createdAt: new Date().toISOString()
            };

            await save(
                db,
                "student:" + student.id,
                student
            );

            await save(
                db,
                "student_reg:" + registrationNumber,
                {
                    studentId: student.id,
                    schoolId: school.id
                }
            );

            return json({
                success: true,
                message: "Student registration successful.",
                registrationNumber
            });

        }


        // ====================================
        // PARENT REGISTRATION
        // ====================================

        if (
            path === "/parent/register" &&
            method === "POST"
        ) {

            const body = await readJSON(request);

            const schools = await getAll(db, "school:");

            const school = schools.find(item =>
                normalize(item.schoolName) ===
                normalize(body.schoolName)
            );

            if (!school) {
                return json({
                    success: false,
                    message: "School not found."
                }, 404);
            }

            const parent = {
                id: generateId(),
                schoolId: school.id,
                fullName: body.fullName,
                phone: body.phone,
                email: body.email || "",
                homeAddress: body.homeAddress,
                relationship: body.relationship,
                createdAt: new Date().toISOString()
            };

            if (
                !parent.fullName ||
                !parent.phone ||
                !parent.homeAddress ||
                !parent.relationship
            ) {
                return json({
                    success: false,
                    message: "Complete all required parent details."
                }, 400);
            }

            await save(
                db,
                "parent:" + parent.id,
                parent
            );

            return json({
                success: true,
                message: "Parent registered successfully."
            });

        }


        // ====================================
        // STUDENT STATUS CHECK
        // ====================================

        if (
            path === "/status" &&
            method === "GET"
        ) {

            const reg = url.searchParams.get("reg");

            if (!reg) {
                return json({
                    success: false,
                    message: "Enter a registration number."
                }, 400);
            }

            const registration = await get(
                db,
                "student_reg:" + reg
            );

            if (!registration) {
                return json({
                    success: false,
                    message: "Registration number not found."
                }, 404);
            }

            const student = await get(
                db,
                "student:" + registration.studentId
            );

            if (!student) {
                return json({
                    success: false,
                    message: "Student record not found."
                }, 404);
            }

            return json({
                success: true,
                message: "Registration found.",
                student: {
                    fullName: student.fullName,
                    registrationNumber: student.registrationNumber,
                    schoolName: student.schoolName,
                    className: student.className,
                    status: student.status
                }
            });

        }


        // ====================================
        // ADMIN DASHBOARD SUMMARY
        // ====================================

        if (
            path === "/admin/summary" &&
            method === "GET"
        ) {

            const session = await requireAdmin(
                request,
                db
            );

            if (!session) {
                return json({
                    success: false,
                    message: "Administrator login required."
                }, 401);
            }

            const students = (
                await getAll(db, "student:")
            ).filter(item => sameSchool(item, session));

            const parents = (
                await getAll(db, "parent:")
            ).filter(item => sameSchool(item, session));

            const teachers = (
                await getAll(db, "teacher:")
            ).filter(item => sameSchool(item, session));

            const attendance = (
                await getAll(db, "attendance:")
            ).filter(item => sameSchool(item, session));

            return json({
                success: true,
                students: students.length,
                parents: parents.length,
                teachers: teachers.length,
                attendance: attendance.length
            });

        }


        // ====================================
        // ADMIN VIEW RECORDS
        // ====================================

        const recordRoutes = {
            "/admin/registrations": "student:",
            "/admin/parents": "parent:",
            "/admin/teachers": "teacher:",
            "/admin/attendance": "attendance:",
            "/admin/results": "result:",
            "/admin/guidance": "guidance:"
        };

        if (
            method === "GET" &&
            recordRoutes[path]
        ) {

            const session = await requireAdmin(
                request,
                db
            );

            if (!session) {
                return json({
                    success: false,
                    message: "Administrator login required."
                }, 401);
            }

            const records = (
                await getAll(db, recordRoutes[path])
            ).filter(item => sameSchool(item, session));

            return json({
                success: true,
                records
            });

        }


        // ====================================
        // CREATE TEACHER
        // ====================================

        if (
            path === "/admin/teachers/create" &&
            method === "POST"
        ) {

            const session = await requireAdmin(
                request,
                db
            );

            if (!session) {
                return json({
                    success: false,
                    message: "Administrator login required."
                }, 401);
            }

            const body = await readJSON(request);

            if (
                !body.fullName ||
                !body.username ||
                !body.password
            ) {
                return json({
                    success: false,
                    message: "Complete all required teacher details."
                }, 400);
            }

            if (body.password.length < 8) {
                return json({
                    success: false,
                    message: "Teacher password must contain at least 8 characters."
                }, 400);
            }

            const teachers = await getAll(db, "teacher:");

            const exists = teachers.some(item =>
                item.schoolId === session.schoolId &&
                normalize(item.username) ===
                normalize(body.username)
            );

            if (exists) {
                return jso
