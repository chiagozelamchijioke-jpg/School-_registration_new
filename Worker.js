
const PREFIX = "schoolreg:";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

function id() {
  return crypto.randomUUID();
}

function key(type, value) {
  return PREFIX + type + ":" + value;
}

async function get(env, type, value) {
  const result = await env.SCHOOL_DATA.get(key(type, value));
  return result ? JSON.parse(result) : null;
}

async function put(env, type, value, data) {
  await env.SCHOOL_DATA.put(key(type, value), JSON.stringify(data));
}

async function all(env, type) {
  const result = await env.SCHOOL_DATA.list({ prefix: key(type, "") });
  const records = [];
  for (const item of result.keys) {
    const record = await env.SCHOOL_DATA.get(item.name);
    if (record) records.push(JSON.parse(record));
  }
  return records;
}

async function passwordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password),
    "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 150000,
    hash: "SHA-256"
  }, material, 256);

  return [...salt, ...new Uint8Array(bits)]
    .map(x => x.toString(16).padStart(2, "0")).join("");
}

async function verifyPassword(password, stored) {
  if (!stored) return false;
  const bytes = stored.match(/.{2}/g).map(x => parseInt(x, 16));
  const salt = new Uint8Array(bytes.slice(0, 16));
  const original = bytes.slice(16).map(x => x.toString(16).padStart(2, "0")).join("");

  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password),
    "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 150000,
    hash: "SHA-256"
  }, material, 256);

  const calculated = [...new Uint8Array(bits)]
    .map(x => x.toString(16).padStart(2, "0")).join("");

  return calculated === original;
}

async function readBody(request) {
  const type = request.headers.get("content-type") || "";
  if (type.includes("multipart/form-data")) {
    const form = await request.formData();
    const data = {};
    for (const [name, value] of form.entries()) {
      if (typeof value === "string") {
        data[name] = value;
      } else if (value.size) {
        if (value.size > 5 * 1024 * 1024) {
          throw new Error("Student photo must not exceed 5 MB.");
        }
        const bytes = new Uint8Array(await value.arrayBuffer());
        let binary = "";
        for (const byte of bytes) binary += String.fromCharCode(byte);
        data[name] = `data:${value.type};base64,${btoa(binary)}`;
      }
    }
    return data;
  }
  return request.json();
}

async function createSession(env, user) {
  const token = id() + id();
  await put(env, "session", token, {
    ...user,
    createdAt: Date.now()
  });
  return token;
}

async function currentUser(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.replace(/^Bearer\s+/i, "");
  if (!token) return null;
  const session = await get(env, "session", token);
  if (!session || Date.now() - session.createdAt > 7 * 86400000) return null;
  return session;
}

async function adminOnly(request, env) {
  const user = await currentUser(request, env);
  return user && user.role === "admin" ? user : null;
}

async function schoolByName(env, name) {
  const schools = await all(env, "school");
  return schools.find(s => s.schoolName.toLowerCase() === String(name || "").toLowerCase());
}

function registrationNumber() {
  return "SR" + new Date().getFullYear() +
    crypto.randomUUID().replace(/-/g, "").slice(0, 7).toUpperCase();
}

async function saveFinance(request, env, type, user) {
  const data = await readBody(request);
  const recordId = id();

  const record = {
    ...data,
    id: recordId,
    schoolId: user.schoolId,
    createdAt: new Date().toISOString()
  };

  if (type === "fee") {
    if (!data.session || !data.className) {
      return json({ success: false, message: "Session and class are required." }, 400);
    }

    for (const field of ["tuition", "examination", "development", "sports", "other"]) {
      const amount = Number(data[field] || 0);
      if (!Number.isFinite(amount) || amount < 0) {
        return json({ success: false, message: "Invalid fee amount." }, 400);
      }
      record[field] = amount;
    }

    record.total = record.tuition + record.examination +
      record.development + record.sports + record.other;

    await put(env, "fee", user.schoolId + ":" + data.session + ":" +
      encodeURIComponent(data.className), record);
  }

  if (type === "payment") {
    const student = await get(env, "student", data.reg);
    if (!student || student.schoolId !== user.schoolId) {
      return json({ success: false, message: "Student not found in your school." }, 404);
    }

    const amount = Number(data.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
      return json({ success: false, message: "Enter a valid payment amount." }, 400);
    }

    record.registrationNumber = data.reg;
    record.amount = amount;
    record.receiptNumber = "REC-" + Date.now();

    await put(env, "payment", recordId, record);
  }

  if (type === "creditor") {
    record.amount = Number(data.amount);
    record.paid = Number(data.paid || 0);

    if (!data.name || !Number.isFinite(record.amount) ||
        record.amount <= 0 || record.paid < 0 ||
        record.paid > record.amount) {
      return json({ success: false, message: "Check creditor details and amounts." }, 400);
    }

    await put(env, "creditor", recordId, record);
  }

  if (type === "expense") {
    record.amount = Number(data.amount);
    if (!data.description || !data.category ||
        !Number.isFinite(record.amount) || record.amount <= 0) {
      return json({ success: false, message: "Check expense details." }, 400);
    }
    await put(env, "expense", recordId, record);
  }

  return json({ success: true, message: "Financial record saved successfully.", record });
}

async function financeRecords(request, env, user) {
  const url = new URL(request.url);
  const type = url.searchParams.get("type");
  const session = url.searchParams.get("session") || "";

  const [fees, payments, creditors, expenses, students] = await Promise.all([
    all(env, "fee"),
    all(env, "payment"),
    all(env, "creditor"),
    all(env, "expense"),
    all(env, "student")
  ]);

  const ownFees = fees.filter(x => x.schoolId === user.schoolId);
  const ownPayments = payments.filter(x => x.schoolId === user.schoolId);
  const ownCreditors = creditors.filter(x => x.schoolId === user.schoolId);
  const ownExpenses = expenses.filter(x => x.schoolId === user.schoolId);
  const ownStudents = students.filter(x => x.schoolId === user.schoolId);

  const debtors = ownStudents.map(student => {
    const fee = ownFees.find(f =>
      f.className === student.className &&
      f.session === session
    );
    const paid = ownPayments
      .filter(p => p.registrationNumber === student.registrationNumber &&
        p.session === session)
      .reduce((sum, p) => sum + Number(p.amount), 0);
    const total = fee ? Number(fee.total) : 0;

    return {
      registrationNumber: student.registrationNumber,
      fullName: student.fullName,
      className: student.className,
      totalFees: total,
      paid,
      balance: Math.max(0, total - paid)
    };
  }).filter(x => x.balance > 0);

  if (type === "fees") return json({ success: true, records: ownFees });
  if (type === "payments") return json({ success: true, records: ownPayments });
  if (type === "debtors" || type === "summary") {
    return json({ success: true, records: debtors });
  }
  if (type === "creditors") return json({ success: true, records: ownCreditors });
  if (type === "expenses") return json({ success: true, records: ownExpenses });

  return json({
    success: true,
    records: {
      fees: ownFees,
      payments: ownPayments,
      debtors,
      creditors: ownCreditors,
      expenses: ownExpenses
    }
  });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    if (!env.SCHOOL_DATA) {
      return json({
        success: false,
        message: "SCHOOL_DATA KV binding is missing. Check wrangler.json."
      }, 500);
    }

    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/api/health" || path === "/health") {
        return json({ success: true, message: "School Registration backend connected." });
      }

      // SCHOOL REGISTRATION
      if (["/api/school/register", "/school/register"].includes(path) &&
          request.method === "POST") {
        const data = await readBody(request);
        if (!data.schoolName || !data.username || !data.password) {
          return json({ success: false, message: "School name, username and password are required." }, 400);
        }

        if (await get(env, "username", data.username.toLowerCase())) {
          return json({ success: false, message: "Username already exists." }, 409);
        }

        const schoolId = id();
        const school = {
          schoolId,
          schoolName: data.schoolName.trim(),
          adminName: data.adminName || data.fullName || data.schoolName,
          createdAt: new Date().toISOString()
        };

        const admin = {
          username: data.username.toLowerCase(),
          passwordHash: await passwordHash(data.password),
          schoolId,
          schoolName: school.schoolName,
          role: "admin"
        };

        await put(env, "school", schoolId, school);
        await put(env, "admin", schoolId, admin);
        await put(env, "username", admin.username, { schoolId });

        const token = await createSession(env, {
          role: "admin",
          schoolId,
          username: admin.username,
          schoolName: school.schoolName
        });

        return json({ success: true, message: "School registered successfully.",
          school, token, admin: { username: admin.username, schoolName: school.schoolName } });
      }

      // ADMIN LOGIN
      if (["/api/admin/login", "/admin/login"].includes(path) &&
          request.method === "POST") {
        const data = await readBody(request);
        const username = String(data.username || "").toLowerCase();
        const owner = await get(env, "username", username);
        const admin = owner ? await get(env, "admin", owner.schoolId) : null;

        if (!admin || !(await verifyPassword(data.password || "", admin.passwordHash))) {
          return json({ success: false, message: "Incorrect username or password." }, 401);
        }

        const token = await createSession(env, {
          role: "admin",
          schoolId: admin.schoolId,
          username,
          schoolName: admin.schoolName
        });

        return json({ success: true, token,
          admin: { username, schoolName: admin.schoolName, schoolId: admin.schoolId },
          school: await get(env, "school", admin.schoolId) });
      }

      // STUDENT REGISTRATION
      if (["/api/student/register", "/student/register", "/register"].includes(path) &&
          request.method === "POST") {
        const data = await readBody(request);
        if (!data.fullName || !data.schoolName || !data.className) {
          return json({ success: false, message: "Complete the required student fields." }, 400);
        }

        const school = await schoolByName(env, data.schoolName);
        if (!school) {
          return json({ success: false, message: "School not found. Check the school name." }, 404);
        }

        const reg = registrationNumber();
        const student = {
          ...data,
          registrationNumber: reg,
          registrationNumberAlias: reg,
          schoolId: school.schoolId,
          status: "Pending",
          createdAt: new Date().toISOString()
        };

        await put(env, "student", reg, student);
        return json({ success: true, message: "Student registered successfully.",
          registrationNumber: reg, regNo: reg });
      }

      // STUDENT STATUS
      if (["/api/student/status", "/status"].includes(path) &&
          request.method === "GET") {
        const reg = url.searchParams.get("reg");
        const student = reg ? await get(env, "student", reg) : null;
        if (!student) return json({ success: false, message: "Registration number not found." }, 404);
        return json({ success: true, student });
      }

      // PARENT REGISTRATION
      if (["/api/parent/register", "/parent/register"].includes(path) &&
          request.method === "POST") {
        const data = await readBody(request);
        if (!data.fullName || !data.phone) {
          return json({ success: false, message: "Parent name and phone are required." }, 400);
        }

        let schoolId = "";
        if (data.studentRegNo) {
          const student = await get(env, "student", data.studentRegNo);
          if (student) schoolId = student.schoolId;
        }
        if (!schoolId && data.schoolName) {
          const school = await schoolByName(env, data.schoolName);
          if (school) schoolId = school.schoolId;
        }

        const parent = {
          ...data,
          id: id(),
          schoolId,
          createdAt: new Date().toISOString()
        };
        await put(env, "parent", parent.id, parent);
        return json({ success: true, message: "Parent registered successfully." });
      }

      // ADMIN PROFILE
      if (["/api/admin/me", "/admin/me"].includes(path) &&
          request.method === "GET") {
        const user = await adminOnly(request, env);
        if (!user) return json({ success: false, message: "Administrator login required." }, 401);
        return json({ success: true, admin: user,
          school: await get(env, "school", user.schoolId) });
      }

      // TEACHER CREATION
      if (["/api/teacher/create", "/teacher/create"].includes(path) &&
          request.method === "POST") {
        const user = await adminOnly(request, env);
        if (!user) return json({ success: false, message: "Administrator login required." }, 401);
        const data = await readBody(request);
        if (!data.fullName || !data.username || !data.password) {
          return json({ success: false, message: "Teacher name, username and password are required." }, 400);
        }

        const teacherId = id();
        const teacher = {
          ...data,
          teacherId,
          schoolId: user.schoolId,
          passwordHash: await passwordHash(data.password),
          createdAt: new Date().toISOString()
        };
        delete teacher.password;
        await put(env, "teacher", teacherId, teacher);
        return json({ success: true, message: "Teacher created successfully." });
      }

      // TEACHER LOGIN
      if (["/api/teacher/login", "/teacher/login"].includes(path) &&
          request.method === "POST") {
        const data = await readBody(request);
        const teachers = await all(env, "teacher");
        const teacher = teachers.find(t =>
          t.username === data.username && t.schoolId &&
          t.passwordHash
        );

        if (!teacher || !(await verifyPassword(data.password || "", teacher.passwordHash))) {
          return json({ success: false, message: "Incorrect teacher login details." }, 401);
        }

        const token = await createSession(env, {
          role: "teacher",
          userId: teacher.teacherId,
          schoolId: teacher.schoolId,
          teacherName: teacher.fullName
        });
        return json({ success: true, token, teacher });
      }

      // TEACHER ATTENDANCE
      if (["/api/teacher/attendance", "/teacher/attendance"].includes(path) &&
          request.method === "POST") {
        const user = await currentUser(request, env);
        if (!user || user.role !== "teacher") {
          return json({ success: false, message: "Teacher login required." }, 401);
        }
        const data = await readBody(request);
        const attendance = {
          ...data,
          id: id(),
          teacherId: user.userId,
          schoolId: user.schoolId,
          createdAt: new Date().toISOString()
        };
        await put(env, "attendance", attendance.id, attendance);
        return json({ success: true, message: "Attendance saved." });
      }

      // EXAMINATION RESULTS
      if (["/api/admin/result", "/admin/result"].includes(path) &&
          request.method === "POST") {
        const user = await adminOnly(request, env);
        if (!user) return json({ success: false, message: "Administrator login required." }, 401);
        const data = await readBody(request);
        const result = { ...data, id: id(), schoolId: user.schoolId };
        await put(env, "result", result.id, result);
        return json({ success: true, message: "Examination result saved." });
      }

      // GUIDANCE / DISCIPLINARY REPORT
      if (["/api/admin/guidance", "/admin/guidance"].includes(path) &&
          request.method === "POST") {
        const user = await adminOnly(request, env);
        if (!user) return json({ success: false, message: "Administrator login required." }, 401);
        const data = await readBody(request);
        const report = { ...data, id: id(), schoolId: user.schoolId,
          createdAt: new Date().toISOString() };
        await put(env, "guidance", report.id, report);
        return json({ success: true, message: "Guidance report saved." });
      }

      // FINANCE
      const financeUser = await adminOnly(request, env);
      if (path.startsWith("/api/finance/")) {
        if (!financeUser) return json({ success: false, message: "Administrator login required." }, 401);

        const type = path.split("/").pop();
        if (request.method === "POST" &&
            ["fee", "payment", "creditor", "expense"].includes(type)) {
          return await saveFinance(request, env, type, financeUser);
        }
        if (request.method === "GET" && type === "records") {
          return await financeRecords(request, env, financeUser);
        }
      }

      // ADMIN DASHBOARD
      if (["/api/admin/dashboard", "/admin/dashboard", "/admin/summary"].includes(path) &&
          request.method === "GET") {
        const user = await adminOnly(request, env);
        if (!user) return json({ success: false, message: "Administrator login required." }, 401);

        const types = ["student", "parent", "teacher", "attendance", "result", "guidance"];
        const data = {};
        for (const type of types) {
          data[type + "s"] = (await all(env, type)).filter(x => x.schoolId === user.schoolId);
        }
        data.students = data.students || [];
        return json({ success: true, ...data });
      }

      // ADMIN REGISTRATIONS
      if (["/api/admin/registrations", "/admin/registrations"].includes(path) &&
          request.method === "GET") {
        const user = await adminOnly(request, env);
        if (!user) return json({ success: false, message: "Administrator login required." }, 401);
        const students = (await all(env, "student")).filter(x => x.schoolId === user.schoolId);
        return json({ success: true, registrations: students, students });
      }

      // APPROVE / REJECT STUDENT
      if (["/api/admin/decision", "/admin/decision"].includes(path) &&
          request.method === "POST") {
        const user = await adminOnly(request, env);
        if (!user) return json({ success: false, message: "Administrato

      // APPROVE / REJECT STUDENT
      if (["/api/admin/decision", "/admin/decision"].includes(path) &&
          request.method === "POST") {
        const user = await adminOnly(request, env);
        if (!user) {
          return json({ success: false, message: "Administrator login required." }, 401);
        }

        const data = await readBody(request);
        const reg = data.reg || data.registrationNumber;
        const student = await get(env, "student", reg);

        if (!student || student.schoolId !== user.schoolId) {
          return json({ success: false, message: "Student not found." }, 404);
        }

        student.status = data.status || data.decision || "Approved";
        await put(env, "student", student.registrationNumber, student);

        return json({ success: true, message: "Student status updated." });
      }

      // DELETE STUDENT
      if (["/api/admin/delete", "/admin/delete"].includes(path) &&
          request.method === "POST") {
        const user = await adminOnly(request, env);
        if (!user) {
          return json({ success: false, message: "Administrator login required." }, 401);
        }

        const data = await readBody(request);
        const reg = data.reg || data.registrationNumber;
        const student = await get(env, "student", reg);

        if (!student || student.schoolId !== user.schoolId) {
          return json({ success: false, message: "Student not found." }, 404);
        }

        await env.SCHOOL_DATA.delete(key("student", reg));

        return json({ success: true, message: "Student deleted." });
      }

      return json({
        success: false,
        message: "API route not found: " + path
      }, 404);

    } catch (error) {
      console.error("Backend error:", error);

      return json({
        success: false,
        message: error.message || "Server error. Please try again."
      }, 500);
    }
  }
};
