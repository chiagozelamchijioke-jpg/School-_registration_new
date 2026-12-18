 const PREFIX = "schoolreg:";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Content-Type": "application/json"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: CORS_HEADERS
  });
}

function makeId() {
  return crypto.randomUUID();
}

function makeRegNumber() {
  return "SR" + Date.now().toString().slice(-8) +
    Math.floor(100 + Math.random() * 900);
}

async function getData(env, key) {
  return await env.SCHOOL_DATA.get(PREFIX + key, "json");
}

async function saveData(env, key, value) {
  await env.SCHOOL_DATA.put(
    PREFIX + key,
    JSON.stringify(value)
  );
}

async function deleteData(env, key) {
  await env.SCHOOL_DATA.delete(PREFIX + key);
}

async function listData(env, prefix) {
  const result = await env.SCHOOL_DATA.list({
    prefix: PREFIX + prefix
  });

  const records = [];

  for (const item of result.keys) {
    const value = await getData(
      env,
      item.name.slice(PREFIX.length)
    );

    if (value) records.push(value);
  }

  return records;
}

async function hashPassword(password) {
  const encoder = new TextEncoder();

  const salt = crypto.getRandomValues(
    new Uint8Array(16)
  );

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

async function verifyPassword(password, saved) {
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
      salt: new Uint8Array(saved.salt),
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  const actual = new Uint8Array(hash);

  return actual.every(
    (value, index) => value === saved.hash[index]
  );
}

async function createToken(env, user) {
  const token = makeId() + "." + makeId();

  await saveData(env, "session:" + token, {
    userId: user.id,
    schoolId: user.schoolId,
    role: user.role,
    createdAt: Date.now()
  });

  return token;
}

async function authenticate(request, env) {
  const header = request.headers.get("Authorization");

  if (!header || !header.startsWith("Bearer ")) {
    return null;
  }

  const token = header.slice(7);

  const session = await getData(
    env,
    "session:" + token
  );

  if (!session) return null;

  return session;
}

async function requireAdmin(request, env) {
  const user = await authenticate(request, env);

  if (!user || user.role !== "admin") {
    return null;
  }

  return user;
}

async function requireTeacher(request, env) {
  const user = await authenticate(request, env);

  if (!user || user.role !== "teacher") {
    return null;
  }

  return user;
}
async function registerSchool(request, env) {
  const data = await request.json();

  if (!data.schoolName || !data.username || !data.password) {
    return json({
      success: false,
      message: "Complete all required school details."
    }, 400);
  }

  if (data.password.length < 8) {
    return json({
      success: false,
      message: "Password must contain at least 8 characters."
    }, 400);
  }

  const username = data.username.trim().toLowerCase();

  if (await getData(env, "adminuser:" + username)) {
    return json({
      success: false,
      message: "Username already exists."
    }, 409);
  }

  const schoolId = makeId();

  const admin = {
    id: makeId(),
    schoolId,
    schoolName: data.schoolName.trim(),
    username,
    password: await hashPassword(data.password),
    role: "admin",
    createdAt: new Date().toISOString()
  };

  await saveData(env, "school:" + schoolId, {
    id: schoolId,
    schoolName: data.schoolName.trim(),
    createdAt: new Date().toISOString()
  });

  await saveData(env, "admin:" + admin.id, admin);

  await saveData(env, "adminuser:" + username, {
    id: admin.id,
    schoolId
  });

  const token = await createToken(env, admin);

  return json({
    success: true,
    message: "School registered successfully.",
    schoolId,
    token,
    admin: {
      username,
      schoolName: admin.schoolName
    }
  });
}

async function adminLogin(request, env) {
  const data = await request.json();

  if (!data.username || !data.password) {
    return json({
      success: false,
      message: "Enter username and password."
    }, 400);
  }

  const username = data.username.trim().toLowerCase();

  const account = await getData(
    env,
    "adminuser:" + username
  );

  if (!account) {
    return json({
      success: false,
      message: "Invalid login details."
    }, 401);
  }

  const admin = await getData(
    env,
    "admin:" + account.id
  );

  if (!admin || !(await verifyPassword(data.password, admin.password))) {
    return json({
      success: false,
      message: "Invalid login details."
    }, 401);
  }

  const token = await createToken(env, admin);

  return json({
    success: true,
    message: "Login successful.",
    token,
    admin: {
      username: admin.username,
      schoolName: admin.schoolName,
      schoolId: admin.schoolId
    }
  });
   }
async function registerStudent(request, env) {
  const data = await request.json();

  if (
    !data.fullName ||
    !data.schoolName ||
    !data.className
  ) {
    return json({
      success: false,
      message: "Complete the required student information."
    }, 400);
  }

  if (data.studentPhoto && (
    typeof data.studentPhoto !== "string" ||
    data.studentPhoto.length > 200000
  )) {
    return json({
      success: false,
      message: "Student photo is too large."
    }, 400);
  }

  const registrationNumber = makeRegNumber();

  const student = {
    id: makeId(),
    registrationNumber,
    fullName: data.fullName,
    age: data.age || "",
    gender: data.gender || "",
    formerSchool: data.formerSchool || "",
    className: data.className,
    schoolName: data.schoolName,
    phone: data.phone || "",
    studentPhoto: data.studentPhoto || "",
    createdAt: new Date().toISOString()
  };

  await saveData(
    env,
    "student:" + registrationNumber,
    student
  );

  return json({
    success: true,
    message: "Student registered successfully.",
    registrationNumber
  });
}

async function registerParent(request, env) {
  const user = await authenticate(request, env);

  if (!user || user.role !== "admin") {
    return json({
      success: false,
      message: "Administrator access required."
    }, 401);
  }

  const data = await request.json();

  if (!data.fullName || !data.phone) {
    return json({
      success: false,
      message: "Parent name and phone are required."
    }, 400);
  }

  const parent = {
    id: makeId(),
    schoolId: user.schoolId,
    fullName: data.fullName,
    phone: data.phone,
    homeAddress: data.homeAddress || "",
    relationship: data.relationship || "",
    email: data.email || "",
    createdAt: new Date().toISOString()
  };

  await saveData(
    env,
    "parent:" + parent.id,
    parent
  );

  return json({
    success: true,
    message: "Parent record saved successfully.",
    parent
  });
}

async function createTeacher(request, env) {
  const user = await requireAdmin(request, env);

  if (!user) {
    return json({
      success: false,
      message: "Administrator access required."
    }, 401);
  }

  const data = await request.json();

  if (!data.fullName || !data.username || !data.password) {
    return json({
      success: false,
      message: "Complete all teacher details."
    }, 400);
  }

  if (data.password.length < 8) {
    return json({
      success: false,
      message: "Password must contain at least 8 characters."
    }, 400);
  }

  const username = data.username.trim().toLowerCase();

  if (await getData(env, "teacheruser:" + username)) {
    return json({
      success: false,
      message: "Teacher username already exists."
    }, 409);
  }

  const teacher = {
    id: makeId(),
    schoolId: user.schoolId,
    fullName: data.fullName,
    username,
    password: await hashPassword(data.password),
    subject: data.subject || "",
    yearsAtSchool: data.yearsAtSchool || "",
    startTime: data.startTime || "",
    role: "teacher",
    createdAt: new Date().toISOString()
  };

  await saveData(
    env,
    "teacher:" + teacher.id,
    teacher
  );

  await saveData(
    env,
    "teacheruser:" + username,
    {
      id: teacher.id,
      schoolId: user.schoolId
    }
  );

  return json({
    success: true,
    message: "Teacher created successfully."
  });
}

async function teacherLogin(request, env) {
  const data = await request.json();

  if (!data.username || !data.password) {
    return json({
      success: false,
      message: "Enter teacher username and password."
    }, 400);
  }

  const username = data.username.trim().toLowerCase();

  const account = await getData(
    env,
    "teacheruser:" + username
  );

  if (!account) {
    return json({
      success: false,
      message: "Invalid teacher login details."
    }, 401);
  }

  const teacher = await getData(
    env,
    "teacher:" + account.id
  );

  if (
    !teacher ||
    !(await verifyPassword(data.password, teacher.password))
  ) {
    return json({
      success: false,
      message: "Invalid teacher login details."
    }, 401);
  }

  const token = await createToken(env, teacher);

  return json({
    success: true,
    message: "Teacher login successful.",
    token,
    teacher: {
      id: teacher.id,
      fullName: teacher.fullName,
      subject: teacher.subject
    }
  });
}

async function checkStudentStatus(request, env) {
  const url = new URL(request.url);
  const reg = url.searchParams.get("reg");

  if (!reg) {
    return json({
      success: false,
      message: "Enter your registration number."
    }, 400);
  }

  const student = await getData(
    env,
    "student:" + reg
  );

  if (!student) {
    return json({
      success: false,
      message: "Registration number not found."
    }, 404);
  }

  return json({
    success: true,
    student: {
      registrationNumber: student.registrationNumber,
      fullName: student.fullName,
      schoolName: student.schoolName,
      className: student.className
    }
  });
  }
