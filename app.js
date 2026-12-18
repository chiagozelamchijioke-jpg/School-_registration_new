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
