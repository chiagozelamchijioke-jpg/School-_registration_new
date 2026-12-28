const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json"
    }
  });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: corsHeaders
      });
    }

    if (!env.DB) {
      return json({
        success: false,
        message: "Database connection is missing."
      }, 500);
    }

    const url = new URL(request.url);
    const path = url.pathname;

    try {

      // TEST CONNECTION
      if (path === "/api/health") {
        return json({
          success: true,
          message: "School Registration Backend Connected"
        });
      }

      // STUDENT REGISTRATION
      if (
        path === "/api/student/register" &&
        request.method === "POST"
      ) {
        const data = await request.json();

        if (
          !data.fullName ||
          !data.schoolName ||
          !data.className
        ) {
          return json({
            success: false,
            message: "Please complete all required fields."
          }, 400);
        }

        const registrationNumber =
          "SR" + crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase();

        await env.DB.prepare(`
          INSERT INTO students (
            registration_number,
            full_name,
            school_name,
            class_name,
            age,
            gender,
            former_school,
            phone
          )
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          registrationNumber,
          data.fullName,
          data.schoolName,
          data.className,
          data.age || "",
          data.gender || "",
          data.formerSchool || "",
          data.phone || ""
        ).run();

        return json({
          success: true,
          message: "Registration successful.",
          registrationNumber
        });
      }

      // CHECK STUDENT STATUS
      if (
        path === "/api/student/status" &&
        request.method === "GET"
      ) {
        const registrationNumber =
          url.searchParams.get("reg");

        if (!registrationNumber) {
          return json({
            success: false,
            message: "Enter your registration number."
          }, 400);
        }

        const student = await env.DB.prepare(`
          SELECT registration_number, full_name,
                 school_name, class_name
          FROM students
          WHERE registration_number = ?
        `).bind(registrationNumber).first();

        if (!student) {
          return json({
            success: false,
            message: "Registration number not found."
          }, 404);
        }

        return json({
          success: true,
          student
        });
      }

      // PARENT REGISTRATION
      if (
        path === "/api/parent/register" &&
        request.method === "POST"
      ) {
        const data = await request.json();

        if (!data.fullName || !data.phone) {
          return json({
            success: false,
            message: "Parent name and phone are required."
          }, 400);
        }

        await env.DB.prepare(`
          INSERT INTO parents (
            full_name,
            phone,
            home_address,
            relationship,
            email
          )
          VALUES (?, ?, ?, ?, ?)
        `).bind(
          data.fullName,
          data.phone,
          data.homeAddress || "",
          data.relationship || "",
          data.email || ""
        ).run();

        return json({
          success: true,
          message: "Parent registered successfully."
        });
      }

      return json({
        success: false,
        message: "API route not found."
      }, 404);

    } catch (error) {
      console.error(error);

      return json({
        success: false,
        message: "Server error. Please try again."
      }, 500);
    }
  }
};

async function financeAdmin(request, env) {
  const user = await requireAdmin(request, env);

  if (!user) {
    return json({
      success: false,
      message: "Administrator access required."
    }, 401);
  }

  return user;
}

async function financeSave(request, env, type) {
  const user = await financeAdmin(request, env);
  if (user instanceof Response) return user;

  const data = await request.json();
  const id = makeId();

  const record = {
    ...data,
    id,
    schoolId: user.schoolId,
    createdAt: new Date().toISOString()
  };

  if (type === "fee") {
    const required = ["session", "className"];
    if (required.some(k => !data[k])) {
      return json({success:false,message:"Session and class are required."},400);
    }

    for (const k of ["tuition","examination","development","sports","other"]) {
      if (!Number.isFinite(Number(data[k])) || Number(data[k]) < 0) {
        return json({success:false,message:"Invalid fee amount."},400);
      }
      record[k] = Number(data[k]);
    }

    record.total = ["tuition","examination","development","sports","other"]
      .reduce((sum,k)=>sum+record[k],0);

    await saveData(env,
      "fee:"+user.schoolId+":"+data.session+":"+encodeURIComponent(data.className),
      record);
  }

  if (type === "payment") {
    const student = await getData(env,"student:"+data.reg);

    if (!student || student.schoolId !== user.schoolId) {
      return json({success:false,message:"Student not found in your school."},404);
    }

    const amount = Number(data.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
      return json({success:false,message:"Invalid payment amount."},400);
    }

    record.registrationNumber = data.reg;
    record.amount = amount;
    record.session = data.session;
    record.method = data.method || "";
    record.reference = data.reference || "";
    record.receiptNumber = "REC-"+Date.now();

    await saveData(env,"payment:"+id,record);
  }

  if (type === "creditor") {
    record.amount = Number(data.amount);
    record.paid = Number(data.paid || 0);

    if (!data.name || record.amount <= 0 ||
        record.paid < 0 || record.paid > record.amount) {
      return json({success:false,message:"Check creditor amounts and details."},400);
    }

    await saveData(env,"creditor:"+id,record);
  }

  if (type === "expense") {
    record.amount = Number(data.amount);

    if (!data.description || !data.category ||
        !Number.isFinite(record.amount) || record.amount <= 0) {
      return json({success:false,message:"Invalid expense details."},400);
    }

    await saveData(env,"expense:"+id,record);
  }

  return json({success:true,message:"Financial record saved successfully.",record});
}

async function financeRecords(request, env) {
  const user = await financeAdmin(request,env);
  if (user instanceof Response) return user;

  const url = new URL(request.url);
  const type = url.searchParams.get("type");
  const session = url.searchParams.get("session") || "";

  const [fees,payments,creditors,expenses,students] =
    await Promise.all([
      listData(env,"fee:"+user.schoolId+":"),
      listData(env,"payment:"),
      listData(env,"creditor:"),
      listData(env,"expense:"),
      listData(env,"student:")
    ]);

  const ownPayments = payments.filter(x=>x.schoolId===user.schoolId);
  const ownCreditors = creditors.filter(x=>x.schoolId===user.schoolId);
  const ownExpenses = expenses.filter(x=>x.schoolId===user.schoolId);
  const ownStudents = students.filter(x=>x.schoolId===user.schoolId);

  if (type==="debtors" || type==="summary") {
    const balances = ownStudents.map(student=>{
      const fee = fees.find(f=>
        f.className===student.className && f.session===session
      );
      const paid = ownPayments
        .filter(p=>p.registrationNumber===student.registrationNumber && p.session===session)
        .reduce((sum,p)=>sum+Number(p.amount),0);

      const total = fee ? Number(fee.total) : 0;

      return {
        registrationNumber:student.registrationNumber,
        fullName:student.fullName,
        className:student.className,
        totalFees:total,
        paid,
        balance:Math.max(0,total-paid)
      };
    }).filter(x=>x.balance>0);

    return json({success:true,records:balances});
  }

  if(type==="fees") return json({success:true,records:fees});
  if(type==="payments") return json({success:true,records:ownPayments});
  if(type==="creditors") return json({success:true,records:ownCreditors});
  if(type==="expenses") return json({success:true,records:ownExpenses});

  return json({success:false,message:"Unknown finance record type."},400);
}

if (path === "/api/finance/fee" && request.method === "POST") {
  return await financeSave(request,env,"fee");
}

if (path === "/api/finance/payment" && request.method === "POST") {
  return await financeSave(request,env,"payment");
}

if (path === "/api/finance/creditor" && request.method === "POST") {
  return await financeSave(request,env,"creditor");
}

if (path === "/api/finance/expense" && request.method === "POST") {
  return await financeSave(request,env,"expense");
}

if (path === "/api/finance/records" && request.method === "GET") {
  return await financeRecords(request,env);
}
