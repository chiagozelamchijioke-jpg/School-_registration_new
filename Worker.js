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
