import { NextResponse } from "next/server";
import { getData } from "../../../lib/store";
import { hashPassword, signSession } from "../../../lib/auth";

export async function POST(req) {
  try {
    const { username, password } = await req.json();
    if (!username || !password) return NextResponse.json({ error: "Username and password are required." }, { status: 400 });

    const data = await getData();
    const normalized = username.trim().toLowerCase();

    if (normalized === "admin") {
      const adminHash = data.adminPasswordHash;
      if (!adminHash || adminHash !== hashPassword(password)) {
        return NextResponse.json({ error: "Invalid login." }, { status: 401 });
      }
      const user = { role: "admin", name: "Admin" };
      const token = signSession({ ...user, exp: Date.now() + 1000 * 60 * 60 * 24 * 7 });
      const res = NextResponse.json({ user });
      res.cookies.set("session", token, { httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 7 });
      return res;
    }

    const emp = data.employees.find(e => e.name.toLowerCase() === normalized);
    if (!emp || !emp.passwordHash || emp.passwordHash !== hashPassword(password)) {
      return NextResponse.json({ error: "Invalid login." }, { status: 401 });
    }

    const user = { role: "employee", name: emp.name, employeeId: emp.id };
    const token = signSession({ ...user, exp: Date.now() + 1000 * 60 * 60 * 24 * 7 });
    const res = NextResponse.json({ user });
    res.cookies.set("session", token, { httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 7 });
    return res;
  } catch (e) {
    return NextResponse.json({ error: e.message }, { status: 500 });
  }
}