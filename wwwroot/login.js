"use strict";

const loginForm = document.getElementById("loginForm");
const changeForm = document.getElementById("changeForm");

// Step 1 — sign in. If mustChangePassword is set, switch to the new-password form (step 2).
loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = document.getElementById("err");
  err.textContent = "";
  const body = {
    username: document.getElementById("username").value,
    password: document.getElementById("password").value,
  };
  try {
    const r = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (r.ok) {
      const data = await r.json().catch(() => ({}));
      if (data.mustChangePassword) {
        loginForm.style.display = "none";
        changeForm.style.display = "";
        document.getElementById("newpw").focus();
        return;
      }
      window.location.href = "/";
      return;
    }
    err.textContent = r.status === 401 ? "Invalid username or password." : "Login failed (" + r.status + ").";
  } catch {
    err.textContent = "Network error.";
  }
});

// Step 2 — set the new password (authorized by the step-1 cookie).
changeForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const cerr = document.getElementById("cerr");
  cerr.textContent = "";
  const pw = document.getElementById("newpw").value;
  const pw2 = document.getElementById("newpw2").value;
  if (pw.length < 10) { cerr.textContent = "Password must be at least 10 characters."; return; }
  if (pw !== pw2) { cerr.textContent = "Passwords don't match."; return; }
  try {
    const r = await fetch("/api/auth/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ newPassword: pw }),
    });
    if (r.ok) { window.location.href = "/"; return; }
    if (r.status === 401) { window.location.href = "/login"; return; }
    cerr.textContent = (await r.json().catch(() => ({}))).error || ("Failed (" + r.status + ").");
  } catch {
    cerr.textContent = "Network error.";
  }
});
