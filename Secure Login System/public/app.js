/**
 * Client-side logic for the Secure Login System.
 * Uses textContent (never innerHTML with untrusted data) to prevent DOM XSS.
 */

const statusBanner = document.getElementById("statusBanner");
const authSection = document.getElementById("authSection");
const dashboardSection = document.getElementById("dashboardSection");

const loginTab = document.getElementById("loginTab");
const registerTab = document.getElementById("registerTab");
const loginForm = document.getElementById("loginForm");
const registerForm = document.getElementById("registerForm");
const twoFactorForm = document.getElementById("twoFactorForm");

const dashUsername = document.getElementById("dashUsername");
const dashEmail = document.getElementById("dashEmail");
const twoFactorStatus = document.getElementById("twoFactorStatus");
const setup2faBtn = document.getElementById("setup2faBtn");
const disable2faBtn = document.getElementById("disable2faBtn");
const twoFactorSetupBox = document.getElementById("twoFactorSetupBox");
const totpSecretDisplay = document.getElementById("totpSecretDisplay");
const enable2faForm = document.getElementById("enable2faForm");
const logoutBtn = document.getElementById("logoutBtn");

function showBanner(message, type = "success") {
  statusBanner.textContent = message;
  statusBanner.className = `banner ${type}`;
}

function clearBanner() {
  statusBanner.className = "banner hidden";
  statusBanner.textContent = "";
}

async function apiPost(url, payload = {}) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || "Request failed.");
  }
  return data;
}

function showDashboard(user) {
  authSection.classList.add("hidden");
  dashboardSection.classList.remove("hidden");
  twoFactorSetupBox.classList.add("hidden");

  dashUsername.textContent = user.username;
  dashEmail.textContent = user.email;
  twoFactorStatus.textContent = user.twoFactorEnabled ? "Enabled" : "Disabled";

  if (user.twoFactorEnabled) {
    setup2faBtn.classList.add("hidden");
    disable2faBtn.classList.remove("hidden");
  } else {
    setup2faBtn.classList.remove("hidden");
    disable2faBtn.classList.add("hidden");
  }
}

function showAuth() {
  dashboardSection.classList.add("hidden");
  authSection.classList.remove("hidden");
  twoFactorForm.classList.add("hidden");
  loginForm.classList.remove("hidden");
  registerForm.classList.add("hidden");
  loginTab.classList.add("active");
  registerTab.classList.remove("active");
}

loginTab.addEventListener("click", () => {
  clearBanner();
  loginTab.classList.add("active");
  registerTab.classList.remove("active");
  loginForm.classList.remove("hidden");
  registerForm.classList.add("hidden");
  twoFactorForm.classList.add("hidden");
});

registerTab.addEventListener("click", () => {
  clearBanner();
  registerTab.classList.add("active");
  loginTab.classList.remove("active");
  registerForm.classList.remove("hidden");
  loginForm.classList.add("hidden");
  twoFactorForm.classList.add("hidden");
});

registerForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearBanner();
  try {
    const data = await apiPost("/api/auth/register", {
      username: document.getElementById("regUsername").value.trim(),
      email: document.getElementById("regEmail").value.trim(),
      password: document.getElementById("regPassword").value,
    });
    registerForm.reset();
    showBanner(data.message, "success");
    loginTab.click();
    showBanner(data.message, "success");
  } catch (err) {
    showBanner(err.message, "error");
  }
});

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearBanner();
  try {
    const data = await apiPost("/api/auth/login", {
      email: document.getElementById("loginEmail").value.trim(),
      password: document.getElementById("loginPassword").value,
    });
    loginForm.reset();
    if (data.requires2fa) {
      loginForm.classList.add("hidden");
      twoFactorForm.classList.remove("hidden");
      showBanner(data.message, "success");
    } else {
      showBanner(data.message, "success");
      showDashboard(data.user);
    }
  } catch (err) {
    showBanner(err.message, "error");
  }
});

twoFactorForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearBanner();
  try {
    const data = await apiPost("/api/auth/verify-2fa", {
      token: document.getElementById("loginTotpCode").value.trim(),
    });
    twoFactorForm.reset();
    showBanner(data.message, "success");
    showDashboard(data.user);
  } catch (err) {
    showBanner(err.message, "error");
  }
});

setup2faBtn.addEventListener("click", async () => {
  clearBanner();
  try {
    const data = await apiPost("/api/auth/2fa/setup");
    totpSecretDisplay.textContent = data.secret;
    twoFactorSetupBox.classList.remove("hidden");
    showBanner(data.message, "success");
  } catch (err) {
    showBanner(err.message, "error");
  }
});

enable2faForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearBanner();
  try {
    const data = await apiPost("/api/auth/2fa/enable", {
      token: document.getElementById("enableTotpCode").value.trim(),
    });
    enable2faForm.reset();
    showBanner(data.message, "success");
    await checkSession();
  } catch (err) {
    showBanner(err.message, "error");
  }
});

disable2faBtn.addEventListener("click", async () => {
  clearBanner();
  try {
    const data = await apiPost("/api/auth/2fa/disable");
    showBanner(data.message, "success");
    await checkSession();
  } catch (err) {
    showBanner(err.message, "error");
  }
});

logoutBtn.addEventListener("click", async () => {
  clearBanner();
  try {
    const data = await apiPost("/api/auth/logout");
    showAuth();
    showBanner(data.message, "success");
  } catch (err) {
    showBanner(err.message, "error");
  }
});

async function checkSession() {
  try {
    const res = await fetch("/api/auth/me");
    if (res.ok) {
      const data = await res.json();
      showDashboard(data.user);
    } else {
      showAuth();
    }
  } catch {
    showAuth();
  }
}

checkSession();
