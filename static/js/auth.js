/**
 * FlagGuard Authentication & Client-side Security Module
 * Vanilla JavaScript (Fetch API, zero external dependencies).
 */

const FlagGuardAuth = (() => {
  const TOKEN_KEY = "fg_token";
  const USER_KEY = "fg_user";
  const LAST_LOGIN_EMAIL_KEY = "flagguard_last_login_email";

  // ---------------------------------------------------------------------------
  // Toast Notification System
  // ---------------------------------------------------------------------------
  function showToast(message, type = "info", title = "") {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      document.body.appendChild(container);
    }

    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;

    const iconMap = {
      success: `
        <svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
      `,
      error: `
        <svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="12" cy="12" r="10"></circle>
          <line x1="12" y1="8" x2="12" y2="12"></line>
          <line x1="12" y1="16" x2="12.01" y2="16"></line>
        </svg>
      `,
      info: `
        <svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="12" cy="12" r="10"></circle>
          <line x1="12" y1="16" x2="12" y2="12"></line>
          <line x1="12" y1="8" x2="12.01" y2="8"></line>
        </svg>
      `
    };

    const defaultTitles = {
      success: "Success",
      error: "Authentication Error",
      info: "Notice"
    };

    toast.innerHTML = `
      ${iconMap[type] || iconMap.info}
      <div class="toast-content">
        <div class="toast-title">${title || defaultTitles[type]}</div>
        <div class="toast-message">${escapeHtml(message)}</div>
      </div>
      <button class="toast-close" type="button" aria-label="Close notification">&times;</button>
    `;

    container.appendChild(toast);

    const closeBtn = toast.querySelector(".toast-close");
    closeBtn.addEventListener("click", () => dismissToast(toast));

    setTimeout(() => {
      dismissToast(toast);
    }, 4500);
  }

  function dismissToast(toast) {
    if (!toast || toast.classList.contains("toast-hide")) return;
    toast.classList.add("toast-hide");
    setTimeout(() => {
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    }, 300);
  }

  function escapeHtml(str) {
    if (!str) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  // ---------------------------------------------------------------------------
  // Token & Storage Management
  // ---------------------------------------------------------------------------
  function setSession(token, user) {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
  }

  function getToken() {
    return localStorage.getItem(TOKEN_KEY);
  }

  function getUser() {
    try {
      const data = localStorage.getItem(USER_KEY);
      return data ? JSON.parse(data) : null;
    } catch (e) {
      return null;
    }
  }

  function clearSession() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  }

  function getLastLoginEmail() {
    return localStorage.getItem(LAST_LOGIN_EMAIL_KEY);
  }

  function setLastLoginEmail(email) {
    if (email && typeof email === "string") {
      localStorage.setItem(LAST_LOGIN_EMAIL_KEY, email.trim());
    }
  }

  function clearLastLoginEmail() {
    localStorage.removeItem(LAST_LOGIN_EMAIL_KEY);
  }

  function logout() {
    clearSession();
    window.location.href = "/";
  }

  function redirectByRole(role) {
    if (role === "admin") {
      window.location.href = "/admin.html";
    } else {
      window.location.href = "/dashboard.html";
    }
  }

  // ---------------------------------------------------------------------------
  // Form Button Loading State
  // ---------------------------------------------------------------------------
  function setButtonLoading(button, isLoading, normalText = "Submit") {
    if (!button) return;
    if (isLoading) {
      button.disabled = true;
      button.dataset.originalText = button.innerHTML;
      button.innerHTML = `<span class="btn-spinner"></span> <span>Processing...</span>`;
    } else {
      button.disabled = false;
      button.innerHTML = button.dataset.originalText || normalText;
    }
  }

  // ---------------------------------------------------------------------------
  // Authentication Guard for Protected Pages
  // ---------------------------------------------------------------------------
  async function guardPage(requiredRole = null) {
    const token = getToken();
    if (!token) {
      clearSession();
      window.location.href = "/";
      return null;
    }

    try {
      const response = await fetch("/api/auth/me", {
        method: "GET",
        headers: {
          "Authorization": `Bearer ${token}`,
          "Accept": "application/json"
        }
      });

      if (response.status === 401 || response.status === 403) {
        clearSession();
        window.location.href = "/";
        return null;
      }

      if (!response.ok) {
        clearSession();
        window.location.href = "/";
        return null;
      }

      const user = await response.json();
      localStorage.setItem(USER_KEY, JSON.stringify(user));

      // Role authorization check
      if (requiredRole && user.role !== requiredRole) {
        if (user.role === "admin") {
          window.location.href = "/admin.html";
        } else {
          window.location.href = "/dashboard.html";
        }
        return null;
      }

      return user;
    } catch (error) {
      console.error("Auth Guard check failed:", error);
      clearSession();
      window.location.href = "/";
      return null;
    }
  }

  // ---------------------------------------------------------------------------
  // Auth Page Form Handlers (Login & Register)
  // ---------------------------------------------------------------------------
  function initAuthPage() {
    // If user already has a valid token, auto-route them
    const existingToken = getToken();
    const existingUser = getUser();
    if (existingToken && existingUser) {
      // Validate in background
      fetch("/api/auth/me", {
        headers: { "Authorization": `Bearer ${existingToken}` }
      }).then(res => {
        if (res.ok) {
          redirectByRole(existingUser.role);
        } else {
          clearSession();
        }
      }).catch(() => {});
    }

    // Tab Switching
    const tabLogin = document.getElementById("tab-login");
    const tabRegister = document.getElementById("tab-register");
    const formLogin = document.getElementById("form-login");
    const formRegister = document.getElementById("form-register");

    // Last Login Email Elements
    const lastLoginBar = document.getElementById("last-login-bar");
    const lastLoginDisplay = document.getElementById("last-login-email-display");
    const fillLastEmailBtn = document.getElementById("btn-fill-last-email");
    const clearLastEmailBtn = document.getElementById("btn-clear-last-email");
    const loginEmailInput = document.getElementById("login-email");
    const loginPasswordInput = document.getElementById("login-password");

    function renderLastLoginBar() {
      if (!lastLoginBar) return;
      const lastEmail = getLastLoginEmail();
      const isLoginVisible = formLogin && formLogin.style.display !== "none";
      if (isLoginVisible && lastEmail) {
        if (lastLoginDisplay) lastLoginDisplay.textContent = lastEmail;
        lastLoginBar.style.display = "flex";
      } else {
        lastLoginBar.style.display = "none";
      }
    }

    if (fillLastEmailBtn) {
      fillLastEmailBtn.addEventListener("click", () => {
        const lastEmail = getLastLoginEmail();
        if (lastEmail && loginEmailInput) {
          loginEmailInput.value = lastEmail;
          if (loginPasswordInput) {
            loginPasswordInput.focus();
          }
        }
      });
    }

    if (clearLastEmailBtn) {
      clearLastEmailBtn.addEventListener("click", () => {
        clearLastLoginEmail();
        if (lastLoginBar) {
          lastLoginBar.style.display = "none";
        }
      });
    }

    if (tabLogin && tabRegister) {
      tabLogin.addEventListener("click", () => {
        tabLogin.classList.add("active");
        tabRegister.classList.remove("active");
        formLogin.style.display = "block";
        formRegister.style.display = "none";
        renderLastLoginBar();
      });

      tabRegister.addEventListener("click", () => {
        tabRegister.classList.add("active");
        tabLogin.classList.remove("active");
        formRegister.style.display = "block";
        formLogin.style.display = "none";
        if (lastLoginBar) {
          lastLoginBar.style.display = "none";
        }
      });
    }

    // Password Visibility Toggles
    document.querySelectorAll(".password-toggle-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        const input = btn.parentElement.querySelector("input");
        if (input) {
          const isPassword = input.type === "password";
          input.type = isPassword ? "text" : "password";
          btn.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
        }
      });
    });

    // Handle Login Submission
    if (formLogin) {
      formLogin.addEventListener("submit", async (e) => {
        e.preventDefault();
        const emailInput = document.getElementById("login-email");
        const passwordInput = document.getElementById("login-password");
        const submitBtn = document.getElementById("btn-submit-login");

        const email = emailInput.value.trim();
        const password = passwordInput.value;

        if (!email || !password) {
          showToast("Please enter both email and password.", "error");
          return;
        }

        setButtonLoading(submitBtn, true);

        try {
          const response = await fetch("/api/auth/login", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Accept": "application/json"
            },
            body: JSON.stringify({ email, password })
          });

          const data = await response.json();

          if (!response.ok) {
            const errorMsg = data.detail || "Authentication failed. Please verify your credentials.";
            showToast(errorMsg, "error", "Sign In Failed");
            setButtonLoading(submitBtn, false);
            return;
          }

          setLastLoginEmail(email);
          setSession(data.access_token, data.user);
          showToast(`Welcome back, ${data.user.full_name}!`, "success", "Authenticated");

          setTimeout(() => {
            redirectByRole(data.user.role);
          }, 600);

        } catch (error) {
          console.error("Login request failed:", error);
          showToast("Network error or server unreachable. Please try again.", "error");
          setButtonLoading(submitBtn, false);
        }
      });
    }

    // Handle Registration Submission
    if (formRegister) {
      formRegister.addEventListener("submit", async (e) => {
        e.preventDefault();
        const nameInput = document.getElementById("reg-name");
        const emailInput = document.getElementById("reg-email");
        const passwordInput = document.getElementById("reg-password");
        const submitBtn = document.getElementById("btn-submit-register");

        const fullName = nameInput.value.trim();
        const email = emailInput.value.trim();
        const password = passwordInput.value;

        if (!fullName || !email || !password) {
          showToast("All fields are required.", "error");
          return;
        }

        if (password.length < 6) {
          showToast("Password must be at least 6 characters long.", "error");
          return;
        }

        setButtonLoading(submitBtn, true);

        try {
          const response = await fetch("/api/auth/register", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Accept": "application/json"
            },
            body: JSON.stringify({
              full_name: fullName,
              email: email,
              password: password
            })
          });

          const data = await response.json();

          if (!response.ok) {
            const errorMsg = data.detail || "Failed to create account. Please check your information.";
            showToast(errorMsg, "error", "Registration Failed");
            setButtonLoading(submitBtn, false);
            return;
          }

          showToast("Account created successfully! Signing you in...", "success", "Welcome to FlagGuard");

          // Automatically log in newly registered user
          try {
            const loginRes = await fetch("/api/auth/login", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ email, password })
            });

            if (loginRes.ok) {
              const loginData = await loginRes.json();
              setLastLoginEmail(email);
              setSession(loginData.access_token, loginData.user);
              setTimeout(() => {
                redirectByRole(loginData.user.role);
              }, 700);
              return;
            }
          } catch (autoLoginErr) {
            // Fallback to manual login
          }

          // Fallback to switching tab to login
          setButtonLoading(submitBtn, false);
          if (tabLogin) tabLogin.click();
          const loginEmail = document.getElementById("login-email");
          if (loginEmail) loginEmail.value = email;

        } catch (error) {
          console.error("Registration request failed:", error);
          showToast("Network error or server unreachable. Please try again.", "error");
          setButtonLoading(submitBtn, false);
        }
      });
    }

    // Initial render of Last Login Email helper (if available)
    renderLastLoginBar();
  }

  // Public API
  return {
    showToast,
    setSession,
    getToken,
    getUser,
    clearSession,
    getLastLoginEmail,
    setLastLoginEmail,
    clearLastLoginEmail,
    logout,
    guardPage,
    initAuthPage
  };
})();
