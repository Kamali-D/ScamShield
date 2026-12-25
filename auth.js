const API = "/api/auth";

async function apiRequest(path, options = {}) {
  const response = await fetch(API + path, {
    method: options.method || "POST",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    },
    credentials: "same-origin",
    body: options.body
      ? JSON.stringify(options.body)
      : undefined
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data.message || "Something went wrong.");
  }

  return data;
}

function showMessage(message, isError = false) {
  const el = document.getElementById("authMessage");

  if (el) {
    el.textContent = message;
    el.style.color = isError ? "#ff8798" : "#65e5ae";
  }
}

// SHOW / HIDE PASSWORD
document.querySelectorAll("[data-password-target]").forEach(button => {
  button.addEventListener("click", () => {
    const input = document.getElementById(
      button.dataset.passwordTarget
    );

    if (!input) return;

    const showing = input.type === "password";

    input.type = showing ? "text" : "password";
    button.textContent = showing ? "Hide" : "Show";

    button.setAttribute(
      "aria-label",
      showing ? "Hide password" : "Show password"
    );

    button.setAttribute("aria-pressed", String(showing));
  });
});

// PASSWORD RULES
function passwordRules(p) {
  return {
    length: p.length >= 8,
    upper: /[A-Z]/.test(p),
    lower: /[a-z]/.test(p),
    number: /\d/.test(p),
    special: /[^A-Za-z0-9]/.test(p)
  };
}

// PASSWORD STRENGTH
const signupPassword = document.getElementById("password");

if (signupPassword && document.getElementById("signupForm")) {
  const ruleLabels = {
    length: "8+ characters",
    upper: "Uppercase letter",
    lower: "Lowercase letter",
    number: "Number",
    special: "Special character"
  };

  signupPassword.addEventListener("input", () => {
    const rules = passwordRules(signupPassword.value);

    Object.entries(ruleLabels).forEach(([key, label]) => {
      const el = document.getElementById(
        "rule" + key[0].toUpperCase() + key.slice(1)
      );

      if (!el) return;

      el.classList.toggle("ok", rules[key]);
      el.textContent = (rules[key] ? "✓ " : "○ ") + label;
    });

    const count = Object.values(rules).filter(Boolean).length;

    const fill = document.getElementById("strengthFill");
    const text = document.getElementById("strengthText");

    const levels = ["", "Weak", "Weak", "Medium", "Medium", "Strong"];

    if (fill) {
      fill.style.width = (count * 20) + "%";

      fill.style.background =
        count <= 2 ? "#ff647c" :
        count <= 4 ? "#ffc766" :
        "#42d69b";
    }

    if (text) {
      text.textContent = signupPassword.value
        ? "Password strength: " + levels[count]
        : "Password strength: —";
    }
  });
}

// SIGNUP
const signupForm = document.getElementById("signupForm");

if (signupForm) {
  signupForm.addEventListener("submit", async e => {
    e.preventDefault();

    const password = document.getElementById("password").value;
    const confirmPassword =
      document.getElementById("confirmPassword").value;

    if (password !== confirmPassword) {
      return showMessage("Passwords do not match.", true);
    }

    try {
      const data = await apiRequest("/signup", {
        body: {
          name: document.getElementById("name").value,
          email: document.getElementById("email").value,
          password
        }
      });

      showMessage(
        "Account created. Your User ID: " + data.user.userId
      );

      setTimeout(() => {
        location.href = "dashboard.html";
      }, 900);

    } catch (err) {
      showMessage(err.message, true);
    }
  });
}

// LOGIN
const loginForm = document.getElementById("loginForm");

if (loginForm) {
  loginForm.addEventListener("submit", async e => {
    e.preventDefault();

    try {
      await apiRequest("/login", {
        body: {
          identifier: document.getElementById("identifier").value,
          password: document.getElementById("password").value
        }
      });

      location.href = "dashboard.html";

    } catch (err) {
      showMessage(err.message, true);
    }
  });
}

// FORGOT PASSWORD
const forgotForm = document.getElementById("forgotForm");

if (forgotForm) {
  forgotForm.addEventListener("submit", async e => {
    e.preventDefault();

    const email = document.getElementById("email").value;

    try {
      const data = await apiRequest("/forgot", {
        body: { email }
      });

      showMessage(data.message);

      setTimeout(() => {
        location.href =
          "reset.html?email=" + encodeURIComponent(email);
      }, 1200);

    } catch (err) {
      showMessage(err.message, true);
    }
  });
}

// RESET PASSWORD
const resetForm = document.getElementById("resetForm");

if (resetForm) {
  const emailParam =
    new URLSearchParams(location.search).get("email");

  if (emailParam) {
    document.getElementById("email").value = emailParam;
  }

  resetForm.addEventListener("submit", async e => {
    e.preventDefault();

    try {
      const data = await apiRequest("/reset", {
        body: {
          email: document.getElementById("email").value,
          otp: document.getElementById("otp").value,
          newPassword:
            document.getElementById("newPassword").value
        }
      });

      showMessage(data.message);

      setTimeout(() => {
        location.href = "login.html";
      }, 1400);

    } catch (err) {
      showMessage(err.message, true);
    }
  });
}

// LOGOUT
const logoutButton = document.getElementById("logoutButton");

if (logoutButton) {
  logoutButton.addEventListener("click", async () => {
    try {
      await apiRequest("/logout");
    } finally {
      location.href = "login.html";
    }
  });
}

// DASHBOARD LOGIN PROTECTION
if (document.body.dataset.protected === "true") {
  fetch(API + "/me", {
    credentials: "same-origin"
  })
    .then(r => {
      if (!r.ok) {
        location.href = "login.html";
        return null;
      }

      return r.json();
    })
    .then(data => {
      if (
        data &&
        document.getElementById("userName")
      ) {
        document.getElementById("userName").textContent =
          "Hi, " + data.user.name;
      }
    })
    .catch(() => {
      location.href = "login.html";
    });
}