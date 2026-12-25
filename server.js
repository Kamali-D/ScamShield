
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const nodemailer = require("nodemailer");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();

const PORT = Number(process.env.PORT) || 3000;
const SESSION_NAME = "scamshield.sid";

// =============================
// MIDDLEWARE
// =============================

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

app.use(session({
  name: SESSION_NAME,
  secret: process.env.SESSION_SECRET || "change-this-secret-before-deployment",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 2 * 60 * 60 * 1000
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    message: "Too many attempts. Please try again later."
  }
});

// =============================
// DATABASE - JSON FILE
// =============================

const dataDir = path.join(__dirname, "data");
const usersFile = path.join(dataDir, "users.json");

if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

if (!fs.existsSync(usersFile)) {
  fs.writeFileSync(usersFile, "[]", "utf8");
}

function getUsers() {
  try {
    const data = fs.readFileSync(usersFile, "utf8");
    const users = JSON.parse(data);

    return Array.isArray(users) ? users : [];
  } catch (error) {
    console.error("Database read error:", error.message);
    throw new Error("Unable to read user database.");
  }
}

function saveUsers(users) {
  fs.writeFileSync(
    usersFile,
    JSON.stringify(users, null, 2),
    "utf8"
  );
}

// =============================
// HELPERS
// =============================

function generateUserId() {
  return "SS" +
    crypto.randomBytes(4).toString("hex").toUpperCase();
}

function validPassword(password) {
  return (
    typeof password === "string" &&
    password.length >= 8 &&
    /[A-Z]/.test(password) &&
    /[a-z]/.test(password) &&
    /[0-9]/.test(password) &&
    /[^A-Za-z0-9]/.test(password)
  );
}

function hashOTP(otp) {
  return crypto
    .createHash("sha256")
    .update(otp)
    .digest("hex");
}

function requireLogin(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({
      message: "Please login first."
    });
  }

  next();
}

function publicUser(user) {
  return {
    userId: user.userId,
    name: user.name,
    email: user.email
  };
}

function createLoginSession(req, userId) {
  return new Promise((resolve, reject) => {
    req.session.regenerate(error => {
      if (error) return reject(error);

      req.session.userId = userId;

      req.session.save(error => {
        if (error) return reject(error);
        resolve();
      });
    });
  });
}

// =============================
// EMAIL CONFIGURATION
// =============================

const mailReady = Boolean(
  process.env.SMTP_HOST &&
  process.env.SMTP_USER &&
  process.env.SMTP_PASS
);

const transporter = mailReady
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 465),
      secure: process.env.SMTP_SECURE === "true",
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
      }
    })
  : null;

// =============================
// STATIC FILES
// =============================

app.use(express.static(
  path.join(__dirname, "public")
));

app.get("/", (req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "login.html")
  );
});

// =============================
// SIGNUP
// POST /api/auth/signup
// =============================

app.post("/api/auth/signup", authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = req.body.password;

    if (!name || !email || !password) {
      return res.status(400).json({
        message: "Please fill in all fields."
      });
    }

    if (name.length > 80) {
      return res.status(400).json({
        message: "Name is too long."
      });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        message: "Enter a valid email address."
      });
    }

    if (!validPassword(password)) {
      return res.status(400).json({
        message:
          "Password needs 8+ characters, uppercase, lowercase, number and special character."
      });
    }

    const users = getUsers();

    if (users.some(user => user.email === email)) {
      return res.status(409).json({
        message: "Email already registered. Please login."
      });
    }

    let userId;

    do {
      userId = generateUserId();
    } while (users.some(user => user.userId === userId));

    const hashedPassword = await bcrypt.hash(password, 12);

    const newUser = {
      userId,
      name,
      email,
      password: hashedPassword,
      createdAt: new Date().toISOString(),
      otpHash: null,
      otpExpiry: null,
      otpAttempts: 0
    };

    users.push(newUser);
    saveUsers(users);

    await createLoginSession(req, userId);

    return res.status(201).json({
      message: "Account created successfully.",
      user: publicUser(newUser)
    });

  } catch (error) {
    console.error("Signup error:", error);

    return res.status(500).json({
      message: "Signup failed. Please try again."
    });
  }
});

// =============================
// LOGIN
// POST /api/auth/login
// =============================

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const identifier = String(
      req.body.identifier || ""
    ).trim().toLowerCase();

    const password = req.body.password;

    if (!identifier || !password) {
      return res.status(400).json({
        message: "Enter your email/User ID and password."
      });
    }

    const users = getUsers();

    const user = users.find(item =>
      item.email === identifier ||
      item.userId.toLowerCase() === identifier
    );

    if (
      !user ||
      !(await bcrypt.compare(password, user.password))
    ) {
      return res.status(401).json({
        message: "Invalid login details."
      });
    }

    await createLoginSession(req, user.userId);

    return res.json({
      message: "Login successful.",
      user: publicUser(user)
    });

  } catch (error) {
    console.error("Login error:", error);

    return res.status(500).json({
      message: "Login failed."
    });
  }
});

// =============================
// CURRENT USER
// GET /api/auth/me
// =============================

app.get("/api/auth/me", requireLogin, (req, res) => {
  try {
    const users = getUsers();

    const user = users.find(
      item => item.userId === req.session.userId
    );

    if (!user) {
      return res.status(401).json({
        message: "User not found. Please login again."
      });
    }

    return res.json({
      user: publicUser(user)
    });

  } catch (error) {
    console.error("User session error:", error);

    return res.status(500).json({
      message: "Unable to verify session."
    });
  }
});

// =============================
// FORGOT PASSWORD
// POST /api/auth/forgot
// =============================

app.post("/api/auth/forgot", authLimiter, async (req, res) => {
  try {
    const email = String(
      req.body.email || ""
    ).trim().toLowerCase();

    if (!email) {
      return res.status(400).json({
        message: "Please enter your email."
      });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        message: "Enter a valid email address."
      });
    }

    if (!mailReady) {
      return res.status(503).json({
        message: "Email service is not configured. Check your .env file."
      });
    }

    const users = getUsers();

    const user = users.find(
      item => item.email === email
    );

    if (!user) {
      return res.json({
        message: "If the account exists, an OTP will be sent."
      });
    }

    const otp = String(
      crypto.randomInt(100000, 1000000)
    );

    const otpHash = hashOTP(otp);
    const otpExpiry = Date.now() + 10 * 60 * 1000;

    await transporter.sendMail({
      from: process.env.MAIL_FROM || process.env.SMTP_USER,
      to: user.email,
      subject: "ScamShield Password Reset OTP",
      text:
        `Your ScamShield password reset OTP is ${otp}.\n\n` +
        "This OTP expires in 10 minutes.\n" +
        "Never share this code with anyone."
    });

    user.otpHash = otpHash;
    user.otpExpiry = otpExpiry;
    user.otpAttempts = 0;

    saveUsers(users);

    return res.json({
      message: "If the account exists, an OTP will be sent."
    });

  } catch (error) {
    console.error("Forgot password error:", error);

    return res.status(500).json({
      message: "Unable to send OTP. Check your email configuration."
    });
  }
});

// =============================
// RESET PASSWORD
// POST /api/auth/reset
// =============================

app.post("/api/auth/reset", authLimiter, async (req, res) => {
  try {
    const email = String(
      req.body.email || ""
    ).trim().toLowerCase();

    const otp = String(
      req.body.otp || ""
    ).trim();

    const newPassword = req.body.newPassword;

    if (!email || !otp || !newPassword) {
      return res.status(400).json({
        message: "Please fill in all fields."
      });
    }

    if (!/^\d{6}$/.test(otp)) {
      return res.status(400).json({
        message: "OTP must contain 6 digits."
      });
    }

    if (!validPassword(newPassword)) {
      return res.status(400).json({
        message:
          "Password needs 8+ characters, uppercase, lowercase, number and special character."
      });
    }

    const users = getUsers();

    const user = users.find(
      item => item.email === email
    );

    if (
      !user ||
      !user.otpHash ||
      !user.otpExpiry
    ) {
      return res.status(400).json({
        message: "Invalid or expired OTP. Request a new one."
      });
    }

    if (
      Date.now() > user.otpExpiry ||
      user.otpAttempts >= 5
    ) {
      user.otpHash = null;
      user.otpExpiry = null;
      user.otpAttempts = 0;

      saveUsers(users);

      return res.status(400).json({
        message: "OTP expired or attempts exceeded. Request a new OTP."
      });
    }

    const submittedHash = hashOTP(otp);

    if (submittedHash !== user.otpHash) {
      user.otpAttempts++;

      saveUsers(users);

      return res.status(400).json({
        message: "Incorrect OTP."
      });
    }

    user.password = await bcrypt.hash(newPassword, 12);

    user.otpHash = null;
    user.otpExpiry = null;
    user.otpAttempts = 0;

    saveUsers(users);

    return res.json({
      message: "Password reset successful. Please login."
    });

  } catch (error) {
    console.error("Reset password error:", error);

    return res.status(500).json({
      message: "Password reset failed."
    });
  }
});

// =============================
// LOGOUT
// POST /api/auth/logout
// =============================

app.post("/api/auth/logout", (req, res) => {
  req.session.destroy(error => {
    if (error) {
      console.error("Logout error:", error);

      return res.status(500).json({
        message: "Logout failed."
      });
    }

    res.clearCookie(SESSION_NAME, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production"
    });

    return res.json({
      message: "Logged out successfully."
    });
  });
});

// =============================
// SERVER START
// =============================

const server = app.listen(PORT, () => {
  console.log("--------------------------------");
  console.log("       SCAMSHIELD SERVER");
  console.log("--------------------------------");
  console.log(`Server running at http://localhost:${PORT}`);
  console.log("Authentication API ready.");
  console.log("--------------------------------");
});

server.on("error", error => {
  if (error.code === "EADDRINUSE") {
    console.error(
      `Port ${PORT} is already in use. Stop the other server or change PORT in .env.`
    );
  } else {
    console.error("Server error:", error);
  }

  process.exit(1);
});
