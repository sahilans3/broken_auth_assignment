const express = require("express");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");
const requestLogger = require("./middleware/logger");
const authMiddleware = require("./middleware/auth");

const app = express();
const PORT = process.env.PORT || 3000;

const loginSessions = {};
const otpStore = {};

// Middleware
app.use(requestLogger);
app.use(express.json());
app.use(cookieParser());

app.get("/", (req, res) => {
  res.json({
    challenge: "Complete the Authentication Flow",
  });
});


// LOGIN ROUTE
app.post("/auth/login", (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password required" });
    }

    const loginSessionId = Math.random().toString(36).substring(7);
    const otp = Math.floor(100000 + Math.random() * 900000);

    loginSessions[loginSessionId] = {
      email,
      password,
      expiresAt: Date.now() + 2 * 60 * 1000,
    };

    otpStore[loginSessionId] = otp;

    console.log(`[OTP] Session ${loginSessionId} generated OTP: ${otp}`);

    res.json({
      loginSessionId,
    });

  } catch {
    res.status(500).json({ error: "Login failed" });
  }
});


//  VERIFY OTP
app.post("/auth/verify-otp", (req, res) => {
  try {
    const { loginSessionId, otp } = req.body;

    const session = loginSessions[loginSessionId];

    if (!session) return res.status(401).json({ error: "Invalid session" });

    if (Date.now() > session.expiresAt)
      return res.status(401).json({ error: "Session expired" });

    if (parseInt(otp) !== otpStore[loginSessionId])
      return res.status(401).json({ error: "Invalid OTP" });

    res.cookie("session_token", loginSessionId, {
      httpOnly: true,
      maxAge: 15 * 60 * 1000,
    });

    delete otpStore[loginSessionId];

    res.json({ message: "OTP verified" });

  } catch {
    res.status(500).json({ error: "OTP verification failed" });
  }
});


// TOKEN ROUTE
app.post("/auth/token", (req, res) => {
  try {
    const sessionId = req.cookies.session_token;

    if (!sessionId)
      return res.status(401).json({ error: "Unauthorized" });

    const session = loginSessions[sessionId];

    if (!session)
      return res.status(401).json({ error: "Invalid session" });

    const secret = process.env.JWT_SECRET || "default-secret-key";

    const accessToken = jwt.sign(
      { email: session.email },
      secret,
      { expiresIn: "15m" }
    );

    res.json({ access_token: accessToken });

  } catch {
    res.status(500).json({ error: "Token generation failed" });
  }
});


//  PROTECTED ROUTE
app.get("/protected", authMiddleware, (req, res) => {
  res.json({
    message: "Access granted",
    user: req.user,
    success_flag: `FLAG-${Buffer.from(req.user.email + "_COMPLETED_ASSIGNMENT").toString('base64')}`,
  });
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
