import express from "express";
import http from "http";
import path from "path";
import dotenv from "dotenv";
import { Server } from "socket.io";
import { createClient } from "@supabase/supabase-js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { Resend } from "resend";
import { fileURLToPath } from "url";
import crypto from "crypto";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

const app    = express();
const server = http.createServer(app);
const io     = new Server(server, {
  cors: { origin: "*" },
  pingTimeout: 60000,
});

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);

const resend = new Resend(process.env.RESEND_API_KEY);

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "../public")));

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-XSS-Protection", "1; mode=block");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
});

// ── Rate limiter ───────────────────────────────────────────────────────────────
const rateLimitMap = new Map();
function rateLimit(key, max = 10, windowMs = 60000) {
  const now = Date.now();
  const rec = rateLimitMap.get(key) || { count: 0, start: now };
  if (now - rec.start > windowMs) { rec.count = 1; rec.start = now; }
  else rec.count++;
  rateLimitMap.set(key, rec);
  return rec.count > max;
}

// ── Sanitize ───────────────────────────────────────────────────────────────────
function sanitize(str) {
  if (typeof str !== "string") return "";
  return str
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#x27;")
    .trim().slice(0, 500);
}

// ── JWT ────────────────────────────────────────────────────────────────────────
function signToken(payload) {
  return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: "7d" });
}
function verifyToken(token) {
  try { return jwt.verify(token, process.env.JWT_SECRET); }
  catch { return null; }
}

// ── Nigerian states list (for validation) ──────────────────────────────────────
const NIGERIAN_STATES = [
  "Abia","Adamawa","Akwa Ibom","Anambra","Bauchi","Bayelsa","Benue","Borno",
  "Cross River","Delta","Ebonyi","Edo","Ekiti","Enugu","FCT","Gombe","Imo",
  "Jigawa","Kaduna","Kano","Katsina","Kebbi","Kogi","Kwara","Lagos","Nasarawa",
  "Niger","Ogun","Ondo","Osun","Oyo","Plateau","Rivers","Sokoto","Taraba",
  "Yobe","Zamfara"
];

// ── Usernames ──────────────────────────────────────────────────────────────────
const ADJECTIVES = ["Lagos","Abuja","Calabar","Ibadan","Warri","Kano","Enugu","Naija","Delta","Asaba","Benin","Ondo","Oyo","Edo","Ekiti","Sokoto","Zaria","Kaduna","Owerri","Uyo"];
const NOUNS      = ["Lion","Tiger","Eagle","Champ","Hustler","Jollof","Pepper","Chief","Oga","Star","King","Queen","Ace","Legend","Warrior","Genius","Flash","Bolt","Storm","Vibe"];

function generateUsername(state) {
  // Use their state as part of the username if available
  const adj  = state || ADJECTIVES[Math.floor(Math.random() * ADJECTIVES.length)];
  const noun = NOUNS[Math.floor(Math.random() * NOUNS.length)];
  const num  = Math.floor(Math.random() * 9000) + 1000;
  return `${adj.replace(/\s/g, "")}${noun}${num}`;
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTH ROUTES
// ─────────────────────────────────────────────────────────────────────────────

// ── SIGNUP ─────────────────────────────────────────────────────────────────────
app.post("/signup", async (req, res) => {
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress;
  if (rateLimit(`signup:${ip}`, 5, 60000))
    return res.status(429).json({ success: false, message: "Too many attempts. Wait a minute." });

  const email    = sanitize(req.body.email || "").toLowerCase();
  const password = req.body.password || "";
  const dob      = req.body.dob || "";
  const agreed   = req.body.agreed;
  const state    = req.body.state || "";

  if (!email || !email.includes("@") || !email.includes("."))
    return res.json({ success: false, message: "Enter a valid email address." });

  if (!password || password.length < 6)
    return res.json({ success: false, message: "Password must be at least 6 characters." });

  if (!dob)
    return res.json({ success: false, message: "Date of birth is required." });

  if (!state || !NIGERIAN_STATES.includes(state))
    return res.json({ success: false, message: "Please select your state." });

  const birth = new Date(dob);
  const today = new Date();
  let age = today.getFullYear() - birth.getFullYear();
  const m = today.getMonth() - birth.getMonth();
  if (m < 0 || (m === 0 && today.getDate() < birth.getDate())) age--;

  if (isNaN(age) || age < 18)
    return res.json({ success: false, message: "You must be 18 or older to use NaijaChat." });

  if (!agreed)
    return res.json({ success: false, message: "You must agree to the Terms of Service." });

  const { data: existing } = await supabase
    .from("users").select("id").eq("email", email).single();

  if (existing)
    return res.json({ success: false, message: "An account with this email already exists." });

  const hashedPassword = await bcrypt.hash(password, 12);

  const { data: newUser, error } = await supabase
    .from("users")
    .insert([{ email, password: hashedPassword, dob, state }])
    .select().single();

  if (error) {
    console.error("Signup error:", error.message);
    return res.json({ success: false, message: error.message });
  }

  const token = signToken({ id: newUser.id, email: newUser.email, state: newUser.state });
  return res.json({ success: true, token, email: newUser.email });
});

// ── LOGIN ──────────────────────────────────────────────────────────────────────
app.post("/login", async (req, res) => {
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress;
  if (rateLimit(`login:${ip}`, 10, 60000))
    return res.status(429).json({ success: false, message: "Too many attempts. Wait a minute." });

  const email    = sanitize(req.body.email || "").toLowerCase();
  const password = req.body.password || "";

  if (!email || !password)
    return res.json({ success: false, message: "Email and password are required." });

  const { data: user, error } = await supabase
    .from("users").select("*").eq("email", email).single();

  if (error || !user)
    return res.json({ success: false, message: "Email not found." });

  const match = await bcrypt.compare(password, user.password);
  if (!match)
    return res.json({ success: false, message: "Wrong password." });

  // Include state in token so socket knows the user's state
  const token = signToken({ id: user.id, email: user.email, state: user.state });
  return res.json({ success: true, token, email: user.email, state: user.state });
});

// ─────────────────────────────────────────────────────────────────────────────
// PASSWORD RESET
// ─────────────────────────────────────────────────────────────────────────────

app.post("/forgot-password", async (req, res) => {
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress;
  if (rateLimit(`forgot:${ip}`, 3, 60000))
    return res.status(429).json({ success: false, message: "Too many attempts. Wait a minute." });

  const email = sanitize(req.body.email || "").toLowerCase();
  if (!email)
    return res.json({ success: false, message: "Enter your email address." });

  const { data: user } = await supabase
    .from("users").select("id, email").eq("email", email).single();

  if (!user)
    return res.json({ success: true, message: "If that email exists, a reset link has been sent." });

  const resetToken = crypto.randomBytes(32).toString("hex");
  const expiresAt  = new Date(Date.now() + 1000 * 60 * 30);

  await supabase.from("password_resets").delete().eq("email", email);

  const { error: insertError } = await supabase
    .from("password_resets")
    .insert([{ email, token: resetToken, expires_at: expiresAt.toISOString(), used: false }]);

  if (insertError) {
    console.error("Reset token insert error:", insertError.message);
    return res.json({ success: false, message: "Server error. Try again." });
  }

  const baseUrl   = process.env.BASE_URL || `http://localhost:${process.env.PORT || 3000}`;
  const resetLink = `${baseUrl}/reset-password.html?token=${resetToken}`;

  const { error: emailError } = await resend.emails.send({
    from:    "NaijaChat <onboarding@resend.dev>",
    to:      email,
    subject: "Reset your NaijaChat password",
    html: `
      <div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:32px;background:#0b0b0b;color:#f5f5f5;border-radius:16px;">
        <h2 style="color:#00e676;font-size:1.6rem;margin-bottom:8px;">NaijaChat 🇳🇬</h2>
        <p style="color:#888;margin-bottom:24px;">Password Reset Request</p>
        <p style="margin-bottom:16px;">Someone requested a password reset for your NaijaChat account. If that was you, click the button below.</p>
        <a href="${resetLink}" style="display:inline-block;background:#00e676;color:#000;padding:14px 28px;border-radius:10px;text-decoration:none;font-weight:600;font-size:0.95rem;margin-bottom:24px;">Reset My Password</a>
        <p style="color:#666;font-size:0.82rem;margin-bottom:8px;">This link expires in <strong style="color:#f5f5f5;">30 minutes</strong>.</p>
        <p style="color:#666;font-size:0.82rem;">If you did not request this, ignore this email.</p>
        <hr style="border:none;border-top:1px solid #222;margin:24px 0;" />
        <p style="color:#444;font-size:0.75rem;">NaijaChat — Talk to random Nigerians. No wahala.</p>
      </div>
    `,
  });

  if (emailError) {
    console.error("Email send error:", emailError.message);
    return res.json({ success: false, message: "Could not send email. Try again." });
  }

  return res.json({ success: true, message: "If that email exists, a reset link has been sent." });
});

app.post("/reset-password", async (req, res) => {
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress;
  if (rateLimit(`reset:${ip}`, 5, 60000))
    return res.status(429).json({ success: false, message: "Too many attempts. Wait a minute." });

  const token       = req.body.token || "";
  const newPassword = req.body.password || "";

  if (!token)
    return res.json({ success: false, message: "Reset token is missing." });

  if (!newPassword || newPassword.length < 6)
    return res.json({ success: false, message: "Password must be at least 6 characters." });

  const { data: resetRecord } = await supabase
    .from("password_resets")
    .select("*").eq("token", token).eq("used", false).single();

  if (!resetRecord)
    return res.json({ success: false, message: "Invalid or expired reset link." });

  if (new Date() > new Date(resetRecord.expires_at))
    return res.json({ success: false, message: "This reset link has expired. Please request a new one." });

  const hashedPassword = await bcrypt.hash(newPassword, 12);

  const { error: updateError } = await supabase
    .from("users").update({ password: hashedPassword }).eq("email", resetRecord.email);

  if (updateError) {
    console.error("Password update error:", updateError.message);
    return res.json({ success: false, message: "Could not update password. Try again." });
  }

  await supabase.from("password_resets").update({ used: true }).eq("token", token);

  return res.json({ success: true, message: "Password updated successfully. You can now log in." });
});

// ── Online count ───────────────────────────────────────────────────────────────
app.get("/online", (req, res) => res.json({ count: onlineCount }));

// ─────────────────────────────────────────────────────────────────────────────
// SOCKET.IO — PROXIMITY MATCHING
// ─────────────────────────────────────────────────────────────────────────────

let onlineCount  = 0;
const activeSockets = new Set();

// Two queues:
// stateQueues  — { "Lagos": [socket, socket], "Abuja": [socket] ... }
// generalQueue — sockets waiting for anyone
const stateQueues  = {};
const generalQueue = [];

// How long to wait for a same-state match before falling back (ms)
const PROXIMITY_TIMEOUT = 10000; // 10 seconds

io.use((socket, next) => {
  const token   = socket.handshake.auth.token;
  const decoded = verifyToken(token);
  if (!decoded) return next(new Error("Unauthorized"));
  socket.userEmail = decoded.email;
  socket.userId    = decoded.id;
  socket.userState = decoded.state || "Unknown";
  socket.username  = generateUsername(decoded.state);
  next();
});

io.on("connection", (socket) => {
  onlineCount++;
  activeSockets.add(socket.id);
  io.emit("onlineCount", onlineCount);
  socket.emit("yourUsername", socket.username);

  socket.on("findMatch", () => {
    clearProximityTimeout(socket);
    findMatch(socket);
  });

  socket.on("message", (msg) => {
    if (!socket.roomId) return;
    const now = Date.now();
    if (!socket.msgCount)  socket.msgCount  = 0;
    if (!socket.msgWindow) socket.msgWindow = now;
    if (now - socket.msgWindow > 5000) { socket.msgCount = 0; socket.msgWindow = now; }
    socket.msgCount++;
    if (socket.msgCount > 10) return;
    const clean = sanitize(msg);
    if (!clean) return;
    socket.to(socket.roomId).emit("message", clean);
  });

  socket.on("typing", (isTyping) => {
    if (socket.roomId) socket.to(socket.roomId).emit("strangerTyping", !!isTyping);
  });

  socket.on("reportMessage", async (msg) => {
    try {
      await supabase.from("reports").insert([{
        reporter:     socket.userEmail,
        reported_msg: sanitize(msg),
      }]);
      socket.emit("reported");
    } catch (err) {
      console.error("Report error:", err.message);
    }
  });

  socket.on("next", () => {
    clearProximityTimeout(socket);
    leaveRoom(socket);
    removeFromQueues(socket);
    findMatch(socket);
  });

  socket.on("disconnect", () => {
    onlineCount = Math.max(0, onlineCount - 1);
    activeSockets.delete(socket.id);
    io.emit("onlineCount", onlineCount);
    clearProximityTimeout(socket);
    removeFromQueues(socket);
    leaveRoom(socket);
  });
});

// ── Matching logic ─────────────────────────────────────────────────────────────
function findMatch(socket) {
  const state = socket.userState;

  // Step 1: Try to match with someone from the same state
  const stateQueue = stateQueues[state] || [];
  const sameStateIndex = stateQueue.findIndex(
    s => s.id !== socket.id && activeSockets.has(s.id)
  );

  if (sameStateIndex !== -1) {
    // Found same-state match immediately
    const partner = stateQueue.splice(sameStateIndex, 1)[0];
    clearProximityTimeout(partner);
    pairSockets(socket, partner, true);
    return;
  }

  // Step 2: Try general queue for immediate match
  const generalIndex = generalQueue.findIndex(
    s => s.id !== socket.id && activeSockets.has(s.id)
  );

  if (generalIndex !== -1) {
    const partner = generalQueue.splice(generalIndex, 1)[0];
    clearProximityTimeout(partner);
    pairSockets(socket, partner, false);
    return;
  }

  // Step 3: No one available — add to state queue and wait
  // Tell user we're looking for someone nearby first
  socket.emit("waiting", { state, lookingNearby: true });

  if (!stateQueues[state]) stateQueues[state] = [];
  stateQueues[state].push(socket);

  // After PROXIMITY_TIMEOUT, fall back to general queue
  socket.proximityTimeout = setTimeout(() => {
    // Remove from state queue
    if (stateQueues[state]) {
      stateQueues[state] = stateQueues[state].filter(s => s.id !== socket.id);
    }

    // Try general queue again
    const idx = generalQueue.findIndex(
      s => s.id !== socket.id && activeSockets.has(s.id)
    );

    if (idx !== -1) {
      const partner = generalQueue.splice(idx, 1)[0];
      clearProximityTimeout(partner);
      pairSockets(socket, partner, false);
    } else {
      // Add to general queue and keep waiting
      socket.emit("waiting", { state, lookingNearby: false });
      generalQueue.push(socket);
    }
  }, PROXIMITY_TIMEOUT);
}

function pairSockets(socketA, socketB, sameState) {
  const room = `room:${socketA.id}#${socketB.id}`;

  socketA.join(room); socketB.join(room);
  socketA.roomId = room; socketB.roomId = room;

  // Tell each user who they matched with + whether it's a nearby match
  socketA.emit("matched", {
    strangerName:  socketB.username,
    strangerState: socketB.userState,
    nearby:        sameState,
  });
  socketB.emit("matched", {
    strangerName:  socketA.username,
    strangerState: socketA.userState,
    nearby:        sameState,
  });
}

function removeFromQueues(socket) {
  const state = socket.userState;
  if (stateQueues[state]) {
    stateQueues[state] = stateQueues[state].filter(s => s.id !== socket.id);
  }
  const idx = generalQueue.findIndex(s => s.id === socket.id);
  if (idx !== -1) generalQueue.splice(idx, 1);
}

function clearProximityTimeout(socket) {
  if (socket.proximityTimeout) {
    clearTimeout(socket.proximityTimeout);
    delete socket.proximityTimeout;
  }
}

function leaveRoom(socket) {
  if (socket.roomId) {
    socket.to(socket.roomId).emit("strangerLeft");
    socket.leave(socket.roomId);
    delete socket.roomId;
  }
}

// ── Start ──────────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`✅ NaijaChat running → http://localhost:${PORT}`));