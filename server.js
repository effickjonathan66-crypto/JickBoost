
require("dotenv").config();

const express = require("express");
const path = require("path");
const cors = require("cors");
const helmet = require("helmet");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(cors({
  origin: process.env.FRONTEND_URL || true
}));

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

app.use(express.static(path.join(__dirname, "public")));

// Health check
app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    message: "JickBoost API is running",
    version: "1.0.0"
  });
});

// Platform information
app.get("/api/info", (req, res) => {
  res.json({
    success: true,
    platform: "JickBoost",
    description: "Social Media Marketing and Reseller Platform",
    currency: "GHS"
  });
});

// Not found handler
app.use("/api", (req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found"
  });
});

// Website fallback
app.get("/{*splat}", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Error handler
app.use((err, req, res, next) => {
  console.error("Server error:", err.message);

  res.status(500).json({
    success: false,
    message: "An internal server error occurred"
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`JickBoost server running on port ${PORT}`);
});
