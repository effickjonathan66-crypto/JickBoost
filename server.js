
require("dotenv").config();

const express = require("express");
const path = require("path");
const cors = require("cors");
const helmet = require("helmet");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(cors({
  origin: process.env.FRONTEND_URL || true
}));

// Verify Bachs signature using the original request body.
function verifyBachsSignature(rawBody, headers, secret) {
  const v2 = headers["x-bachs-signature-v2"];
  const oldSignature = headers["x-bachs-signature"];
  const timestampHeader = headers["x-bachs-timestamp"];

  let timestamp;
  let signatures = [];

  if (v2) {
    const parts = v2.split(",");
    const timestampPart = parts.find(p => p.trim().startsWith("t="));

    if (!timestampPart) return false;

    timestamp = timestampPart.trim().slice(2);

    signatures = parts
      .map(p => p.trim())
      .filter(p => p.startsWith("v1="))
      .map(p => p.slice(3));
  } else if (oldSignature && timestampHeader) {
    timestamp = timestampHeader;
    signatures = [oldSignature];
  } else {
    return false;
  }

  const timestampNumber = Number(timestamp);

  if (!Number.isInteger(timestampNumber)) return false;

  if (Math.abs(Date.now() / 1000 - timestampNumber) > 300) {
    return false;
  }

  const expected = crypto
    .createHmac("sha256", secret)
    .update(`${timestampNumber}.`)
    .update(rawBody)
    .digest("hex");

  return signatures.some(signature => {
    if (!/^[a-f0-9]{64}$/i.test(signature)) return false;

    const expectedBuffer = Buffer.from(expected, "hex");
    const receivedBuffer = Buffer.from(signature, "hex");

    return crypto.timingSafeEqual(expectedBuffer, receivedBuffer);
  });
}

app.get("/api/webhooks/bachs", (req, res) => {
  res.status(200).json({
    success: true,
    message: "JickBoost Bachs webhook endpoint is reachable"
  });
});

// Bachs webhook route must come before express.json().
app.post(
  "/api/webhooks/bachs",
  express.raw({ type: "application/json", limit: "1mb" }),
  async (req, res) => {
    try {
      const secret = process.env.BACHS_WEBHOOK_SECRET;

      if (!secret) {
        console.error("BACHS_WEBHOOK_SECRET is missing");
        return res.status(500).json({
          success: false,
          message: "Webhook is not configured"
        });
      }

      if (!Buffer.isBuffer(req.body)) {
        return res.status(400).json({
          success: false,
          message: "Invalid request body"
        });
      }

      const validSignature = verifyBachsSignature(
        req.body,
        req.headers,
        secret
      );

      if (!validSignature) {
        return res.status(400).json({
          success: false,
          message: "Invalid webhook signature"
        });
      }

      const event = JSON.parse(req.body.toString("utf8"));

      if (!event.id || !event.type || !event.data) {
        return res.status(400).json({
          success: false,
          message: "Invalid webhook event"
        });
      }

      // Checkout completion alone is not proof of a successful payment.
      if (event.type !== "collection.succeeded") {
        return res.status(200).json({
          success: true,
          received: true,
          message: "Event received; no wallet credit required"
        });
      }

      const payment = event.data;

      // Only credit fully successful payments.
      if (payment.status !== "SUCCEEDED") {
        return res.status(200).json({
          success: true,
          received: true,
          message: "Payment is not fully successful"
        });
      }

      if (
        !payment.reference ||
        !payment.checkout_id ||
        !payment.amount ||
        payment.currency !== "GHS"
      ) {
        return res.status(200).json({
          success: true,
          received: true,
          message: "Payment does not match the required deposit details"
        });
      }

      const amount = Number(payment.amount);

      if (!Number.isFinite(amount) || amount <= 0) {
        return res.status(400).json({
          success: false,
          message: "Invalid payment amount"
        });
      }

      const supabaseUrl = process.env.SUPABASE_URL;
      const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

      if (!supabaseUrl || !serviceRoleKey) {
        console.error("Supabase server environment variables are missing");
        return res.status(500).json({
          success: false,
          message: "Wallet service is not configured"
        });
      }

      const supabase = createClient(
        supabaseUrl,
        serviceRoleKey,
        {
          auth: {
            autoRefreshToken: false,
            persistSession: false
          }
        }
      );

      // The database function checks the deposit reference and amount,
      // prevents duplicate credits, and updates the wallet balances.
      const { data, error } = await supabase.rpc(
        "process_bachs_deposit",
        {
          p_event_id: event.id,
          p_event_type: event.type,
          p_payload: event,
          p_reference: payment.reference,
          p_checkout_id: payment.checkout_id,
          p_payment_id: payment.charge_id || null,
          p_amount: amount,
          p_currency: payment.currency
        }
      );

      if (error) {
        console.error("Deposit processing failed:", error.message);

        return res.status(500).json({
          success: false,
          message: "Deposit processing failed"
        });
      }

      return res.status(200).json({
        success: true,
        received: true,
        result: data
      });

    } catch (error) {
      console.error("Bachs webhook error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Webhook processing error"
      });
    }
  }
);

// Normal JSON requests.
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

app.use(express.static(path.join(__dirname, "public")));

// Health check.
app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    message: "JickBoost API is running",
    version: "1.0.0"
  });
});

// Platform information.
app.get("/api/info", (req, res) => {
  res.json({
    success: true,
    platform: "JickBoost",
    description: "Social Media Marketing and Reseller Platform",
    currency: "GHS"
  });
});

// API not found.
app.use("/api", (req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found"
  });
});

// Website fallback.
app.get("/{*splat}", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Error handler.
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
