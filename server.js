
require("dotenv").config();

const express = require("express");
const path = require("path");
const cors = require("cors");
const helmet = require("helmet");
const crypto = require("crypto");
const fs = require("fs");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;

const BACHS_API_URL = "https://api.bachs.io";
const MIN_DEPOSIT = 10;
const WITHDRAWALS_ENABLED = false;
const ADMIN_EMAIL = "jonathaneffick158@gmail.com";

const ALLOWED_CATEGORIES = [
  "TikTok",
  "YouTube",
  "Instagram",
  "Facebook",
  "Telegram",
  "Google Play Store",
  "Audiomack",
  "X",
  "Other Services"
];

// --------------------------------------------------
// BASIC MIDDLEWARE
// --------------------------------------------------

app.disable("x-powered-by");

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(cors());

app.use(express.json({
  limit: "100kb",
  type: req => req.path !== "/api/webhooks/bachs"
}));

// --------------------------------------------------
// SUPABASE CLIENTS
// --------------------------------------------------

function getSupabaseUrl() {
  const url = process.env.SUPABASE_URL;

  if (!url) {
    throw new Error("SUPABASE_URL is missing");
  }

  return url;
}

function getAuthSupabase() {
  const url = getSupabaseUrl();
  const key = process.env.SUPABASE_ANON_KEY;

  if (!key) {
    throw new Error("SUPABASE_ANON_KEY is missing");
  }

  return createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  });
}

function getAdminSupabase() {
  const url = getSupabaseUrl();
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!key) {
    throw new Error("SUPABASE_SERVICE_ROLE_KEY is missing");
  }

  return createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  });
}

function getDatabaseKeyType() {
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || "";

  if (key.startsWith("sb_secret_")) {
    return "Modern Supabase Secret key";
  }

  if (key.startsWith("sb_publishable_")) {
    return "WARNING: Publishable key used as database key";
  }

  if (key.split(".").length === 3) {
    try {
      const payload = JSON.parse(
        Buffer.from(key.split(".")[1], "base64url").toString()
      );

      return payload.role === "service_role"
        ? "Legacy service_role key"
        : `JWT key with role: ${payload.role || "unknown"}`;
    } catch {
      return "Unrecognized JWT key";
    }
  }

  return key ? "Unrecognized key format" : "Missing";
}

function logSupabaseError(label, error) {
  console.error(label, {
    message: error?.message,
    code: error?.code,
    details: error?.details,
    hint: error?.hint
  });
}

// --------------------------------------------------
// AUTHENTICATE CUSTOMER
// --------------------------------------------------

async function authenticateUser(req, res, next) {
  try {
    const authorization = req.headers.authorization || "";

    if (!authorization.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Please log in"
      });
    }

    const token = authorization.slice(7);

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Login token is missing"
      });
    }

    const authClient = getAuthSupabase();

    const { data, error } = await authClient.auth.getUser(token);

    if (error || !data.user) {
      return res.status(401).json({
        success: false,
        message: "Your login session is invalid or expired"
      });
    }

    req.user = data.user;
    req.supabase = getAdminSupabase();

    next();

  } catch (error) {
    console.error("Authentication error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Authentication configuration failed"
    });
  }
}

// --------------------------------------------------
// VERIFY ADMINISTRATOR
// --------------------------------------------------

function requireAdmin(req, res, next) {
  const email = (req.user.email || "").toLowerCase();

  if (email !== ADMIN_EMAIL.toLowerCase()) {
    return res.status(403).json({
      success: false,
      message: "Administrator access required"
    });
  }

  next();
}

// --------------------------------------------------
// VALIDATE SERVICE DATA
// --------------------------------------------------

function buildServicePayload(body = {}, partial = false) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new Error("Invalid service information");
  }

  const payload = {};

  if (!partial || body.name !== undefined) {
    if (typeof body.name !== "string" || !body.name.trim()) {
      throw new Error("A valid service name is required");
    }

    payload.name = body.name.trim().slice(0, 120);
  }

  if (!partial || body.category !== undefined) {
    if (!ALLOWED_CATEGORIES.includes(body.category)) {
      throw new Error("Please select a valid service category");
    }

    payload.category = body.category;
  }

  if (!partial || body.description !== undefined) {
    if (
      body.description !== undefined &&
      typeof body.description !== "string"
    ) {
      throw new Error("Invalid service description");
    }

    payload.description = String(body.description || "")
      .trim()
      .slice(0, 2000);
  }

  if (!partial || body.price_per_1000 !== undefined) {
    const price = Number(body.price_per_1000);

    if (!Number.isFinite(price) || price <= 0 || price > 1000000) {
      throw new Error("Enter a valid selling price");
    }

    payload.price_per_1000 = price;
  }

  if (!partial || body.min_quantity !== undefined) {
    const minimum = Number(body.min_quantity);

    if (!Number.isSafeInteger(minimum) || minimum < 1) {
      throw new Error("Minimum quantity must be a positive whole number");
    }

    payload.min_quantity = minimum;
  }

  if (!partial || body.max_quantity !== undefined) {
    const maximum = Number(body.max_quantity);

    if (!Number.isSafeInteger(maximum) || maximum < 1) {
      throw new Error("Maximum quantity must be a positive whole number");
    }

    payload.max_quantity = maximum;
  }

  if (!partial || body.active !== undefined) {
    if (typeof body.active !== "boolean") {
      throw new Error("Service active status must be true or false");
    }

    payload.active = body.active;
  }

  const minimum = payload.min_quantity;
  const maximum = payload.max_quantity;

  if (
    minimum !== undefined &&
    maximum !== undefined &&
    maximum < minimum
  ) {
    throw new Error("Maximum quantity cannot be less than minimum quantity");
  }

  return payload;
}

// --------------------------------------------------
// AUTHENTICATION STATUS
// --------------------------------------------------

app.get("/api/auth/me", authenticateUser, (req, res) => {
  res.json({
    success: true,
    user: {
      id: req.user.id,
      email: req.user.email,
      name: req.user.user_metadata?.full_name || ""
    },
    isAdmin:
      (req.user.email || "").toLowerCase() ===
      ADMIN_EMAIL.toLowerCase()
  });
});

// --------------------------------------------------
// ADMIN ACCESS CHECK
// --------------------------------------------------

app.get("/api/admin/check", authenticateUser, requireAdmin, (req, res) => {
  res.json({
    success: true,
    message: "Administrator access verified"
  });
});

// --------------------------------------------------
// ADMIN: DATABASE DIAGNOSTICS
// --------------------------------------------------

app.get(
  "/api/admin/diagnostics",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const supabase = req.supabase;
      const results = {};

      const tables = [
        ["services", "jickboost_services"],
        ["orders", "orders"],
        ["wallet_deposits", "wallet_deposits"],
        ["withdrawals", "withdrawal_requests"]
      ];

      for (const [label, table] of tables) {
        const { error } = await supabase
          .from(table)
          .select("id")
          .limit(1);

        results[label] = error
          ? {
              success: false,
              error: error.message,
              code: error.code,
              details: error.details,
              hint: error.hint
            }
          : {
              success: true,
              message: `${table} is accessible`
            };
      }

      return res.json({
        success: true,
        database_key_type: getDatabaseKeyType(),
        supabase_url_configured: Boolean(process.env.SUPABASE_URL),
        anon_key_configured: Boolean(process.env.SUPABASE_ANON_KEY),
        database_key_configured: Boolean(
          process.env.SUPABASE_SERVICE_ROLE_KEY
        ),
        tables: results
      });

    } catch (error) {
      console.error("Database diagnostics error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not run database diagnostics"
      });
    }
  }
);

// --------------------------------------------------
// CUSTOMER SERVICE CATALOGUE
// --------------------------------------------------

app.get("/api/services", async (req, res) => {
  try {
    const supabase = getAdminSupabase();

    const { data, error } = await supabase
      .from("jickboost_services")
      .select("*")
      .eq("active", true)
      .order("created_at", { ascending: false });

    if (error) {
      logSupabaseError("Service catalogue error:", error);

      return res.status(500).json({
        success: false,
        message: "Could not load services"
      });
    }

    res.json({
      success: true,
      services: data || []
    });

  } catch (error) {
    console.error("Services error:", error.message);

    res.status(500).json({
      success: false,
      message: "Could not load services"
    });
  }
});

// --------------------------------------------------
// ADMIN: LIST ALL SERVICES
// --------------------------------------------------

app.get(
  "/api/admin/services",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const { data, error } = await req.supabase
        .from("jickboost_services")
        .select("*")
        .order("created_at", { ascending: false });

      if (error) {
        logSupabaseError("Admin services error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not load service catalogue"
        });
      }

      res.json({
        success: true,
        services: data || []
      });

    } catch (error) {
      console.error("Admin service list error:", error.message);

      res.status(500).json({
        success: false,
        message: "Could not load services"
      });
    }
  }
);

// --------------------------------------------------
// ADMIN: CREATE SERVICE
// --------------------------------------------------

app.post(
  "/api/admin/services",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const payload = buildServicePayload(req.body);

      const { data, error } = await req.supabase
        .from("jickboost_services")
        .insert(payload)
        .select("*")
        .single();

      if (error) {
        logSupabaseError("Create service error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not create service"
        });
      }

      res.status(201).json({
        success: true,
        message: "Service created successfully",
        service: data
      });

    } catch (error) {
      res.status(400).json({
        success: false,
        message: error.message
      });
    }
  }
);

// --------------------------------------------------
// CUSTOMER: VIEW MY ORDERS
// --------------------------------------------------

app.get(
  "/api/orders/my",
  authenticateUser,
  async (req, res) => {
    try {
      const { data, error } = await req.supabase
        .from("orders")
        .select(`
          id,
          service_name,
          platform,
          target_link,
          quantity,
          amount,
          payment_status,
          order_status,
          created_at
        `)
        .eq("user_id", req.user.id)
        .order("created_at", { ascending: false })
        .limit(50);

      if (error) {
        logSupabaseError("Customer order history error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not load your orders"
        });
      }

      return res.json({
        success: true,
        orders: data || []
      });

    } catch (error) {
      console.error("Customer order history error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not load your orders"
      });
    }
  }
);

// --------------------------------------------------
// ADMIN: UPDATE SERVICE
// --------------------------------------------------

app.patch(
  "/api/admin/services/:id",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;

      if (!id || id.length > 100) {
        return res.status(400).json({
          success: false,
          message: "Invalid service ID"
        });
      }

      const payload = buildServicePayload(req.body, true);

      if (!Object.keys(payload).length) {
        return res.status(400).json({
          success: false,
          message: "No service changes supplied"
        });
      }

      const { data, error } = await req.supabase
        .from("jickboost_services")
        .update(payload)
        .eq("id", id)
        .select("*")
        .maybeSingle();

      if (error) {
        logSupabaseError("Update service error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not update service"
        });
      }

      if (!data) {
        return res.status(404).json({
          success: false,
          message: "Service not found"
        });
      }

      res.json({
        success: true,
        message: "Service updated successfully",
        service: data
      });

    } catch (error) {
      res.status(400).json({
        success: false,
        message: error.message
      });
    }
  }
);

// --------------------------------------------------
// ADMIN: DELETE SERVICE
// --------------------------------------------------

app.delete(
  "/api/admin/services/:id",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;

      if (!id || id.length > 100) {
        return res.status(400).json({
          success: false,
          message: "Invalid service ID"
        });
      }

      const { data, error } = await req.supabase
        .from("jickboost_services")
        .delete()
        .eq("id", id)
        .select("id")
        .maybeSingle();

      if (error) {
        logSupabaseError("Delete service error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not delete service"
        });
      }

      if (!data) {
        return res.status(404).json({
          success: false,
          message: "Service not found"
        });
      }

      res.json({
        success: true,
        message: "Service deleted successfully"
      });

    } catch (error) {
      console.error("Delete service error:", error.message);

      res.status(500).json({
        success: false,
        message: "Could not delete service"
      });
    }
  }
);

// --------------------------------------------------
// VERIFY BACHS WEBHOOK SIGNATURE
// --------------------------------------------------

function verifyBachsSignature(rawBody, headers, secret) {
  const v2 = headers["x-bachs-signature-v2"];
  const oldSignature = headers["x-bachs-signature"];
  const timestampHeader = headers["x-bachs-timestamp"];

  let timestamp;
  let signatures = [];

  if (v2) {
    const parts = v2.split(",");

    const timestampPart = parts.find(
      part => part.trim().startsWith("t=")
    );

    if (!timestampPart) return false;

    timestamp = timestampPart.trim().slice(2);

    signatures = parts
      .map(part => part.trim())
      .filter(part => part.startsWith("v1="))
      .map(part => part.slice(3));

  } else if (oldSignature && timestampHeader) {
    timestamp = timestampHeader;
    signatures = [oldSignature];

  } else {
    return false;
  }

  const timestampNumber = Number(timestamp);

  if (!Number.isInteger(timestampNumber)) return false;

  const ageSeconds = Math.abs(
    Date.now() / 1000 - timestampNumber
  );

  if (ageSeconds > 300) return false;

  const expected = crypto
    .createHmac("sha256", secret)
    .update(`${timestampNumber}.`)
    .update(rawBody)
    .digest("hex");

  const expectedBuffer = Buffer.from(expected, "hex");

  return signatures.some(signature => {
    if (!/^[a-f0-9]{64}$/i.test(signature)) return false;

    const receivedBuffer = Buffer.from(signature, "hex");

    return (
      receivedBuffer.length === expectedBuffer.length &&
      crypto.timingSafeEqual(expectedBuffer, receivedBuffer)
    );
  });
}

// --------------------------------------------------
// BACHS WEBHOOK HEALTH CHECK
// --------------------------------------------------

app.get("/api/webhooks/bachs", (req, res) => {
  res.json({
    success: true,
    message: "JickBoost Bachs webhook endpoint is reachable"
  });
});

// --------------------------------------------------
// BACHS WEBHOOK
// --------------------------------------------------

app.post(
  "/api/webhooks/bachs",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    try {
      const webhookSecret = process.env.BACHS_WEBHOOK_SECRET;

      if (!webhookSecret) {
        console.error("BACHS_WEBHOOK_SECRET is missing");

        return res.status(500).json({
          success: false,
          message: "Webhook configuration error"
        });
      }

      if (!Buffer.isBuffer(req.body)) {
        return res.status(400).json({
          success: false,
          message: "Invalid request body"
        });
      }

      const valid = verifyBachsSignature(
        req.body,
        req.headers,
        webhookSecret
      );

      if (!valid) {
        return res.status(400).json({
          success: false,
          message: "Invalid webhook signature"
        });
      }

      let event;

      try {
        event = JSON.parse(req.body.toString("utf8"));
      } catch {
        return res.status(400).json({
          success: false,
          message: "Invalid webhook JSON"
        });
      }

      const eventId = event.id;
      const eventType = event.type;
      const data = event.data || {};

      if (!eventId || !eventType) {
        return res.status(400).json({
          success: false,
          message: "Webhook event information is missing"
        });
      }

      console.log("Bachs webhook received:", eventType, eventId);

      if (eventType !== "checkout.completed") {
        return res.status(200).json({
          success: true,
          message: "Webhook received; no wallet credit required"
        });
      }

      if (
        data.status !== "completed" ||
        data.payment_status !== "paid" ||
        data.mode !== "payment"
      ) {
        return res.status(200).json({
          success: true,
          message: "Checkout is not confirmed as paid"
        });
      }

      const metadata = data.metadata || {};
      const charge = data.charge || {};
      const chargeMetadata = charge.metadata || {};

      const depositReference =
        metadata.deposit_reference ||
        chargeMetadata.deposit_reference;

      const userId =
        metadata.user_id ||
        chargeMetadata.user_id;

      const checkoutId = data.checkout_id;
      const paymentId = charge.id;
      const amount = Number(data.amount);
      const currency = data.currency;

      if (
        !depositReference ||
        !userId ||
        !checkoutId ||
        !paymentId ||
        !Number.isFinite(amount) ||
        amount < MIN_DEPOSIT ||
        currency !== "GHS"
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid payment information"
        });
      }

      const supabase = getAdminSupabase();

      const { data: result, error } = await supabase.rpc(
        "process_bachs_deposit",
        {
          p_event_id: eventId,
          p_event_type: eventType,
          p_payload: event,
          p_reference: depositReference,
          p_checkout_id: checkoutId,
          p_payment_id: paymentId,
          p_amount: amount,
          p_currency: currency
        }
      );

      if (error) {
        logSupabaseError("Deposit processing failed:", error);

        return res.status(500).json({
          success: false,
          message: "Deposit processing failed"
        });
      }

      console.log("Bachs deposit processing result:", result);

      return res.status(200).json({
        success: true,
        message: "Webhook processed",
        result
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

// --------------------------------------------------
// CUSTOMER: CREATE WITHDRAWAL REQUEST
// --------------------------------------------------

app.post(
  "/api/withdrawals/create",
  authenticateUser,
  async (req, res) => {

    if (!WITHDRAWALS_ENABLED) {
      return res.status(503).json({
        success: false,
        withdrawals_paused: true,
        message:
          "Withdrawals are temporarily unavailable. Your wallet balance is safe. Please try again later."
      });
    }

    try {
      const amount = Number(req.body?.amount);
      const network = String(req.body?.network || "").trim();
      const phoneNumber = String(req.body?.phone_number || "").trim();

      const amountInCents = Math.round(amount * 100);

      if (
        !Number.isFinite(amount) ||
        amount <= 0 ||
        !Number.isSafeInteger(amountInCents) ||
        Math.abs(amount * 100 - amountInCents) > 0.000001
      ) {
        return res.status(400).json({
          success: false,
          message: "Enter a valid withdrawal amount"
        });
      }

      if (!["MTN", "Telecel", "AT"].includes(network)) {
        return res.status(400).json({
          success: false,
          message: "Please select a valid Mobile Money network"
        });
      }

      if (!/^[0-9]{10}$/.test(phoneNumber)) {
        return res.status(400).json({
          success: false,
          message: "Enter a valid 10-digit Ghana phone number"
        });
      }

      const { data, error } = await req.supabase.rpc(
        "create_jickboost_withdrawal",
        {
          p_user_id: req.user.id,
          p_amount: amount,
          p_network: network,
          p_phone_number: phoneNumber
        }
      );

      if (error) {
        logSupabaseError("Withdrawal creation error:", error);

        const knownErrors = [
          "Enter a valid withdrawal amount",
          "Please select a valid Mobile Money network",
          "Enter a valid 10-digit Ghana phone number",
          "Wallet not found",
          "Insufficient withdrawable balance",
          "Insufficient wallet balance"
        ];

        const matchedError = knownErrors.find(message =>
          (error.message || "").includes(message)
        );

        return res.status(matchedError ? 400 : 500).json({
          success: false,
          message: matchedError || "Could not create withdrawal request"
        });
      }

      if (!data || data.success !== true) {
        return res.status(500).json({
          success: false,
          message: "Withdrawal request could not be completed"
        });
      }

      return res.status(201).json({
        success: true,
        message: "Withdrawal request submitted successfully",
        withdrawal: data
      });

    } catch (error) {
      console.error("Withdrawal creation error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not submit withdrawal request"
      });
    }
  }
);

// --------------------------------------------------
// CUSTOMER: VIEW MY WITHDRAWAL REQUESTS
// --------------------------------------------------

app.get(
  "/api/withdrawals/my",
  authenticateUser,
  async (req, res) => {
    try {
      const { data, error } = await req.supabase
        .from("withdrawal_requests")
        .select(`
          id,
          amount,
          network,
          phone_number,
          status,
          admin_note,
          created_at,
          updated_at
        `)
        .eq("user_id", req.user.id)
        .order("created_at", { ascending: false })
        .limit(100);

      if (error) {
        logSupabaseError("Customer withdrawals error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not load your withdrawal requests"
        });
      }

      return res.json({
        success: true,
        withdrawals: data || []
      });

    } catch (error) {
      console.error("Customer withdrawals error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not load withdrawal requests"
      });
    }
  }
);

// --------------------------------------------------
// ADMIN: VIEW ALL WITHDRAWAL REQUESTS
// --------------------------------------------------

app.get(
  "/api/admin/withdrawals",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const { data, error } = await req.supabase
        .from("withdrawal_requests")
        .select(`
          id,
          user_id,
          amount,
          network,
          phone_number,
          status,
          admin_note,
          created_at,
          updated_at
        `)
        .order("created_at", { ascending: false })
        .limit(200);

      if (error) {
        logSupabaseError("Admin withdrawals error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not load withdrawal requests"
        });
      }

      return res.json({
        success: true,
        withdrawals: data || []
      });

    } catch (error) {
      console.error("Admin withdrawals error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not load withdrawal requests"
      });
    }
  }
);

// --------------------------------------------------
// ADMIN: UPDATE WITHDRAWAL STATUS
// --------------------------------------------------

app.patch(
  "/api/admin/withdrawals/:id/status",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;
      const status = String(req.body?.status || "").trim();
      const adminNote = String(req.body?.admin_note || "").trim();

      const paymentReference = String(
        req.body?.payment_reference || ""
      ).trim();

      const uuidPattern =
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

      if (!uuidPattern.test(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid withdrawal request ID"
        });
      }

      if (!["approved", "rejected", "paid"].includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid withdrawal status"
        });
      }

      if (adminNote.length > 800) {
        return res.status(400).json({
          success: false,
          message: "Admin note is too long"
        });
      }

      if (status === "paid") {
        if (
          paymentReference.length < 5 ||
          paymentReference.length > 100 ||
          !/^[a-zA-Z0-9._/-]+$/.test(paymentReference)
        ) {
          return res.status(400).json({
            success: false,
            message:
              "Enter a valid Mobile Money transaction reference before marking as paid"
          });
        }

        if (paymentReference.toLowerCase() === id.toLowerCase()) {
          return res.status(400).json({
            success: false,
            message:
              "The withdrawal request ID is not a valid Mobile Money payment reference. Enter the actual transfer reference."
          });
        }
      }

      let savedNote = adminNote || null;

      if (status === "paid") {
        savedNote =
          "MoMo transaction reference: " + paymentReference +
          (adminNote ? " | Admin note: " + adminNote : "");
      }

      const { data, error } = await req.supabase.rpc(
        "admin_update_jickboost_withdrawal",
        {
          p_request_id: id,
          p_new_status: status,
          p_admin_note: savedNote
        }
      );

      if (error) {
        logSupabaseError("Admin withdrawal update error:", error);

        const knownErrors = [
          "Invalid withdrawal status",
          "Withdrawal request not found",
          "This withdrawal has already been finalized",
          "Approve the withdrawal before marking it paid",
          "Only pending withdrawals can be approved"
        ];

        const matchedError = knownErrors.find(message =>
          (error.message || "").includes(message)
        );

        return res.status(matchedError ? 400 : 500).json({
          success: false,
          message: matchedError || "Could not update withdrawal request"
        });
      }

      if (!data || data.success !== true) {
        return res.status(500).json({
          success: false,
          message: "Withdrawal status update was unsuccessful"
        });
      }

      return res.json({
        success: true,
        message: status === "paid"
          ? "Withdrawal marked as paid and transaction reference saved"
          : `Withdrawal ${status} successfully`,
        withdrawal: data
      });

    } catch (error) {
      console.error("Admin withdrawal update error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not update withdrawal request"
      });
    }
  }
);

// --------------------------------------------------
// CUSTOMER: CREATE ORDER USING WALLET
// --------------------------------------------------

app.post(
  "/api/orders/create",
  authenticateUser,
  async (req, res) => {
    try {
      const userId = req.user.id;

      const serviceId = String(req.body?.service_id || "").trim();
      const numericServiceId = Number(serviceId);

      const targetLink = String(req.body?.target_link || "").trim();
      const quantity = Number(req.body?.quantity);

      if (
        !/^[1-9]\d*$/.test(serviceId) ||
        !Number.isSafeInteger(numericServiceId)
      ) {
        return res.status(400).json({
          success: false,
          message: "Please select a valid service"
        });
      }

      if (
        !targetLink ||
        targetLink.length < 2 ||
        targetLink.length > 1000
      ) {
        return res.status(400).json({
          success: false,
          message: "Please enter a valid username or link"
        });
      }

      if (!Number.isSafeInteger(quantity) || quantity < 1) {
        return res.status(400).json({
          success: false,
          message: "Please enter a valid quantity"
        });
      }

      const { data, error } = await req.supabase.rpc(
        "create_jickboost_order",
        {
          p_user_id: userId,
          p_service_id: numericServiceId,
          p_target_link: targetLink,
          p_quantity: quantity
        }
      );

      if (error) {
        logSupabaseError("Customer order creation error:", error);

        const message = error.message || "";

        const validationErrors = [
          "Insufficient wallet balance",
          "Insufficient available wallet funds",
          "Service is unavailable",
          "Wallet not found",
          "Please enter a valid username or link",
          "Invalid quantity",
          "Quantity is outside the allowed range"
        ];

        const matchedError = validationErrors.find(
          item => message.includes(item)
        );

        return res.status(matchedError ? 400 : 500).json({
          success: false,
          message: matchedError || "Could not create your order"
        });
      }

      if (!data || data.success !== true) {
        return res.status(500).json({
          success: false,
          message: "Order processing was unsuccessful"
        });
      }

      return res.status(201).json({
        success: true,
        message: "Your order was placed successfully",
        order: data
      });

    } catch (error) {
      console.error("Customer order error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Something went wrong while placing your order"
      });
    }
  }
);

// --------------------------------------------------
// ADMIN: VIEW CUSTOMER ORDERS
// --------------------------------------------------

app.get(
  "/api/admin/orders",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const { data, error } = await req.supabase
        .from("orders")
        .select(`
          id,
          user_id,
          service_name,
          platform,
          quantity,
          payment_status,
          order_status,
          amount,
          created_at
        `)
        .order("created_at", { ascending: false })
        .limit(200);

      if (error) {
        logSupabaseError("Admin orders error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not load customer orders"
        });
      }

      return res.json({
        success: true,
        orders: data || []
      });

    } catch (error) {
      console.error("Admin orders error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not load customer orders"
      });
    }
  }
);

// --------------------------------------------------
// ADMIN: UPDATE ORDER FULFILMENT STATUS
// --------------------------------------------------

app.patch(
  "/api/admin/orders/:id/status",
  authenticateUser,
  requireAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;
      const status = req.body?.order_status;

      const allowedStatuses = [
        "pending",
        "processing",
        "completed",
        "cancelled"
      ];

      if (!id || id.length > 100) {
        return res.status(400).json({
          success: false,
          message: "Invalid order ID"
        });
      }

      if (!allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid order status"
        });
      }

      const { data, error } = await req.supabase
        .from("orders")
        .update({
          order_status: status
        })
        .eq("id", id)
        .select(`
          id,
          service_name,
          platform,
          quantity,
          payment_status,
          order_status,
          amount,
          created_at
        `)
        .maybeSingle();

      if (error) {
        logSupabaseError("Order status update error:", error);

        return res.status(500).json({
          success: false,
          message: "Could not update order status"
        });
      }

      if (!data) {
        return res.status(404).json({
          success: false,
          message: "Order not found"
        });
      }

      return res.json({
        success: true,
        message: "Order status updated",
        order: data
      });

    } catch (error) {
      console.error("Order status update error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not update order status"
      });
    }
  }
);

// --------------------------------------------------
// CREATE WALLET DEPOSIT AND BACHS CHECKOUT
// --------------------------------------------------

app.post(
  "/api/deposits/create",
  authenticateUser,
  async (req, res) => {
    try {
      const apiKey = process.env.BACHS_API_KEY;

      if (!apiKey || !apiKey.startsWith("sk_live_")) {
        return res.status(500).json({
          success: false,
          message: "Bachs live payment configuration is missing"
        });
      }

      const user = req.user;

      if (!user.email) {
        return res.status(400).json({
          success: false,
          message: "Your account needs an email address"
        });
      }

      const amount = Number(req.body?.amount);
      const amountInCents = Math.round(amount * 100);

      if (
        !Number.isFinite(amount) ||
        amount < MIN_DEPOSIT ||
        !Number.isSafeInteger(amountInCents) ||
        Math.abs(amount * 100 - amountInCents) > 0.000001
      ) {
        return res.status(400).json({
          success: false,
          message: "Minimum deposit is GHS 10.00"
        });
      }

      const formattedAmount = (amountInCents / 100).toFixed(2);
      const reference = "JBDEP_" + crypto.randomUUID();

      const appUrl = (
        process.env.PUBLIC_APP_URL ||
        "https://jickboost.onrender.com"
      ).replace(/\/+$/, "");

      const { error: insertError } = await req.supabase
        .from("wallet_deposits")
        .insert({
          user_id: user.id,
          reference,
          amount: formattedAmount,
          currency: "GHS",
          status: "pending"
        });

      if (insertError) {
        logSupabaseError("Pending deposit error:", insertError);

        return res.status(500).json({
          success: false,
          message: "Could not create deposit record"
        });
      }

      const checkoutPayload = {
        pricing: {
          currency: "GHS",
          amount: formattedAmount
        },
        customer: {
          email: user.email
        },
        success_url: `${appUrl}/dashboard.html?deposit=success`,
        cancel_url: `${appUrl}/dashboard.html?deposit=cancelled`,
        metadata: {
          deposit_reference: reference,
          user_id: user.id
        }
      };

      const bachsResponse = await fetch(
        `${BACHS_API_URL}/v1/checkout-sessions`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${apiKey}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify(checkoutPayload)
        }
      );

      const responseText = await bachsResponse.text();

      let bachsResult;

      try {
        bachsResult = JSON.parse(responseText);
      } catch {
        bachsResult = {};
      }

      if (!bachsResponse.ok) {
        console.error(
          "Bachs checkout error:",
          bachsResponse.status,
          responseText
        );

        return res.status(502).json({
          success: false,
          message: "Could not start payment checkout"
        });
      }

      const checkout = bachsResult.data || bachsResult;

      const checkoutId = checkout.checkout_id || checkout.id;
      const checkoutUrl = checkout.checkout_url || checkout.url;

      if (!checkoutId || !checkoutUrl) {
        return res.status(502).json({
          success: false,
          message: "Payment provider returned an invalid checkout"
        });
      }

      const { error: updateError } = await req.supabase
        .from("wallet_deposits")
        .update({
          checkout_id: checkoutId
        })
        .eq("reference", reference)
        .eq("user_id", user.id);

      if (updateError) {
        logSupabaseError("Checkout ID update error:", updateError);

        return res.status(500).json({
          success: false,
          message: "Could not save checkout information"
        });
      }

      return res.status(200).json({
        success: true,
        message: "Checkout created",
        reference,
        checkout_url: checkoutUrl
      });

    } catch (error) {
      console.error("Deposit creation error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not create deposit"
      });
    }
  }
);

// --------------------------------------------------
// API HEALTH CHECK
// --------------------------------------------------

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    message: "JickBoost API is running"
  });
});

// --------------------------------------------------
// API INFORMATION
// --------------------------------------------------

app.get("/api/info", (req, res) => {
  res.json({
    success: true,
    app: "JickBoost",
    message: "JickBoost API is online",
    withdrawals_enabled: WITHDRAWALS_ENABLED
  });
});

// --------------------------------------------------
// CUSTOMER: MY REFERRAL DASHBOARD
// --------------------------------------------------

app.get(
  "/api/referrals/my",
  authenticateUser,
  async (req, res) => {
    try {
      const supabase = req.supabase;
      const userId = req.user.id;

      const { data: wallet, error: walletError } = await supabase
        .from("wallets")
        .select("referral_code, referral_balance")
        .eq("user_id", userId)
        .maybeSingle();

      if (walletError) {
        logSupabaseError("Referral wallet error:", walletError);

        return res.status(500).json({
          success: false,
          message: "Could not load referral wallet"
        });
      }

      const { data: referrals, error: referralError } = await supabase
        .from("referrals")
        .select(`
          id,
          status,
          reward_amount,
          created_at,
          rewarded_at,
          qualifying_order_id
        `)
        .eq("referrer_user_id", userId)
        .order("created_at", { ascending: false })
        .limit(200);

      if (referralError) {
        logSupabaseError("Referral history error:", referralError);

        return res.status(500).json({
          success: false,
          message: "Could not load referral history"
        });
      }

      const records = referrals || [];

      const pending = records.filter(
        item => item.status === "pending"
      );

      const rewarded = records.filter(
        item => item.status === "rewarded"
      );

      const totalEarned = rewarded.reduce(
        (sum, item) => sum + Number(item.reward_amount || 0),
        0
      );

      return res.json({
        success: true,
        referral_code: wallet?.referral_code || null,
        referral_balance: Number(wallet?.referral_balance || 0),

        statistics: {
          total_referrals: records.length,
          pending_referrals: pending.length,
          successful_referrals: rewarded.length,
          total_earned: Math.round(totalEarned * 100) / 100
        },

        referrals: records.map(item => ({
          id: item.id,
          status: item.status,
          reward_amount: Number(item.reward_amount || 0),
          created_at: item.created_at,
          rewarded_at: item.rewarded_at
        }))
      });

    } catch (error) {
      console.error("Referral dashboard error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not load referral information"
      });
    }
  }
);

// --------------------------------------------------
// UNKNOWN API ROUTES
// --------------------------------------------------

app.use("/api", (req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found"
  });
});

// --------------------------------------------------
// GOOGLE PLAY DIGITAL ASSET LINKS
// --------------------------------------------------

app.get("/.well-known/assetlinks.json", (req, res) => {
  const assetLinksPath = path.join(
    __dirname,
    "public",
    ".well-known",
    "assetlinks.json"
  );

  fs.readFile(assetLinksPath, "utf8", (error, contents) => {
    if (error) {
      console.error(
        "Assetlinks file error:",
        error.code,
        error.message,
        "Expected path:",
        assetLinksPath
      );

      return res.status(404).json({
        success: false,
        message: "Digital Asset Links file not found"
      });
    }

    try {
      const parsed = JSON.parse(contents);

      if (!Array.isArray(parsed)) {
        throw new Error("Assetlinks JSON must be an array");
      }

      res.set({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-cache"
      });

      return res.status(200).json(parsed);

    } catch (parseError) {
      console.error("Invalid assetlinks JSON:", parseError.message);

      return res.status(500).json({
        success: false,
        message: "Digital Asset Links JSON is invalid"
      });
    }
  });
});

// --------------------------------------------------
// SERVE WEBSITE FILES
// --------------------------------------------------

app.use(express.static(path.join(__dirname, "public")));

// --------------------------------------------------
// WEBSITE FALLBACK
// --------------------------------------------------

app.use((req, res, next) => {
  if (req.method !== "GET") {
    return next();
  }

  res.sendFile(
    path.join(__dirname, "public", "index.html"),
    error => {
      if (error) next(error);
    }
  );
});

// --------------------------------------------------
// ERROR HANDLER
// --------------------------------------------------

app.use((error, req, res, next) => {
  console.error("Server error:", error.message);

  if (res.headersSent) {
    return next(error);
  }

  res.status(500).json({
    success: false,
    message: "Internal server error"
  });
});

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

app.listen(PORT, () => {
  console.log(`JickBoost server running on port ${PORT}`);
  console.log("Supabase database key type:", getDatabaseKeyType());

  console.log(
    "Supabase anon key configured:",
    Boolean(process.env.SUPABASE_ANON_KEY)
  );

  console.log(
    "New customer withdrawals enabled:",
    WITHDRAWALS_ENABLED
  );
});
