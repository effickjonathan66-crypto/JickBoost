
require("dotenv").config();

const express = require("express");
const path = require("path");
const cors = require("cors");
const helmet = require("helmet");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;

const BACHS_API_URL = "https://api.bachs.io";
const MIN_DEPOSIT = 10;

// --------------------------------------------------
// SECURITY AND BASIC MIDDLEWARE
// --------------------------------------------------

app.use(
  helmet({
    contentSecurityPolicy: false
  })
);

app.use(cors());

// --------------------------------------------------
// SUPABASE SERVER CONNECTION
// --------------------------------------------------

function getSupabase() {
  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!supabaseUrl || !serviceKey) {
    throw new Error("Supabase environment variables are missing");
  }

  return createClient(supabaseUrl, serviceKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  });
}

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
      p => p.trim().startsWith("t=")
    );

    if (!timestampPart) {
      console.error("Bachs signature: timestamp missing");
      return false;
    }

    timestamp = timestampPart.trim().slice(2);

    signatures = parts
      .map(p => p.trim())
      .filter(p => p.startsWith("v1="))
      .map(p => p.slice(3));

  } else if (oldSignature && timestampHeader) {
    timestamp = timestampHeader;
    signatures = [oldSignature];

  } else {
    console.error("Bachs signature: required headers missing");
    return false;
  }

  const timestampNumber = Number(timestamp);

  if (!Number.isInteger(timestampNumber)) {
    console.error("Bachs signature: invalid timestamp");
    return false;
  }

  const ageSeconds = Math.abs(
    Date.now() / 1000 - timestampNumber
  );

  if (ageSeconds > 300) {
    console.error(
      "Bachs signature: timestamp outside five-minute window. Age:",
      Math.round(ageSeconds),
      "seconds"
    );

    return false;
  }

  const expected = crypto
    .createHmac("sha256", secret)
    .update(`${timestampNumber}.`)
    .update(rawBody)
    .digest("hex");

  const expectedBuffer = Buffer.from(expected, "hex");

  const valid = signatures.some(signature => {
    if (!/^[a-f0-9]{64}$/i.test(signature)) {
      return false;
    }

    const receivedBuffer = Buffer.from(signature, "hex");

    return (
      receivedBuffer.length === expectedBuffer.length &&
      crypto.timingSafeEqual(
        expectedBuffer,
        receivedBuffer
      )
    );
  });

  if (!valid) {
    console.error("Bachs signature: HMAC verification failed");
  }

  return valid;
}

// --------------------------------------------------
// WEBHOOK HEALTH CHECK
// --------------------------------------------------

app.get("/api/webhooks/bachs", (req, res) => {
  res.json({
    success: true,
    message: "JickBoost Bachs webhook endpoint is reachable"
  });
});

// --------------------------------------------------
// BACHS WEBHOOK
// IMPORTANT: RAW BODY MUST BE READ BEFORE JSON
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

      // Verify signature before trusting webhook data.
      const signatureValid = verifyBachsSignature(
        req.body,
        req.headers,
        webhookSecret
      );

      if (!signatureValid) {
        return res.status(400).json({
          success: false,
          message: "Invalid webhook signature"
        });
      }

      let event;

      try {
        event = JSON.parse(req.body.toString("utf8"));
      } catch (error) {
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

      // Only checkout.completed is used to credit deposits.
      // collection.succeeded is acknowledged but not credited.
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
        console.error("Bachs webhook: required payment data missing");

        return res.status(400).json({
          success: false,
          message: "Invalid payment information"
        });
      }

      const supabase = getSupabase();

      // Process payment atomically in Supabase.
      // The database function validates the pending deposit,
      // prevents duplicate credits, and updates the wallet.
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
        console.error("Deposit processing failed:", error.message);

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
// JSON MIDDLEWARE FOR NORMAL API ROUTES
// --------------------------------------------------

app.use(express.json());

// --------------------------------------------------
// CREATE WALLET DEPOSIT AND BACHS CHECKOUT
// --------------------------------------------------

app.post("/api/deposits/create", async (req, res) => {
  try {
    const apiKey = process.env.BACHS_API_KEY;

    if (!apiKey || !apiKey.startsWith("sk_live_")) {
      return res.status(500).json({
        success: false,
        message: "Bachs live payment configuration is missing"
      });
    }

    const authorization = req.headers.authorization || "";

    if (!authorization.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Please log in to continue"
      });
    }

    const accessToken = authorization.slice(7);

    const supabase = getSupabase();

    // Verify the customer's Supabase session.
    const { data: authData, error: authError } =
      await supabase.auth.getUser(accessToken);

    if (authError || !authData.user) {
      return res.status(401).json({
        success: false,
        message: "Your login session is invalid or expired"
      });
    }

    const user = authData.user;

    if (!user.email) {
      return res.status(400).json({
        success: false,
        message: "Your account needs a verified email address"
      });
    }

    const amount = Number(req.body.amount);

    if (
      !Number.isFinite(amount) ||
      amount < MIN_DEPOSIT ||
      Math.round(amount * 100) !== amount * 100
    ) {
      return res.status(400).json({
        success: false,
        message: "Minimum deposit is GHS 10.00"
      });
    }

    const formattedAmount = amount.toFixed(2);

    const reference =
      "JBDEP_" + crypto.randomUUID();

    const appUrl = (
      process.env.PUBLIC_APP_URL ||
      "https://jickboost.onrender.com"
    ).replace(/\/+$/, "");

    // Save a pending deposit before creating checkout.
    const { error: insertError } = await supabase
      .from("wallet_deposits")
      .insert({
        user_id: user.id,
        reference,
        amount: formattedAmount,
        currency: "GHS",
        status: "pending"
      });

    if (insertError) {
      console.error(
        "Could not create pending deposit:",
        insertError.message
      );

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
        "Bachs checkout creation failed:",
        bachsResponse.status,
        responseText
      );

      return res.status(502).json({
        success: false,
        message: "Could not start payment checkout"
      });
    }

    const checkout =
      bachsResult.data || bachsResult;

    const checkoutId =
      checkout.checkout_id || checkout.id;

    const checkoutUrl =
      checkout.checkout_url || checkout.url;

    if (!checkoutId || !checkoutUrl) {
      console.error("Bachs checkout response is incomplete");

      return res.status(502).json({
        success: false,
        message: "Payment provider returned an invalid checkout"
      });
    }

    // Save the checkout ID against the pending deposit.
    const { error: updateError } = await supabase
      .from("wallet_deposits")
      .update({
        checkout_id: checkoutId
      })
      .eq("reference", reference)
      .eq("user_id", user.id);

    if (updateError) {
      console.error(
        "Could not save checkout ID:",
        updateError.message
      );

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
});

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
    message: "JickBoost API is online"
  });
});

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
// SERVE WEBSITE FILES
// --------------------------------------------------

app.use(express.static(path.join(__dirname, "public")));

// Website fallback.
app.use((req, res, next) => {
  if (req.method !== "GET") {
    return next();
  }

  res.sendFile(
    path.join(__dirname, "public", "index.html"),
    error => {
      if (error) {
        next(error);
      }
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
});
