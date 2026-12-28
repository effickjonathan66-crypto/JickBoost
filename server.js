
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

// Supabase server connection.
function getSupabase() {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!url || !key) {
    throw new Error("Supabase server configuration is missing");
  }

  return createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  });
}



// Webhook health check.
app.get("/api/webhooks/bachs", (req, res) => {
  res.status(200).json({
    success: true,
    message: "JickBoost Bachs webhook endpoint is reachable"
  });
});

// Bachs webhook must be registered before express.json().
app.post(
  "/api/webhooks/bachs",
  express.raw({
    type: "application/json",
    limit: "1mb"
  }),
  async (req, res) => {
    try {
      const secret = process.env.BACHS_WEBHOOK_SECRET;

      if (!secret) {
        return res.status(500).json({
          success: false,
          message: "Webhook is not configured"
        });
      }

      if (!Buffer.isBuffer(req.body)) {
        return res.status(400).json({
   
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

  const valid = signatures.some(signature => {
    if (!/^[a-f0-9]{64}$/i.test(signature)) return false;

    const expectedBuffer = Buffer.from(expected, "hex");
    const receivedBuffer = Buffer.from(signature, "hex");

    return crypto.timingSafeEqual(
      expectedBuffer,
      receivedBuffer
    );
  });

  if (!valid) {
    console.error("Bachs signature: HMAC verification failed");
  }

  return valid;
}
      
          success: false,
          message: "Invalid request body"
        });
      }

      const valid = verifyBachsSignature(
        req.body,
        req.headers,
        secret
      );

      if (!valid) {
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

      
      // Only fully paid checkout sessions can credit wallets.
      if (event.type !== "checkout.completed") {
        return res.status(200).json({
          success: true,
          received: true,
          message: "Event received; no wallet credit required"
        });
      }

      const payment = event.data;

      if (
        payment.status !== "completed" ||
        payment.payment_status !== "paid" ||
        payment.mode !== "payment"
      ) {
        return res.status(200).json({
          success: true,
          received: true,
          message: "Checkout is not fully paid"
        });
      }

      const checkoutId = payment.checkout_id;
      const amount = Number(payment.amount);
      const currency = payment.currency;
      const paymentId = payment.charge?.id || null;
      const metadata = payment.metadata || {};

      if (
        !checkoutId ||
        !Number.isFinite(amount) ||
        amount <= 0 ||
        currency !== "GHS" ||
        !paymentId
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid checkout payment details"
        });
      }

      const supabase = getSupabase();

      const { data: deposit, error: lookupError } = await supabase
        .from("wallet_deposits")
        .select("*")
        .eq("checkout_id", checkoutId)
        .maybeSingle();

      if (lookupError) {
        console.error("Deposit lookup failed:", lookupError.message);
        return res.status(500).json({
          success: false,
          message: "Could not verify deposit"
        });
      }

      if (!deposit) {
        console.error("No matching deposit:", checkoutId);
        return res.status(500).json({
          success: false,
          message: "Pending deposit not found"
        });
      }

      if (
        metadata.deposit_reference !== deposit.reference ||
        metadata.user_id !== deposit.user_id
      ) {
        console.error("Deposit metadata mismatch");
        return res.status(200).json({
          success: true,
          received: true,
          message: "Checkout metadata did not match"
        });
      }

      // Use checkout amount, not the fee-inclusive charge amount.
      if (
        Math.round(Number(deposit.amount) * 100) !==
          Math.round(amount * 100) ||
        deposit.currency !== currency
      ) {
        console.error("Checkout amount or currency mismatch");
        return res.status(200).json({
          success: true,
          received: true,
          message: "Checkout did not match the pending deposit"
        });
      }

      const { data, error } = await supabase.rpc(
        "process_bachs_deposit",
        {
          p_event_id: event.id,
          p_event_type: event.type,
          p_payload: event,
          p_reference: deposit.reference,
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

// Create a Bachs checkout for an authenticated customer.
app.post("/api/deposits/create", async (req, res) => {
  try {
    const authorization = req.headers.authorization || "";
    const token = authorization.startsWith("Bearer ")
      ? authorization.slice(7)
      : "";

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Please log in to continue"
      });
    }

    const apiKey = process.env.BACHS_API_KEY;

    if (!apiKey) {
      return res.status(500).json({
        success: false,
        message: "Payment service is not configured"
      });
    }

    if (!apiKey.startsWith("sk_live_")) {
      return res.status(500).json({
        success: false,
        message: "Live payment key is required"
      });
    }

    const amount = Number(req.body.amount);

    if (
      !Number.isFinite(amount) ||
      amount < 10 ||
      Math.round(amount * 100) !== amount * 100
    ) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid amount of at least GH₵10.00 with no more than two decimal places"
      });
    }

    const supabase = getSupabase();

    // Verify the customer's Supabase access token.
    const { data: authData, error: authError } =
      await supabase.auth.getUser(token);

    if (authError || !authData.user) {
      return res.status(401).json({
        success: false,
        message: "Your session is invalid. Please log in again."
      });
    }

    const user = authData.user;

    if (!user.email) {
      return res.status(400).json({
        success: false,
        message: "A verified email address is required"
      });
    }

    // Generate the deposit reference on the server.
    const reference = "JBDEP_" + crypto.randomUUID();

    // Save the pending deposit before creating checkout.
    const { error: insertError } = await supabase
      .from("wallet_deposits")
      .insert({
        user_id: user.id,
        reference,
        amount: amount.toFixed(2),
        currency: "GHS",
        status: "pending"
      });

    if (insertError) {
      console.error("Deposit creation failed:", insertError.message);

      return res.status(500).json({
        success: false,
        message: "Could not create deposit record"
      });
    }

    const siteUrl = (
      process.env.FRONTEND_URL ||
      "https://jickboost.onrender.com"
    ).replace(/\/$/, "");

    const checkoutResponse = await fetch(
      "https://api.bachs.io/v1/checkout-sessions",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          pricing: {
            currency: "GHS",
            amount: amount.toFixed(2)
          },
          customer: {
            email: user.email
          },
          success_url: `${siteUrl}/dashboard.html?deposit=success`,
          cancel_url: `${siteUrl}/dashboard.html?deposit=cancelled`,
          metadata: {
            deposit_reference: reference,
            user_id: user.id
          }
        })
      }
    );

    const checkoutData = await checkoutResponse.json();

    if (!checkoutResponse.ok) {
      console.error("Bachs checkout error:", checkoutData);

      await supabase
        .from("wallet_deposits")
        .update({ status: "failed" })
        .eq("reference", reference);

      return res.status(502).json({
        success: false,
        message: "Bachs could not create the checkout session"
      });
    }

    const checkout = checkoutData.data || checkoutData;

    if (!checkout.checkout_id || !checkout.checkout_url) {
      console.error("Unexpected Bachs checkout response");

      return res.status(502).json({
        success: false,
        message: "Bachs returned an incomplete checkout session"
      });
    }

    // Save the checkout ID for webhook verification.
    const { error: updateError } = await supabase
      .from("wallet_deposits")
      .update({
        checkout_id: checkout.checkout_id
      })
      .eq("reference", reference)
      .eq("user_id", user.id);

    if (updateError) {
      console.error("Could not save checkout ID:", updateError.message);

      return res.status(500).json({
        success: false,
        message: "Could not save checkout details. Please contact support."
      });
    }

    return res.status(200).json({
      success: true,
      checkout_url: checkout.checkout_url,
      checkout_id: checkout.checkout_id,
      reference
    });

  } catch (error) {
    console.error("Deposit checkout error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to start payment"
    });
  }
});

// Static website files.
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
