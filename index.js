import express from "express";
import cors from "cors";
import { MongoClient, ObjectId } from "mongodb";
import "dotenv/config";
import { createRemoteJWKSet, jwtVerify } from "jose";
import Stripe from "stripe";

const app = express();
const port = process.env.PORT || 5000;
const CLIENT_URL = (process.env.CLIENT_URL || "http://localhost:3000").replace(
  /\/$/,
  "",
);
const stripe = process.env.STRIPE_SECRET_KEY
  ? new Stripe(process.env.STRIPE_SECRET_KEY)
  : null;
if (stripe) {
  const stripeMode = process.env.STRIPE_SECRET_KEY.startsWith("sk_live_")
    ? "LIVE"
    : process.env.STRIPE_SECRET_KEY.startsWith("sk_test_")
      ? "TEST"
      : "UNKNOWN";
  console.log(`Stripe mode: ${stripeMode}`);
} else {
  console.warn(
    "Stripe not configured (STRIPE_SECRET_KEY missing) — payments disabled",
  );
}

app.use(
  cors({ origin: [CLIENT_URL, "http://localhost:3000"], credentials: true }),
);

const client = new MongoClient(process.env.MONGODB_URL);
await client
  .connect()
  .catch((e) => console.error("Mongo connect failed", e.message));
const db = client.db(process.env.DB_NAME || "Rental_Platform_DB");
const equipmentCol = db.collection("equipment");
const bookingsCol = db.collection("bookings");
const paymentsCol = db.collection("payments");
const favoritesCol = db.collection("favorites");
const usersCol = db.collection("user");
const processedCol = db.collection("processedStripeEvents");
const messagesCol = db.collection("messages");
const eventInfo = db.collection("event-info"); // legacy (preserved)
const userJoinedEvent = db.collection("joined-user"); // legacy (preserved)

favoritesCol
  .createIndex({ userId: 1, equipmentId: 1 }, { unique: true })
  .catch(() => {});

paymentsCol
  .createIndex({ checkoutSessionId: 1 }, { unique: true, sparse: true })
  .catch(() => {});

processedCol.createIndex({ eventId: 1 }, { unique: true }).catch(() => {});
bookingsCol.createIndex({ equipmentId: 1, status: 1 }).catch(() => {});

// Stripe webhook MUST be registered before express.json() for raw-body signature check.
app.post(
  "/payments/webhook",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    if (!stripe || !process.env.STRIPE_WEBHOOK_SECRET)
      return res.status(503).json({ message: "Stripe webhook not configured" });
    let event;
    try {
      event = stripe.webhooks.constructEvent(
        req.body,
        req.headers["stripe-signature"],
        process.env.STRIPE_WEBHOOK_SECRET,
      );
    } catch (e) {
      console.warn("Webhook rejected: invalid Stripe signature");
      return res.status(400).json({ message: "Invalid signature" });
    }
    try {
      const dup = await processedCol.findOne({ eventId: event.id });
      if (dup) return res.json({ received: true, duplicate: true });
      const s = event.data.object;
      const bookingId = s.metadata?.bookingId;
      // Refund events identify the payment by PaymentIntent, not booking
      // metadata — they must not hit the booking lookup/early return below.
      const isRefundEvent = ["charge.refunded", "charge.refund.updated"].includes(event.type);
      if (!isRefundEvent && (!bookingId || !ObjectId.isValid(bookingId)))
        return res.json({ received: true });
      const booking =
        bookingId && ObjectId.isValid(bookingId)
          ? await bookingsCol.findOne({ _id: new ObjectId(bookingId) })
          : null;
      if (!isRefundEvent && !booking) return res.json({ received: true });
      if (
        event.type === "checkout.session.completed" &&
        s.payment_status === "paid"
      ) {
        // Never confirm on a mismatched amount — the server-computed booking
        // total (in cents) must equal what Stripe actually collected.
        if (
          s.amount_total != null &&
          s.amount_total !== Math.round(booking.totalAmount * 100)
        ) {
          console.error(
            `Webhook amount mismatch for booking ${booking._id}: ` +
              `expected ${Math.round(booking.totalAmount * 100)}, got ${s.amount_total}`,
          );
          return res.json({ received: true, amountMismatch: true });
        }
        const existing = await paymentsCol.findOne({ checkoutSessionId: s.id });
        if (!existing)
          await paymentsCol.insertOne({
            bookingId: booking._id,
            customerId: booking.customerId,
            customerEmail: booking.customerEmail,
            equipmentId: booking.equipmentId,
            equipmentName: booking.equipmentName,
            checkoutSessionId: s.id,
            paymentIntentId: s.payment_intent || null,
            amount: booking.totalAmount,
            currency: s.currency || "bdt",
            status: "paid",
            createdAt: new Date(),
          });
        // Status-fenced: only bookings still awaiting payment/approval may
        // transition. A delayed duplicate event must never resurrect a
        // rejected/cancelled (possibly refunded) booking back to paid.
        const fenced = await bookingsCol.updateOne(
          { _id: booking._id, status: { $in: ["pending_payment", "pending_approval"] } },
          {
            $set: {
              // Payment is verified, but the owner/admin still confirms the
              // rental request from their dashboard (see PATCH /bookings/:id/status).
              status: "pending_approval",
              paymentStatus: "paid",
              stripeCheckoutSessionId: s.id,
              paymentIntentId: s.payment_intent || null,
              // Preserve the first verified-payment time on duplicate events:
              // the owner-confirmation deadline is derived from paidAt.
              ...(booking.status === "pending_payment" ? { paidAt: new Date() } : {}),
              updatedAt: new Date(),
            },
          },
        );
        if (!fenced.matchedCount)
          console.warn(
            `Webhook for booking ${booking._id} ignored for status transition (current status: ${booking.status}) — possible delayed/duplicate event after reject/cancel/refund`,
          );
      } else if (
        [
          "checkout.session.expired",
          "checkout.session.async_payment_failed",
        ].includes(event.type)
      ) {
        await bookingsCol.updateOne(
          { _id: booking._id, status: "pending_payment" },
          {
            $set: {
              status: "expired",
              paymentStatus: "failed",
              updatedAt: new Date(),
            },
          },
        );
      } else if (
        ["charge.refunded", "charge.refund.updated"].includes(event.type)
      ) {
        // Financial source of truth for refunds: reconcile our payment +
        // booking paymentStatus from Stripe's refund status. Never downgrade
        // an already-succeeded refund on out-of-order delivery.
        const refundObj =
          event.type === "charge.refunded"
            ? s.refunds?.data?.find((r) => r.payment_intent) || s.refunds?.data?.[0]
            : s;
        const pi = refundObj?.payment_intent || s.payment_intent;
        const p = pi ? await paymentsCol.findOne({ paymentIntentId: pi }) : null;
        if (p && refundObj) {
          const mapped = mapRefundStatus(refundObj.status);
          if (!(p.refundStatus === "succeeded" && mapped !== "succeeded")) {
            const setP = {
              refundId: refundObj.id || p.refundId || "",
              refundStatus: mapped,
              updatedAt: new Date(),
            };
            if (mapped === "succeeded") {
              setP.status = "refunded";
              setP.refundedAt = p.refundedAt || new Date();
            }
            await paymentsCol.updateOne({ _id: p._id }, { $set: setP });
            await bookingsCol.updateOne(
              { _id: p.bookingId },
              {
                $set: {
                  paymentStatus:
                    mapped === "succeeded"
                      ? "refunded"
                      : mapped === "pending"
                        ? "refund_pending"
                        : "paid",
                  updatedAt: new Date(),
                },
              },
            );
          }
        }
      }
      // Mark processed only AFTER successful handling, so a failure above
      // still allows Stripe's retry to re-attempt the confirmation.
      await processedCol
        .insertOne({
          eventId: event.id,
          type: event.type,
          createdAt: new Date(),
        })
        .catch(() => {});
      res.json({ received: true });
    } catch (e) {
      console.error(e);
      res.status(500).json({ message: "Webhook processing failed" });
    }
  },
);
app.use(express.json({ limit: "12mb" }));

// ---------- helpers ----------

const DAY = 86400000;
const normDay = (d) => {
  const x = new Date(d);
  x.setUTCHours(0, 0, 0, 0);
  return x;
};

function rentalUnits(start, end, type) {
  const days = Math.max(1, Math.ceil((normDay(end) - normDay(start)) / DAY));
  const units =
    type === "Weekly"
      ? Math.ceil(days / 7)
      : type === "Monthly"
        ? Math.ceil(days / 30)
        : days;
  return { days, units };
}

function maxReserved(bookings, start, end) {
  const events = [];
  for (const b of bookings) {
    const s = Math.max(new Date(b.startDate).getTime(), start.getTime());
    const e = Math.min(new Date(b.endDate).getTime(), end.getTime());
    if (s < e) {
      events.push([s, b.quantity]);
      events.push([e, -b.quantity]);
    }
  }
  events.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let cur = 0,
    mx = 0;
  for (const [, d] of events) {
    cur += d;
    mx = Math.max(mx, cur);
  }
  return mx;
}

async function availableQty(equipment, start, end, excludeId, session = null) {
  const now = new Date();
  const overlapping = await bookingsCol
    .find(
      {
        equipmentId: equipment._id,
        status: {
          $in: ["confirmed", "active", "pending_payment", "pending_approval"],
        },
        startDate: { $lt: end },
        endDate: { $gt: start },
        ...(excludeId ? { _id: { $ne: new ObjectId(excludeId) } } : {}),
      },
      session ? { session } : undefined,
    )
    .toArray();
  const active = overlapping.filter(
    (b) =>
      b.status !== "pending_payment" ||
      !b.expiresAt ||
      new Date(b.expiresAt) > now,
  );
  return {
    available: equipment.availableQuantity - maxReserved(active, start, end),
    reserved: maxReserved(active, start, end),
  };
}

async function findUser(payload) {
  const id = payload.sub;
  const queries = [];
  if (id && ObjectId.isValid(id)) queries.push({ _id: new ObjectId(id) });
  if (id) queries.push({ _id: id });
  if (payload.email) queries.push({ email: payload.email });
  for (const q of queries) {
    const u = await usersCol.findOne(q);
    if (u) return u;
  }
  return null;
}

const ROLES = ["customer", "owner", "admin"];
const jwks = () => createRemoteJWKSet(new URL(`${CLIENT_URL}/api/auth/jwks`));

export async function verifyToken(req, res, next) {
  const token = req.headers.authorization;
  if (!token?.startsWith("Bearer "))
    return res.status(401).json({ message: "Unauthorized access" });
  try {
    const { payload } = await jwtVerify(token.split(" ")[1], jwks());
    const user = await findUser(payload);
    req.authUser = {
      id: user?._id?.toString() || payload.sub,
      email: user?.email || payload.email,
      name: user?.name || payload.name || "",
      image: user?.image || "",
      role: ROLES.includes(user?.role) ? user.role : "customer",
      phone: user?.phone || "",
      address: user?.address || "",
    };
    next();
  } catch (e) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}
const requireRole =
  (...roles) =>
  (req, res, next) =>
    roles.includes(req.authUser?.role)
      ? next()
      : res
          .status(403)
          .json({ message: "Forbidden: insufficient permissions" });
// Spec (Challenge 2) names the renter guard `verifyRenter`.
export const verifyRenter = requireRole("customer");
export const verifyCustomer = verifyRenter;
export const verifyOwner = requireRole("owner");
export const verifyAdmin = requireRole("admin");
const err = (res, code, m) => res.status(code).json({ message: m });
const validId = (id) => ObjectId.isValid(id);

// ---------- users ----------
app.get("/users/me", verifyToken, (req, res) => res.json(req.authUser));

app.patch("/users/me", verifyToken, async (req, res) => {
  const { name, image, phone, address } = req.body;
  const set = {};
  if (name) set.name = name;
  if (image !== undefined) set.image = image;
  if (phone !== undefined) set.phone = phone;
  if (address !== undefined) set.address = address;
  const u = await usersCol.findOneAndUpdate(
    { email: req.authUser.email },
    { $set: set },
    { returnDocument: "after" },
  );
  res.json(u || req.authUser);
});

app.post("/users/sync-role", verifyToken, async (req, res) => {
  const role = req.body.role;
  if (!["customer", "owner"].includes(role))
    return err(res, 400, "Role must be customer or owner");
  if (req.authUser.role === "admin") return res.json(req.authUser);
  await usersCol.updateOne({ email: req.authUser.email }, { $set: { role } });
  res.json({ ...req.authUser, role });
});

app.get("/users", verifyToken, verifyAdmin, async (req, res) => {
  const users = await usersCol
    .find({}, { projection: { hashedPassword: 0, password: 0 } })
    .sort({ createdAt: -1 })
    .toArray();
  res.json(
    users.map((u) => ({
      ...u,
      role: ROLES.includes(u.role) ? u.role : "customer",
    })),
  );
});

app.patch("/users/:id/role", verifyToken, verifyAdmin, async (req, res) => {
  if (!validId(req.params.id) || !ROLES.includes(req.body.role))
    return err(res, 400, "Invalid id or role");
  if (req.params.id === req.authUser.id && req.body.role !== "admin")
    return err(res, 400, "You cannot demote yourself");
  const r = await usersCol.updateOne(
    { _id: new ObjectId(req.params.id) },
    { $set: { role: req.body.role } },
  );
  r.matchedCount
    ? res.json({ success: true })
    : err(res, 404, "User not found");
});

// ---------- image upload (ImageBB, key stays on server) ----------
app.post("/uploads/image", verifyToken, requireRole("owner", "admin"), async (req, res) => {
  const { imageBase64, name } = req.body;
  if (!imageBase64) return err(res, 400, "imageBase64 required");
  if (!process.env.IMGBB_API_KEY)
    return err(
      res,
      503,
      "Image upload not configured (set IMGBB_API_KEY on server); paste an image URL instead",
    );
  try {
    const fd = new FormData();
    fd.append("image", imageBase64.replace(/^data:image\/\w+;base64,/, ""));
    if (name) fd.append("name", name);
    const r = await fetch(
      `https://api.imgbb.com/1/upload?key=${process.env.IMGBB_API_KEY}`,
      { method: "POST", body: fd },
    );
    const j = await r.json();
    if (!j.success) return err(res, 502, "Image upload failed");
    res.json({ url: j.data.url, displayUrl: j.data.display_url });
  } catch {
    err(res, 502, "Image upload failed");
  }
});

// ---------- equipment ----------
const CATEGORIES = [
  "Construction Equipment",
  "Photography Equipment",
  "Vehicles & Transportation",
  "Agriculture Equipment",
  "Electronics",
  "Event Equipment",
];

const RENTAL_TYPES = ["Daily", "Weekly", "Monthly"];

function sanitizeEquipment(body, base = {}) {
  const out = { ...base };
  const str = [
    "name",
    "description",
    "category",
    "location",
    "rentalType",
    "condition",
    "brand",
    "model",
    "image",
    "terms",
  ];
  for (const k of str)
    if (body[k] !== undefined) out[k] = String(body[k]).trim();
  if (body.rentalPrice !== undefined)
    out.rentalPrice = Number(body.rentalPrice);
  if (body.availableQuantity !== undefined)
    out.availableQuantity = Math.max(0, parseInt(body.availableQuantity) || 0);
  return out;
}

function validateEquipment(e, partial = false) {
  if (!partial || e.name !== undefined)
    if (!e.name) return "Equipment name is required";
  if (!partial || e.rentalPrice !== undefined)
    if (!(e.rentalPrice > 0)) return "Valid rental price is required";
  if (e.category && !CATEGORIES.includes(e.category)) return "Invalid category";
  if (e.rentalType && !RENTAL_TYPES.includes(e.rentalType))
    return "Invalid rental type";
  return null;
}

const escapeRegExp = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

app.get("/equipment", async (req, res) => {
  const {
    search = "",
    location = "",
    category,
    rentalType,
    availability,
    minPrice,
    maxPrice,
    sort = "recent",
    page = 1,
    limit = 9,
    skip = 0,
  } = req.query;
  const q = { approvalStatus: "approved" };
  const or = [];
  if (search) {
    const rx = escapeRegExp(search);
    or.push(
      { name: { $regex: rx, $options: "i" } },
      { location: { $regex: rx, $options: "i" } },
      { category: { $regex: rx, $options: "i" } },
    );
  }
  if (location)
    or.push({ location: { $regex: escapeRegExp(location), $options: "i" } });
  if (or.length) q.$and = [{ $or: or }];
  if (category) q.category = category;
  if (rentalType) q.rentalType = rentalType;
  if (availability === "available") q.availableQuantity = { $gt: 0 };
  if (availability === "soldout") q.availableQuantity = { $lte: 0 };
  if (minPrice || maxPrice)
    q.rentalPrice = {
      ...(minPrice ? { $gte: Number(minPrice) } : {}),
      ...(maxPrice ? { $lte: Number(maxPrice) } : {}),
    };
  const sortObj =
    sort === "price-asc"
      ? { rentalPrice: 1 }
      : sort === "price-desc"
        ? { rentalPrice: -1 }
        : { createdAt: -1 };
  const lim = Math.min(50, Number(limit) || 9),
    pg = Math.max(1, Number(page) || 1),
    sk = Math.max(0, Number(skip) || 0);
  const [items, total] = await Promise.all([
    equipmentCol
      .find(q)
      .sort(sortObj)
      .skip(sk + (pg - 1) * lim)
      .limit(lim)
      .toArray(),
    equipmentCol.countDocuments(q),
  ]);
  res.json({
    items,
    total,
    page: pg,
    totalPages: Math.max(1, Math.ceil(total / lim)),
  });
});

app.get("/equipment/featured", async (req, res) =>
  res.json(
    await equipmentCol
      .find({ approvalStatus: "approved" })
      .sort({ createdAt: -1 })
      .limit(6)
      .toArray(),
  ),
);

app.get("/equipment/recent", async (req, res) =>
  res.json(
    await equipmentCol
      .find({ approvalStatus: "approved" })
      .sort({ createdAt: -1 })
      .skip(Math.max(0, Number(req.query.skip) || 0))
      .limit(Math.min(50, Number(req.query.limit) || 6))
      .toArray(),
  ),
);

app.get("/equipment/pending", verifyToken, verifyAdmin, async (req, res) =>
  res.json(
    await equipmentCol
      .find({ approvalStatus: "pending" })
      .sort({ createdAt: -1 })
      .toArray(),
  ),
);

app.get("/equipment/all", verifyToken, verifyAdmin, async (req, res) =>
  res.json(await equipmentCol.find({}).sort({ createdAt: -1 }).toArray()),
);

app.get("/equipment/mine", verifyToken, verifyOwner, async (req, res) =>
  res.json(
    await equipmentCol
      .find({ ownerId: req.authUser.id })
      .sort({ createdAt: -1 })
      .toArray(),
  ),
);

app.get("/equipment/:id", async (req, res) => {
  if (!validId(req.params.id)) return err(res, 404, "Equipment not found");
  const item = await equipmentCol.findOne({ _id: new ObjectId(req.params.id) });
  if (!item) return err(res, 404, "Equipment not found");
  if (item.approvalStatus !== "approved") {
    const auth = req.headers.authorization?.startsWith("Bearer ");
    if (!auth) return err(res, 403, "Equipment is not publicly available");
    try {
      const { payload } = await jwtVerify(
        req.headers.authorization.split(" ")[1],
        jwks(),
      );
      const u = await findUser(payload);
      const role = ROLES.includes(u?.role) ? u.role : "customer";
      if (
        !(
          role === "admin" ||
          item.ownerId === (u?._id?.toString() || payload.sub)
        )
      )
        return err(res, 403, "Equipment is not publicly available");
    } catch {
      return err(res, 403, "Equipment is not publicly available");
    }
  }
  const owner = await usersCol
    .findOne(
      {
        $or: [
          { _id: item.ownerId },
          {
            _id: validId(item.ownerId)
              ? new ObjectId(item.ownerId)
              : item.ownerId,
          },
          { email: item.ownerEmail },
        ],
      },
      { projection: { name: 1, email: 1, image: 1 } },
    )
    .catch(() => null);
  res.json({ ...item, owner });
});

const IMPORTANT = [
  "name",
  "category",
  "rentalPrice",
  "rentalType",
  "availableQuantity",
];

app.post("/equipment", verifyToken, verifyOwner, async (req, res) => {
  const data = sanitizeEquipment(req.body);
  const v = validateEquipment(data);
  if (v) return err(res, 400, v);
  const doc = {
    ...data,
    ownerId: req.authUser.id,
    ownerEmail: req.authUser.email,
    ownerName: req.authUser.name,
    approvalStatus: "pending",
    createdAt: new Date(),
    updatedAt: new Date(),
  };
  const r = await equipmentCol.insertOne(doc);
  res.status(201).json({ ...doc, _id: r.insertedId });
});

async function updateEquipment(req, res) {
  if (!validId(req.params.id)) return err(res, 404, "Equipment not found");
  const existing = await equipmentCol.findOne({
    _id: new ObjectId(req.params.id),
  });
  if (!existing) return err(res, 404, "Equipment not found");
  const isAdmin = req.authUser.role === "admin";
  if (!isAdmin && existing.ownerId !== req.authUser.id)
    return err(res, 403, "You can only update your own equipment");
  const data = sanitizeEquipment(req.body);
  delete data.approvalStatus;
  delete data.ownerId;
  const v = validateEquipment(data, true);
  if (v) return err(res, 400, v);
  if (
    !isAdmin &&
    existing.approvalStatus === "approved" &&
    IMPORTANT.some(
      (k) => data[k] !== undefined && String(data[k]) !== String(existing[k]),
    )
  )
    data.approvalStatus = "pending";
  data.updatedAt = new Date();
  await equipmentCol.updateOne({ _id: existing._id }, { $set: data });
  res.json({ success: true, ...data });
}

app.patch(
  "/equipment/:id",
  verifyToken,
  requireRole("owner", "admin"),
  updateEquipment,
);

app.delete(
  "/equipment/:id",
  verifyToken,
  requireRole("owner", "admin"),
  async (req, res) => {
    if (!validId(req.params.id)) return err(res, 404, "Equipment not found");
    const existing = await equipmentCol.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!existing) return err(res, 404, "Equipment not found");
    if (req.authUser.role !== "admin" && existing.ownerId !== req.authUser.id)
      return err(res, 403, "Forbidden");
    const liveBookings = await bookingsCol.countDocuments({
      equipmentId: existing._id,
      status: { $in: ["pending_payment", "pending_approval", "confirmed", "active"] },
    });
    if (liveBookings > 0)
      return err(res, 409, "Equipment has upcoming or active bookings and cannot be deleted");
    await equipmentCol.deleteOne({ _id: existing._id });
    res.json({ success: true });
  },
);

const approveHandler = (status) => async (req, res) => {
  if (!validId(req.params.id)) return err(res, 404, "Equipment not found");
  const r = await equipmentCol.updateOne(
    { _id: new ObjectId(req.params.id) },
    { $set: { approvalStatus: status, updatedAt: new Date() } },
  );
  r.matchedCount
    ? res.json({ success: true, approvalStatus: status })
    : err(res, 404, "Equipment not found");
};

app.patch(
  "/equipment/:id/approve",
  verifyToken,
  verifyAdmin,
  approveHandler("approved"),
);

app.patch(
  "/equipment/:id/reject",
  verifyToken,
  verifyAdmin,
  approveHandler("rejected"),
);

// ---------- favorites ----------
app.get("/favorites", verifyToken, verifyRenter, async (req, res) => {
  const favs = await favoritesCol.find({ userId: req.authUser.id }).toArray();
  const items = await Promise.all(
    favs.map(async (f) => ({
      ...f,
      equipment: await equipmentCol.findOne({ _id: f.equipmentId }),
    })),
  );
  res.json(items.filter((i) => i.equipment));
});

app.post("/favorites", verifyToken, verifyRenter, async (req, res) => {
  const { equipmentId } = req.body;
  if (!validId(equipmentId)) return err(res, 400, "Invalid equipment id");
  const eq = await equipmentCol.findOne({
    _id: new ObjectId(equipmentId),
    approvalStatus: "approved",
  });
  if (!eq) return err(res, 404, "Approved equipment not found");
  try {
    const r = await favoritesCol.insertOne({
      userId: req.authUser.id,
      userEmail: req.authUser.email,
      equipmentId: eq._id,
      createdAt: new Date(),
    });
    res.status(201).json({ _id: r.insertedId });
  } catch {
    err(res, 409, "Already in favorites");
  }
});

app.delete(
  "/favorites/:equipmentId",
  verifyToken,
  verifyRenter,
  async (req, res) => {
    if (!validId(req.params.equipmentId)) return err(res, 400, "Invalid id");
    const r = await favoritesCol.deleteOne({
      userId: req.authUser.id,
      equipmentId: new ObjectId(req.params.equipmentId),
    });
    r.deletedCount
      ? res.json({ success: true })
      : err(res, 404, "Favorite not found");
  },
);

// ---------- bookings + payments ----------
app.get("/equipment/:id/availability", async (req, res) => {
  const { startDate, endDate } = req.query;
  if (!validId(req.params.id) || !startDate || !endDate)
    return err(res, 400, "Invalid availability query");
  const eq = await equipmentCol.findOne({ _id: new ObjectId(req.params.id) });
  if (!eq) return err(res, 404, "Equipment not found");
  // Public endpoint: only expire unpaid holds here — never trigger Stripe refund calls unauthenticated.
  await expireStale(false);
  const { available } = await availableQty(
    eq,
    normDay(startDate),
    normDay(endDate),
  );
  res.json({
    availableQuantity: Math.max(0, available),
    totalQuantity: eq.availableQuantity,
  });
});

async function expireStale(includeRefunds = true) {
  const now = new Date();
  await bookingsCol
    .updateMany(
      { status: "pending_payment", expiresAt: { $lt: now } },
      { $set: { status: "expired", updatedAt: now } },
    )
    .catch(() => {});
  if (!includeRefunds) return;
  // Reconcile bookings whose refund is still pending (e.g. the refund webhook
  // was missed): ask Stripe for the refund's real status and settle accordingly.
  try {
    const refundPending = await bookingsCol
      .find({ paymentStatus: "refund_pending" })
      .limit(20)
      .toArray();
    for (const b of refundPending) {
      const p = await paymentsCol.findOne({ bookingId: b._id });
      if (!p?.refundId || !stripe) continue;
      try {
        const refund = await stripe.refunds.retrieve(p.refundId);
        const mapped = await persistRefund(p, refund, p.refundReason || "");
        await bookingsCol.updateOne(
          { _id: b._id },
          {
            $set: {
              paymentStatus: mapped === "succeeded" ? "refunded" : mapped === "pending" ? "refund_pending" : "paid",
              updatedAt: new Date(),
            },
          },
        );
        if (mapped === "succeeded") console.log(`Refund reconciled (succeeded) for booking ${b._id}`);
      } catch (e) {
        console.error(`Refund reconciliation failed for booking ${b._id}: ${e.message}`);
      }
    }
  } catch {
    /* reconciliation is best-effort */
  }
  // Owner-no-response timeout: paid bookings still awaiting owner approval at
  // min(paidAt + 24h, rental start) are auto-cancelled WITH a Stripe refund.
  // Failures leave the booking untouched (retryable on the next sweep).
  let overdue = [];
  try {
    overdue = await bookingsCol.find({ status: "pending_approval" }).toArray();
  } catch {
    return;
  }
  for (const b of overdue) {
    const paidAt = b.paidAt ? new Date(b.paidAt) : new Date(b.createdAt);
    const startMs = new Date(b.startDate).getTime();
    const deadline = Math.min(paidAt.getTime() + 24 * 3600 * 1000, startMs);
    if (!Number.isFinite(deadline) || now.getTime() < deadline) continue;
    const claim = await claimBookingTransition(b).catch(() => null);
    if (!claim) continue;
    try {
      await refundAndTransition(b, "cancelled", "owner_timeout", claim);
      console.log(`Owner-timeout auto-cancel + refund for booking ${b._id}`);
    } catch (e) {
      await releaseClaim(b._id, claim);
      console.error(
        `Owner-timeout refund failed for booking ${b._id} (will retry next sweep): ${e.message}`,
      );
    }
  }
}

app.post("/bookings", verifyToken, verifyRenter, async (req, res) => {
  const {
    equipmentId,
    startDate,
    endDate,
    quantity,
    contactNumber,
    deliveryAddress,
    notes,
  } = req.body;
  if (!validId(equipmentId)) return err(res, 400, "Invalid equipment id");
  if (!startDate || !endDate || !contactNumber || !deliveryAddress)
    return err(res, 400, "All required fields must be provided");
  const start = normDay(startDate),
    end = normDay(endDate),
    qty = parseInt(quantity);
  if (isNaN(qty) || qty < 1)
    return err(res, 400, "Quantity must be a positive number");
  if (start < normDay(new Date()))
    return err(res, 400, "Start date cannot be in the past");
  if (end <= start) return err(res, 400, "End date must be after start date");
  const eq = await equipmentCol.findOne({ _id: new ObjectId(equipmentId) });
  if (!eq || eq.approvalStatus !== "approved")
    return err(res, 400, "Equipment is not available for booking");
  await expireStale();
  const { available } = await availableQty(eq, start, end);
  if (qty > available)
    return err(
      res,
      409,
      `Only ${Math.max(0, available)} unit(s) available for the selected dates`,
    );
  const { days, units } = rentalUnits(start, end, eq.rentalType);
  const totalAmount = Math.round(eq.rentalPrice * units * qty * 100) / 100;
  const doc = {
    equipmentId: eq._id,
    equipmentName: eq.name,
    ownerId: eq.ownerId,
    ownerEmail: eq.ownerEmail,
    customerId: req.authUser.id,
    customerEmail: req.authUser.email,
    customerName: req.authUser.name,
    startDate: start,
    endDate: end,
    rentalDays: days,
    rentalUnits: units,
    rentalType: eq.rentalType,
    rentalPrice: eq.rentalPrice,
    quantity: qty,
    contactNumber,
    deliveryAddress,
    notes: notes || "",
    totalAmount,
    paymentStatus: "unpaid",
    status: "pending_payment",
    expiresAt: new Date(Date.now() + 30 * 60 * 1000),
    createdAt: new Date(),
    updatedAt: new Date(),
  };
  // Atomic-ish reservation: prefer transaction (Atlas/replica set); fall back to re-validation after insert.
  let insertedId,
    usedTx = false;
  try {
    const session = client.startSession();
    await session.withTransaction(async () => {
      const fresh = await equipmentCol.findOne({ _id: eq._id }, { session });
      const { available: av2 } = await availableQty(fresh, start, end, null, session);
      if (qty > av2) throw new Error("INSUFFICIENT");
      const r = await bookingsCol.insertOne(doc, { session });
      insertedId = r.insertedId;
    });
    await session.endSession();
    usedTx = true;
  } catch (e) {
    if (e.message === "INSUFFICIENT")
      return err(res, 409, "Insufficient inventory for the selected dates");
    // Standalone MongoDB: insert then re-check; roll back if overbooked.
    const r = await bookingsCol.insertOne(doc);
    insertedId = r.insertedId;
    const { available: av3 } = await availableQty(
      eq,
      start,
      end,
      insertedId.toString(),
    );
    const ownIncluded = await availableQty(eq, start, end);
    if (ownIncluded.available < 0) {
      await bookingsCol.deleteOne({ _id: insertedId });
      return err(res, 409, "Insufficient inventory (concurrent booking)");
    }
    void av3;
  }
  if (!stripe) {
    await bookingsCol.deleteOne({ _id: insertedId });
    return err(res, 503, "Stripe is not configured on the server");
  }
  try {
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      success_url: `${CLIENT_URL}/payment-success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${CLIENT_URL}/payment-cancelled?bookingId=${insertedId}`,
      line_items: [
        {
          price_data: {
            // BDT: Stripe's smallest-unit exponent for BDT is 2, so the
            // unit_amount = totalAmount * 100 conversion below stays correct.
            currency: "bdt",
            product_data: { name: `${eq.name} (${qty} × ${eq.rentalType})` },
            unit_amount: Math.round(totalAmount * 100),
          },
          quantity: 1,
        },
      ],
      metadata: {
        bookingId: insertedId.toString(),
        customerId: req.authUser.id,
      },
      expires_at: Math.floor(Date.now() / 1000) + 30 * 60,
    });
    await bookingsCol.updateOne(
      { _id: insertedId },
      { $set: { stripeCheckoutSessionId: session.id } },
    );
    res.status(201).json({
      bookingId: insertedId,
      url: session.url,
      totalAmount,
      rentalDays: days,
      rentalUnits: units,
      reservationStrategy: usedTx ? "transaction" : "revalidate-after-insert",
    });
  } catch (e) {
    await bookingsCol.deleteOne({ _id: insertedId });
    console.error(e);
    err(res, 502, "Could not create Stripe Checkout session");
  }
});

app.get("/bookings/my", verifyToken, verifyRenter, async (req, res) => {
  await expireStale();
  res.json(
    await bookingsCol
      .find({ customerId: req.authUser.id })
      .sort({ createdAt: -1 })
      .toArray(),
  );
});

app.get("/bookings/owner", verifyToken, verifyOwner, async (req, res) => {
  await expireStale();
  res.json(
    await bookingsCol
      .find({ ownerId: req.authUser.id })
      .sort({ createdAt: -1 })
      .toArray(),
  );
});

app.get("/bookings/admin", verifyToken, verifyAdmin, async (req, res) => {
  await expireStale();
  res.json(await bookingsCol.find({}).sort({ createdAt: -1 }).toArray());
});

app.get("/bookings/:id", verifyToken, async (req, res) => {
  if (!validId(req.params.id)) return err(res, 404, "Booking not found");
  const b = await bookingsCol.findOne({ _id: new ObjectId(req.params.id) });
  if (!b) return err(res, 404, "Booking not found");
  const allowed =
    req.authUser.role === "admin" ||
    b.customerId === req.authUser.id ||
    b.ownerId === req.authUser.id;
  if (!allowed) return err(res, 403, "Forbidden");
  res.json(b);
});

// ---------- refunds & transition locking ----------
// A booking claim (transitioningAt) serializes confirm vs reject/cancel vs
// the owner-timeout sweep, so a refund can never race a confirmation.
async function claimBookingTransition(b) {
  const ts = new Date();
  const staleBefore = new Date(Date.now() - 300000);
  const r = await bookingsCol.updateOne(
    {
      _id: b._id,
      status: b.status,
      $or: [
        { transitioningAt: { $exists: false } },
        { transitioningAt: { $lt: staleBefore } },
      ],
    },
    { $set: { transitioningAt: ts, updatedAt: ts } },
  );
  return r.matchedCount ? ts : null;
}

async function releaseClaim(id, ts) {
  await bookingsCol
    .updateOne({ _id: id, transitioningAt: ts }, { $unset: { transitioningAt: "" } })
    .catch(() => {});
}

function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

function mapRefundStatus(stripeStatus) {
  return stripeStatus === "succeeded"
    ? "succeeded"
    : stripeStatus === "pending"
      ? "pending"
      : "failed";
}

async function persistRefund(payment, refund, reason, attempts) {
  const status = mapRefundStatus(refund.status);
  const set = {
    refundId: refund.id || payment.refundId || "",
    refundStatus: status,
    refundReason: reason || payment.refundReason || "",
    updatedAt: new Date(),
  };
  if (attempts != null) set.refundAttempts = attempts;
  if (status === "succeeded") {
    set.status = "refunded";
    set.refundedAt = payment.refundedAt || new Date();
  }
  await paymentsCol.updateOne({ _id: payment._id }, { $set: set });
  return status;
}

// Issues (or reconciles) the full Stripe refund for a booking's verified
// payment. Returns { outcome: "succeeded" | "pending", payment }.
// Throws httpError(502) when Stripe rejects/fails — callers must then leave
// the booking status unchanged so the operation can be retried.
async function refundBookingPayment(booking, reason) {
  if (!stripe) throw httpError(503, "Stripe is not configured on the server");
  const p = await paymentsCol.findOne({ bookingId: booking._id });
  if (!p || !p.paymentIntentId)
    throw httpError(400, "No verified Stripe payment found for this booking to refund");
  if (p.refundStatus === "succeeded" || p.status === "refunded")
    return { outcome: "succeeded", payment: p, already: true };

  // A refund is already in flight: reconcile its real status instead of
  // issuing a second one.
  if (p.refundId && p.refundStatus === "pending") {
    try {
      const existing = await stripe.refunds.retrieve(p.refundId);
      const status = await persistRefund(p, existing, reason);
      return { outcome: status === "succeeded" ? "succeeded" : "pending", payment: p };
    } catch {
      return { outcome: "pending", payment: p };
    }
  }

  const attempts = (p.refundAttempts || 0) + 1;
  let refund;
  try {
    refund = await stripe.refunds.create(
      {
        payment_intent: p.paymentIntentId,
        metadata: { bookingId: String(booking._id), reason: reason || "" },
      },
      { idempotencyKey: `refund_${booking._id}_${attempts}` },
    );
  } catch (e) {
    await paymentsCol
      .updateOne(
        { _id: p._id },
        {
          $set: {
            refundStatus: "failed",
            refundAttempts: attempts,
            refundReason: reason || "",
            updatedAt: new Date(),
          },
        },
      )
      .catch(() => {});
    throw httpError(502, `Stripe refund failed: ${e.message}`);
  }
  const status = await persistRefund(p, refund, reason, attempts);
  if (status === "failed")
    throw httpError(502, "Stripe refund failed — please retry");
  return { outcome: status, payment: p };
}

// Refund FIRST (verified by Stripe), then transition — both under the claim
// lock, with a status-fenced update as the final guard.
async function refundAndTransition(booking, to, reason, claimTs) {
  const outcome = await refundBookingPayment(booking, reason);
  const paymentStatus =
    outcome.outcome === "succeeded"
      ? "refunded"
      : outcome.outcome === "pending"
        ? "refund_pending"
        : booking.paymentStatus;
  const r = await bookingsCol.updateOne(
    { _id: booking._id, status: booking.status, transitioningAt: claimTs },
    {
      $set: { status: to, paymentStatus, updatedAt: new Date() },
      $unset: { transitioningAt: "" },
    },
  );
  if (!r.matchedCount) throw httpError(409, "Booking was already updated by another request");
  return outcome;
}

const TRANSITIONS = {
  confirmed: ["active", "cancelled", "completed"],
  active: ["completed", "cancelled"],
  pending_payment: ["cancelled", "rejected"],
  pending_approval: ["confirmed", "rejected", "cancelled"],
  completed: [],
  cancelled: [],
  rejected: [],
  expired: [],
};

app.patch("/bookings/:id/status", verifyToken, async (req, res) => {
  if (!validId(req.params.id)) return err(res, 404, "Booking not found");
  // Run the lazy sweep first so an overdue pending_approval booking is
  // auto-cancelled/refunded before any manual action is evaluated.
  await expireStale().catch(() => {});
  let b = await bookingsCol.findOne({ _id: new ObjectId(req.params.id) });
  if (!b) return err(res, 404, "Booking not found");
  const to = req.body.status;
  const isCustomer = b.customerId === req.authUser.id,
    isOwner = b.ownerId === req.authUser.id,
    isAdmin = req.authUser.role === "admin";
  if (!(isCustomer || isOwner || isAdmin)) return err(res, 403, "Forbidden");
  if (isCustomer && !isAdmin && to !== "cancelled")
    return err(res, 403, "Customers can only cancel bookings");
  if (
    isOwner &&
    !isAdmin &&
    !["active", "completed", "confirmed", "rejected"].includes(to)
  )
    return err(
      res,
      403,
      "Owners can only confirm/reject/start/complete their rentals",
    );
  if (to === "confirmed" && !(isOwner || isAdmin))
    return err(
      res,
      403,
      "Only the equipment owner or an admin can confirm a booking",
    );
  if (to === "rejected" && !(isOwner || isAdmin))
    return err(
      res,
      403,
      "Only the equipment owner or an admin can reject a booking",
    );
  // Customers may cancel only before confirmation (pending_payment or
  // paid-but-awaiting-approval, the latter via automatic Stripe refund).
  if (
    isCustomer &&
    !isAdmin &&
    to === "cancelled" &&
    !["pending_payment", "pending_approval"].includes(b.status)
  )
    return err(
      res,
      403,
      "A confirmed booking cannot be cancelled online — please contact the owner or support",
    );
  if (!TRANSITIONS[b.status]?.includes(to))
    return err(res, 400, `Cannot move ${b.status} -> ${to}`);

  const claim = await claimBookingTransition(b);
  if (!claim)
    return err(res, 409, "This booking is already being updated — please retry");

  try {
    // ---- Confirm: verified payment + availability recheck, then (when the
    // deployment supports transactions) an atomic recheck-and-update.
    if (to === "confirmed") {
      const paidRecord = await paymentsCol.findOne({
        bookingId: b._id,
        status: "paid",
      });
      if (!paidRecord) throw httpError(400, "Cannot confirm an unpaid booking");
      if (paidRecord.refundStatus === "pending" || paidRecord.refundStatus === "succeeded")
        throw httpError(400, "Cannot confirm a booking whose payment is being refunded");
      const eq = await equipmentCol.findOne({ _id: b.equipmentId });
      if (!eq) throw httpError(409, "Equipment no longer exists");
      const start = normDay(b.startDate);
      const end = normDay(b.endDate);
      const conflict = () =>
        httpError(409, "Not enough equipment available for these dates — another booking has reserved the stock");
      let done = false;
      const session = client.startSession();
      try {
        await session.withTransaction(async () => {
          const freshEq = await equipmentCol.findOne({ _id: eq._id }, { session });
          const { available } = await availableQty(freshEq, start, end, String(b._id), session);
          if (b.quantity > available) throw conflict();
          const upd = await bookingsCol.updateOne(
            { _id: b._id, status: "pending_approval", transitioningAt: claim },
            {
              $set: { status: "confirmed", paymentStatus: "paid", confirmedAt: new Date(), updatedAt: new Date() },
              $unset: { transitioningAt: "" },
            },
            { session },
          );
          if (!upd.matchedCount) throw conflict();
        });
        done = true;
      } catch (e) {
        if (e.status === 409) throw e;
        // Standalone MongoDB (no transaction support): fall through to the
        // sequential recheck + status-fenced update below.
        console.warn(`Confirm transaction unavailable (${e.message}) — falling back to sequential check`);
      } finally {
        await session.endSession().catch(() => {});
      }
      if (!done) {
        const { available } = await availableQty(eq, start, end, String(b._id));
        if (b.quantity > available) throw conflict();
        const upd = await bookingsCol.updateOne(
          { _id: b._id, status: b.status, transitioningAt: claim },
          {
            $set: { status: "confirmed", paymentStatus: "paid", confirmedAt: new Date(), updatedAt: new Date() },
            $unset: { transitioningAt: "" },
          },
        );
        if (!upd.matchedCount) throw conflict();
      }
      return res.json({ success: true, status: to, refundStatus: null });
    }

    // ---- Reject / Cancel: refund FIRST when a verified payment exists;
    // a Stripe failure throws and leaves the booking untouched (retryable).
    if (to === "rejected" || to === "cancelled") {
      const paidRecord = await paymentsCol.findOne({ bookingId: b._id, status: "paid" });
      let refundStatus = null;
      if (paidRecord) {
        const reason =
          to === "rejected" ? "booking_rejected" : isCustomer && !isAdmin ? "customer_cancelled" : "booking_cancelled";
        const outcome = await refundAndTransition(b, to, reason, claim);
        refundStatus = outcome.outcome;
      } else {
        const upd = await bookingsCol.updateOne(
          { _id: b._id, status: b.status, transitioningAt: claim },
          {
            $set: { status: to, paymentStatus: "failed", updatedAt: new Date() },
            $unset: { transitioningAt: "" },
          },
        );
        if (!upd.matchedCount) throw httpError(409, "Booking was already updated by another request");
        refundStatus = "failed";
      }
      return res.json({ success: true, status: to, refundStatus });
    }

    // ---- Start / Complete: simple status-fenced transition.
    const upd = await bookingsCol.updateOne(
      { _id: b._id, status: b.status, transitioningAt: claim },
      { $set: { status: to, updatedAt: new Date() }, $unset: { transitioningAt: "" } },
    );
    if (!upd.matchedCount) throw httpError(409, "Booking was already updated by another request");
    return res.json({ success: true, status: to, refundStatus: null });
  } catch (e) {
    await releaseClaim(b._id, claim);
    if (e.status) return err(res, e.status, e.message);
    throw e;
  }
});

app.get("/payments", verifyToken, verifyRenter, async (req, res) =>
  res.json(
    await paymentsCol
      .find({ customerId: req.authUser.id })
      .sort({ createdAt: -1 })
      .toArray(),
  ),
);

app.get("/payments/admin", verifyToken, verifyAdmin, async (req, res) =>
  res.json(await paymentsCol.find({}).sort({ createdAt: -1 }).toArray()),
);

app.get("/payments/booking/:bookingId", verifyToken, async (req, res) => {
  if (!validId(req.params.bookingId)) return err(res, 404, "Not found");
  const b = await bookingsCol.findOne({
    _id: new ObjectId(req.params.bookingId),
  });
  if (
    !b ||
    !(
      req.authUser.role === "admin" ||
      b.customerId === req.authUser.id ||
      b.ownerId === req.authUser.id
    )
  )
    return err(res, 403, "Forbidden");
  const p = await paymentsCol.findOne({ bookingId: b._id });
  res.json({ booking: b, payment: p });
});

// Payment-status polling for the success page: resolves a Stripe Checkout
// session to ITS booking, but only ever returns bookings the caller owns
// (customer) or administers — the session id alone grants nothing.
app.get(
  "/payments/status-by-session/:sessionId",
  verifyToken,
  async (req, res) => {
    const sessionId = String(req.params.sessionId || "");
    if (!sessionId || sessionId.length > 200)
      return err(res, 400, "Invalid checkout session");

    const b = await bookingsCol.findOne({ stripeCheckoutSessionId: sessionId });
    if (!b) return err(res, 404, "Booking not found for this checkout session");
    if (!(req.authUser.role === "admin" || b.customerId === req.authUser.id))
      return err(res, 403, "Forbidden");
    
    res.json({
      bookingId: b._id,
      bookingStatus: b.status,
      paymentStatus: b.paymentStatus,
    });
  },
);

// Payment receipt: built ONLY from the verified MongoDB payment record
// (written by the signed webhook). No paid record -> no receipt (404).
app.get("/payments/receipt/:bookingId", verifyToken, async (req, res) => {
  if (!validId(req.params.bookingId)) return err(res, 404, "Not found");
  const b = await bookingsCol.findOne({
    _id: new ObjectId(req.params.bookingId),
  });
  if (
    !b ||
    !(
      req.authUser.role === "admin" ||
      b.customerId === req.authUser.id ||
      b.ownerId === req.authUser.id
    )
  )
    return err(res, 403, "Forbidden");

  const p = await paymentsCol.findOne({ bookingId: b._id, status: "paid" });
  if (!p) return err(res, 404, "No verified payment found for this booking");

  const equipment = await equipmentCol
    .findOne({ _id: b.equipmentId }, { projection: { image: 1 } })
    .catch(() => null);
  res.json({
    receiptId: p._id,
    bookingId: b._id,
    paymentId: p._id,
    equipmentName: b.equipmentName,
    equipmentImage: equipment?.image || "",
    customerName: b.customerName || "",
    customerEmail: b.customerEmail || "",
    contactNumber: b.contactNumber || "",
    deliveryAddress: b.deliveryAddress || "",
    startDate: b.startDate,
    endDate: b.endDate,
    rentalDays: b.rentalDays ?? null,
    rentalType: b.rentalType || "",
    quantity: b.quantity,
    paymentDate: p.createdAt,
    paymentMethod: "Stripe",
    transactionId: p.checkoutSessionId || "",
    paymentIntentId: p.paymentIntentId || "",
    totalAmount: p.amount,
    currency: p.currency || "bdt",
    paymentStatus: "paid",
    bookingStatus: b.status,
  });
});


// ---------- analytics ----------
function monthlySeries(rows, dateField = "createdAt") {
  const now = new Date();
  const out = [];
  for (let i = 5; i >= 0; i--) {
    const d = new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1),
    );
    const key = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
    const inMonth = rows.filter((r) => {
      const x = new Date(r[dateField]);
      return (
        x.getUTCFullYear() === d.getUTCFullYear() &&
        x.getUTCMonth() === d.getUTCMonth()
      );
    });
    out.push({
      month: [
        "Jan",
        "Feb",
        "Mar",
        "Apr",
        "May",
        "Jun",
        "Jul",
        "Aug",
        "Sep",
        "Oct",
        "Nov",
        "Dec",
      ][d.getUTCMonth()],
      key,
      bookings: inMonth.length,
      revenue:
        Math.round(
          inMonth.reduce(
            (s, r) =>
              s + (r.paymentStatus === "paid" ? Number(r.totalAmount || 0) : 0),
            0,
          ) * 100,
        ) / 100,
    });
  }
  return out;
}

const paidFilter = { paymentStatus: "paid" };

app.get("/analytics/admin", verifyToken, verifyAdmin, async (req, res) => {
  const [
    totalUsers,
    totalEquipment,
    totalBookings,
    pendingApprovals,
    completedRentals,
    activeRentals,
    allBookings,
    paidAgg,
  ] = await Promise.all([
    usersCol.countDocuments(),
    equipmentCol.countDocuments(),
    bookingsCol.countDocuments(),
    equipmentCol.countDocuments({ approvalStatus: "pending" }),
    bookingsCol.countDocuments({ status: "completed" }),
    bookingsCol.countDocuments({ status: "active" }),
    bookingsCol.find({}).toArray(),
    bookingsCol
      .aggregate([
        { $match: paidFilter },
        { $group: { _id: null, total: { $sum: "$totalAmount" } } },
      ])
      .toArray(),
  ]);
  res.json({
    totalUsers,
    totalEquipment,
    totalBookings,
    pendingApprovals,
    completedRentals,
    activeRentals,
    totalRevenue: Math.round((paidAgg[0]?.total || 0) * 100) / 100,
    monthly: monthlySeries(allBookings),
  });
});

app.get("/analytics/owner", verifyToken, verifyOwner, async (req, res) => {
  const eqFilter = { ownerId: req.authUser.id },
    bkFilter = { ownerId: req.authUser.id };
  const [listings, approved, pending, rejected, bookings, paidAgg] =
    await Promise.all([
      equipmentCol.countDocuments(eqFilter),
      equipmentCol.countDocuments({ ...eqFilter, approvalStatus: "approved" }),
      equipmentCol.countDocuments({ ...eqFilter, approvalStatus: "pending" }),
      equipmentCol.countDocuments({ ...eqFilter, approvalStatus: "rejected" }),
      bookingsCol.find(bkFilter).toArray(),
      bookingsCol
        .aggregate([
          { $match: { ...bkFilter, ...paidFilter } },
          { $group: { _id: null, total: { $sum: "$totalAmount" } } },
        ])
        .toArray(),
    ]);
  const now = new Date();
  const monthlyEarnings = bookings
    .filter(
      (b) =>
        b.paymentStatus === "paid" &&
        new Date(b.createdAt).getUTCMonth() === now.getUTCMonth() &&
        new Date(b.createdAt).getUTCFullYear() === now.getUTCFullYear(),
    )
    .reduce((s, b) => s + Number(b.totalAmount || 0), 0);
  res.json({
    totalListings: listings,
    approved,
    pending,
    rejected,
    totalBookings: bookings.length,
    pendingRentals: bookings.filter((b) =>
      ["pending_payment", "pending_approval"].includes(b.status),
    ).length,
    activeRentals: bookings.filter((b) => b.status === "active").length,
    completedRentals: bookings.filter((b) => b.status === "completed").length,
    totalEarnings: Math.round((paidAgg[0]?.total || 0) * 100) / 100,
    monthlyEarnings: Math.round(monthlyEarnings * 100) / 100,
    monthly: monthlySeries(bookings),
  });
});

app.get("/analytics/customer", verifyToken, verifyRenter, async (req, res) => {
  const bookings = await bookingsCol
    .find({ customerId: req.authUser.id })
    .toArray();
  const favs = await favoritesCol.countDocuments({ userId: req.authUser.id });
  res.json({
    totalRentals: bookings.length,
    activeRentals: bookings.filter((b) =>
      ["confirmed", "active"].includes(b.status),
    ).length,
    completedRentals: bookings.filter((b) => b.status === "completed").length,
    totalSpent:
      Math.round(
        bookings
          .filter((b) => b.paymentStatus === "paid")
          .reduce((s, b) => s + Number(b.totalAmount || 0), 0) * 100,
      ) / 100,
    favorites: favs,
    monthly: monthlySeries(bookings),
  });
});


// ---------- contact messages (public form on the Contact page) ----------
app.post("/contact", async (req, res) => {
  const { name, email, subject, message } = req.body || {};
  if (!name?.trim() || !email?.trim() || !message?.trim())
    return err(res, 400, "Name, email and message are required");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim()))
    return err(res, 400, "Enter a valid email address");
  const doc = {
    name: String(name).trim().slice(0, 120),
    email: String(email).trim().slice(0, 160),
    subject: String(subject || "")
      .trim()
      .slice(0, 200),
    message: String(message).trim().slice(0, 4000),
    createdAt: new Date(),
  };
  const r = await messagesCol.insertOne(doc);
  res.status(201).json({ success: true, _id: r.insertedId });
});

app.get("/health", (req, res) =>
  res.json({
    status: "ok",
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
  }),
);

app.get("/", (req, res) =>
  res.json({ name: "Equipment Rental Platform API", status: "ok" }),
);

// (catch-all 404 is registered after the legacy routes below)


// ---------- legacy event endpoints (preserved) ----------
app.get("/event-info", async (req, res) =>
  res.send(await eventInfo.find({}).toArray()),
);

app.get("/event-info/:eventId", async (req, res) => {
  if (!validId(req.params.eventId)) return err(res, 404, "Event not found");
  res.send(await eventInfo.findOne({ _id: new ObjectId(req.params.eventId) }));
});

app.use((req, res) => err(res, 404, "Route not found"));

// ---------- start (skip listen when imported by Vercel) ----------
const isMain =
  process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop());
if (process.env.VERCEL !== "1")
  app.listen(port, () => console.log(`Server running on port ${port}`));
export default app;
