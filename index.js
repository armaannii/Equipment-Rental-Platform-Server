import express from 'express';
import cors from 'cors';
import { MongoClient, ObjectId } from 'mongodb';
import 'dotenv/config';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import Stripe from 'stripe';

/**
 * Equipment Rental Platform — Express API (single entry, preserves existing architecture).
 * Pricing rule: bookings are half-open UTC date intervals [start, end).
 * days = ceil((end-start)/86400000), min 1. Units: Daily=days, Weekly=ceil(days/7), Monthly=ceil(days/30).
 * total = rentalPrice * units * quantity. Backend always recomputes from MongoDB.
 * Availability: sweep-line max concurrent reserved qty among overlapping
 *   confirmed/active/pending_payment(not expired) bookings; available = totalQty - maxReserved.
 */
const app = express();
const port = process.env.PORT || 5000;
const CLIENT_URL = (process.env.CLIENT_URL || 'http://localhost:3000').replace(/\/$/, '');
const stripe = process.env.STRIPE_SECRET_KEY ? new Stripe(process.env.STRIPE_SECRET_KEY) : null;

app.use(cors({ origin: [CLIENT_URL, 'http://localhost:3000'], credentials: true }));

const client = new MongoClient(process.env.MONGODB_URL);
await client.connect().catch(e => console.error('Mongo connect failed', e.message));
const db = client.db(process.env.DB_NAME || 'Rental_Platform_DB');
const equipmentCol = db.collection('equipment');
const bookingsCol = db.collection('bookings');
const paymentsCol = db.collection('payments');
const favoritesCol = db.collection('favorites');
const usersCol = db.collection('user');
const processedCol = db.collection('processedStripeEvents');
const eventInfo = db.collection('event-info'); // legacy (preserved)
const userJoinedEvent = db.collection('joined-user'); // legacy (preserved)
favoritesCol.createIndex({ userId: 1, equipmentId: 1 }, { unique: true }).catch(() => {});
paymentsCol.createIndex({ checkoutSessionId: 1 }, { unique: true, sparse: true }).catch(() => {});
processedCol.createIndex({ eventId: 1 }, { unique: true }).catch(() => {});
bookingsCol.createIndex({ equipmentId: 1, status: 1 }).catch(() => {});

app.use(express.json({ limit: '12mb' }));

// ---------- helpers ----------
const DAY = 86400000;
const normDay = (d) => { const x = new Date(d); x.setUTCHours(0, 0, 0, 0); return x; };
function rentalUnits(start, end, type) {
  const days = Math.max(1, Math.ceil((normDay(end) - normDay(start)) / DAY));
  const units = type === 'Weekly' ? Math.ceil(days / 7) : type === 'Monthly' ? Math.ceil(days / 30) : days;
  return { days, units };
}
function maxReserved(bookings, start, end) {
  const events = [];
  for (const b of bookings) {
    const s = Math.max(new Date(b.startDate).getTime(), start.getTime());
    const e = Math.min(new Date(b.endDate).getTime(), end.getTime());
    if (s < e) { events.push([s, b.quantity]); events.push([e, -b.quantity]); }
  }
  events.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let cur = 0, mx = 0;
  for (const [, d] of events) { cur += d; mx = Math.max(mx, cur); }
  return mx;
}
async function availableQty(equipment, start, end, excludeId) {
  const now = new Date();
  const overlapping = await bookingsCol.find({
    equipmentId: equipment._id,
    status: { $in: ['confirmed', 'active', 'pending_payment'] },
    startDate: { $lt: end }, endDate: { $gt: start },
    ...(excludeId ? { _id: { $ne: new ObjectId(excludeId) } } : {}),
  }).toArray();
  const active = overlapping.filter(b => b.status !== 'pending_payment' || !b.expiresAt || new Date(b.expiresAt) > now);
  return { available: equipment.availableQuantity - maxReserved(active, start, end), reserved: maxReserved(active, start, end) };
}
app.get('/', (req, res) => res.json({ name: 'Equipment Rental Platform API', status: 'ok' }));

// ---------- start (skip listen when imported by Vercel) ----------
const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop()) ;
if (process.env.VERCEL !== '1') app.listen(port, () => console.log(`Server running on port ${port}`));
export default app;
