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
async function findUser(payload) {
  const id = payload.sub;
  const queries = [];
  if (id && ObjectId.isValid(id)) queries.push({ _id: new ObjectId(id) });
  if (id) queries.push({ _id: id });
  if (payload.email) queries.push({ email: payload.email });
  for (const q of queries) { const u = await usersCol.findOne(q); if (u) return u; }
  return null;
}
const ROLES = ['customer', 'owner', 'admin'];
const jwks = () => createRemoteJWKSet(new URL(`${CLIENT_URL}/api/auth/jwks`));

export async function verifyToken(req, res, next) {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ message: 'Unauthorized access' });
  try {
    const { payload } = await jwtVerify(h.split(' ')[1], jwks());
    const user = await findUser(payload);
    req.authUser = {
      id: user?._id?.toString() || payload.sub, email: user?.email || payload.email,
      name: user?.name || payload.name || '', image: user?.image || '',
      role: ROLES.includes(user?.role) ? user.role : 'customer',
      phone: user?.phone || '', address: user?.address || '',
    };
    next();
  } catch (e) { return res.status(401).json({ message: 'Invalid or expired token' }); }
}
const requireRole = (...roles) => (req, res, next) => roles.includes(req.authUser?.role) ? next() : res.status(403).json({ message: 'Forbidden: insufficient permissions' });
export const verifyCustomer = requireRole('customer');
export const verifyOwner = requireRole('owner');
export const verifyAdmin = requireRole('admin');
const err = (res, code, m) => res.status(code).json({ message: m });
const validId = (id) => ObjectId.isValid(id);

// ---------- users ----------
app.get('/users/me', verifyToken, (req, res) => res.json(req.authUser));
app.patch('/users/me', verifyToken, async (req, res) => {
  const { name, image, phone, address } = req.body;
  const set = {}; if (name) set.name = name; if (image !== undefined) set.image = image;
  if (phone !== undefined) set.phone = phone; if (address !== undefined) set.address = address;
  const u = await usersCol.findOneAndUpdate({ email: req.authUser.email }, { $set: set }, { returnDocument: 'after' });
  res.json(u || req.authUser);
});
app.post('/users/sync-role', verifyToken, async (req, res) => {
  const role = req.body.role;
  if (!['customer', 'owner'].includes(role)) return err(res, 400, 'Role must be customer or owner');
  if (req.authUser.role === 'admin') return res.json(req.authUser);
  await usersCol.updateOne({ email: req.authUser.email }, { $set: { role } });
  res.json({ ...req.authUser, role });
});
app.get('/users', verifyToken, verifyAdmin, async (req, res) => {
  const users = await usersCol.find({}, { projection: { hashedPassword: 0, password: 0 } }).sort({ createdAt: -1 }).toArray();
  res.json(users.map(u => ({ ...u, role: ROLES.includes(u.role) ? u.role : 'customer' })));
});
app.patch('/users/:id/role', verifyToken, verifyAdmin, async (req, res) => {
  if (!validId(req.params.id) || !ROLES.includes(req.body.role)) return err(res, 400, 'Invalid id or role');
  if (req.params.id === req.authUser.id && req.body.role !== 'admin') return err(res, 400, 'You cannot demote yourself');
  const r = await usersCol.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { role: req.body.role } });
  r.matchedCount ? res.json({ success: true }) : err(res, 404, 'User not found');
});

// ---------- image upload (ImageBB, key stays on server) ----------
app.post('/uploads/image', verifyToken, async (req, res) => {
  const { imageBase64, name } = req.body;
  if (!imageBase64) return err(res, 400, 'imageBase64 required');
  if (!process.env.IMGBB_API_KEY) return err(res, 503, 'Image upload not configured (set IMGBB_API_KEY on server); paste an image URL instead');
  try {
    const fd = new FormData(); fd.append('image', imageBase64.replace(/^data:image\/\w+;base64,/, '')); if (name) fd.append('name', name);
    const r = await fetch(`https://api.imgbb.com/1/upload?key=${process.env.IMGBB_API_KEY}`, { method: 'POST', body: fd });
    const j = await r.json();
    if (!j.success) return err(res, 502, 'Image upload failed');
    res.json({ url: j.data.url, displayUrl: j.data.display_url });
  } catch { err(res, 502, 'Image upload failed'); }
});

// ---------- equipment ----------
const CATEGORIES = ['Construction Equipment', 'Photography Equipment', 'Vehicles & Transportation', 'Agriculture Equipment', 'Electronics', 'Event Equipment'];
const RENTAL_TYPES = ['Daily', 'Weekly', 'Monthly'];
function sanitizeEquipment(body, base = {}) {
  const out = { ...base };
  const str = ['name', 'description', 'category', 'location', 'rentalType', 'condition', 'brand', 'model', 'image', 'terms'];
  for (const k of str) if (body[k] !== undefined) out[k] = String(body[k]).trim();
  if (body.rentalPrice !== undefined) out.rentalPrice = Number(body.rentalPrice);
  if (body.availableQuantity !== undefined) out.availableQuantity = Math.max(0, parseInt(body.availableQuantity) || 0);
  return out;
}
function validateEquipment(e, partial = false) {
  if (!partial || e.name !== undefined) if (!e.name) return 'Equipment name is required';
  if (!partial || e.rentalPrice !== undefined) if (!(e.rentalPrice > 0)) return 'Valid rental price is required';
  if (e.category && !CATEGORIES.includes(e.category)) return 'Invalid category';
  if (e.rentalType && !RENTAL_TYPES.includes(e.rentalType)) return 'Invalid rental type';
  return null;
}
app.get('/equipment', async (req, res) => {
  const { search = '', category, rentalType, availability, minPrice, maxPrice, sort = 'recent', page = 1, limit = 9 } = req.query;
  const q = { approvalStatus: 'approved' };
  if (search) q.$or = [{ name: { $regex: search, $options: 'i' } }, { location: { $regex: search, $options: 'i' } }];
  if (category) q.category = category;
  if (rentalType) q.rentalType = rentalType;
  if (availability === 'available') q.availableQuantity = { $gt: 0 };
  if (minPrice || maxPrice) q.rentalPrice = { ...(minPrice ? { $gte: Number(minPrice) } : {}), ...(maxPrice ? { $lte: Number(maxPrice) } : {}) };
  const sortObj = sort === 'price-asc' ? { rentalPrice: 1 } : sort === 'price-desc' ? { rentalPrice: -1 } : { createdAt: -1 };
  const lim = Math.min(50, Number(limit) || 9), pg = Math.max(1, Number(page) || 1);
  const [items, total] = await Promise.all([equipmentCol.find(q).sort(sortObj).skip((pg - 1) * lim).limit(lim).toArray(), equipmentCol.countDocuments(q)]);
  res.json({ items, total, page: pg, totalPages: Math.max(1, Math.ceil(total / lim)) });
});
app.get('/equipment/featured', async (req, res) => res.json(await equipmentCol.find({ approvalStatus: 'approved' }).sort({ createdAt: -1 }).limit(6).toArray()));
app.get('/equipment/recent', async (req, res) => res.json(await equipmentCol.find({ approvalStatus: 'approved' }).sort({ createdAt: -1 }).limit(6).toArray()));
app.get('/equipment/pending', verifyToken, verifyAdmin, async (req, res) => res.json(await equipmentCol.find({ approvalStatus: 'pending' }).sort({ createdAt: -1 }).toArray()));
app.get('/equipment/all', verifyToken, verifyAdmin, async (req, res) => res.json(await equipmentCol.find({}).sort({ createdAt: -1 }).toArray()));
app.get('/equipment/mine', verifyToken, verifyOwner, async (req, res) => res.json(await equipmentCol.find({ ownerId: req.authUser.id }).sort({ createdAt: -1 }).toArray()));
app.get('/equipment/:id', async (req, res) => {
  if (!validId(req.params.id)) return err(res, 404, 'Equipment not found');
  const item = await equipmentCol.findOne({ _id: new ObjectId(req.params.id) });
  if (!item) return err(res, 404, 'Equipment not found');
  if (item.approvalStatus !== 'approved') {
    const auth = req.headers.authorization?.startsWith('Bearer ');
    if (!auth) return err(res, 403, 'Equipment is not publicly available');
    try { const { payload } = await jwtVerify(req.headers.authorization.split(' ')[1], jwks()); const u = await findUser(payload);
      const role = ROLES.includes(u?.role) ? u.role : 'customer';
      if (!(role === 'admin' || item.ownerId === (u?._id?.toString() || payload.sub))) return err(res, 403, 'Equipment is not publicly available');
    } catch { return err(res, 403, 'Equipment is not publicly available'); }
  }
  const owner = await usersCol.findOne({ $or: [{ _id: item.ownerId }, { _id: validId(item.ownerId) ? new ObjectId(item.ownerId) : item.ownerId }, { email: item.ownerEmail }] }, { projection: { name: 1, email: 1, image: 1 } }).catch(() => null);
  res.json({ ...item, owner });
});
const IMPORTANT = ['name', 'category', 'rentalPrice', 'rentalType', 'availableQuantity'];
app.post('/equipment', verifyToken, verifyOwner, async (req, res) => {
  const data = sanitizeEquipment(req.body);
  const v = validateEquipment(data); if (v) return err(res, 400, v);
  const doc = { ...data, ownerId: req.authUser.id, ownerEmail: req.authUser.email, ownerName: req.authUser.name, approvalStatus: 'pending', createdAt: new Date(), updatedAt: new Date() };
  const r = await equipmentCol.insertOne(doc);
  res.status(201).json({ ...doc, _id: r.insertedId });
});
async function updateEquipment(req, res) {
  if (!validId(req.params.id)) return err(res, 404, 'Equipment not found');
  const existing = await equipmentCol.findOne({ _id: new ObjectId(req.params.id) });
  if (!existing) return err(res, 404, 'Equipment not found');
  const isAdmin = req.authUser.role === 'admin';
  if (!isAdmin && existing.ownerId !== req.authUser.id) return err(res, 403, 'You can only update your own equipment');
  const data = sanitizeEquipment(req.body);
  delete data.approvalStatus; delete data.ownerId;
  const v = validateEquipment(data, true); if (v) return err(res, 400, v);
  if (!isAdmin && existing.approvalStatus === 'approved' && IMPORTANT.some(k => data[k] !== undefined && String(data[k]) !== String(existing[k]))) data.approvalStatus = 'pending';
  data.updatedAt = new Date();
  await equipmentCol.updateOne({ _id: existing._id }, { $set: data });
  res.json({ success: true, ...data });
}
app.patch('/equipment/:id', verifyToken, requireRole('owner', 'admin'), updateEquipment);
app.delete('/equipment/:id', verifyToken, requireRole('owner', 'admin'), async (req, res) => {
  if (!validId(req.params.id)) return err(res, 404, 'Equipment not found');
  const existing = await equipmentCol.findOne({ _id: new ObjectId(req.params.id) });
  if (!existing) return err(res, 404, 'Equipment not found');
  if (req.authUser.role !== 'admin' && existing.ownerId !== req.authUser.id) return err(res, 403, 'Forbidden');
  await equipmentCol.deleteOne({ _id: existing._id });
  res.json({ success: true });
});
const approveHandler = (status) => async (req, res) => {
  if (!validId(req.params.id)) return err(res, 404, 'Equipment not found');
  const r = await equipmentCol.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { approvalStatus: status, updatedAt: new Date() } });
  r.matchedCount ? res.json({ success: true, approvalStatus: status }) : err(res, 404, 'Equipment not found');
};
app.patch('/equipment/:id/approve', verifyToken, verifyAdmin, approveHandler('approved'));
app.patch('/equipment/:id/reject', verifyToken, verifyAdmin, approveHandler('rejected'));

// ---------- favorites ----------
app.get('/favorites', verifyToken, verifyCustomer, async (req, res) => {
  const favs = await favoritesCol.find({ userId: req.authUser.id }).toArray();
  const items = await Promise.all(favs.map(async f => ({ ...f, equipment: await equipmentCol.findOne({ _id: f.equipmentId }) })));
  res.json(items.filter(i => i.equipment));
});
app.post('/favorites', verifyToken, verifyCustomer, async (req, res) => {
  const { equipmentId } = req.body;
  if (!validId(equipmentId)) return err(res, 400, 'Invalid equipment id');
  const eq = await equipmentCol.findOne({ _id: new ObjectId(equipmentId), approvalStatus: 'approved' });
  if (!eq) return err(res, 404, 'Approved equipment not found');
  try { const r = await favoritesCol.insertOne({ userId: req.authUser.id, userEmail: req.authUser.email, equipmentId: eq._id, createdAt: new Date() }); res.status(201).json({ _id: r.insertedId }); }
  catch { err(res, 409, 'Already in favorites'); }
});
app.delete('/favorites/:equipmentId', verifyToken, verifyCustomer, async (req, res) => {
  if (!validId(req.params.equipmentId)) return err(res, 400, 'Invalid id');
  const r = await favoritesCol.deleteOne({ userId: req.authUser.id, equipmentId: new ObjectId(req.params.equipmentId) });
  r.deletedCount ? res.json({ success: true }) : err(res, 404, 'Favorite not found');
});

app.get('/', (req, res) => res.json({ name: 'Equipment Rental Platform API', status: 'ok' }));
app.use((req, res) => err(res, 404, 'Route not found'));

// ---------- start (skip listen when imported by Vercel) ----------
const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop()) ;
if (process.env.VERCEL !== '1') app.listen(port, () => console.log(`Server running on port ${port}`));
export default app;
