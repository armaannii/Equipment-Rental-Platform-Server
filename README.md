# RentEquip — Server (Express API)

All business APIs for the Equipment Rental Platform live here (existing Express entry `index.js`, extended — legacy `/event-info` endpoints preserved).

## Run
```bash
npm install
npm start        # node index.js  (PORT env, default 5000)
```
Vercel: `vercel.json` routes all requests to `index.js`; the app does not call `listen` when `VERCEL=1`.

## Environment (server `.env` — never commit)
```
MONGODB_URL=
CLIENT_URL=http://localhost:3000
PORT=5000
STRIPE_SECRET_KEY=sk_test_... # PILOT: test mode only (no real charges)
STRIPE_WEBHOOK_SECRET=whsec_... # from `stripe listen` locally / TEST-mode dashboard endpoint when deployed
IMGBB_API_KEY=                # ImageBB (server-side only)
DB_NAME=TumiAmiAmra           # optional, shared with Better Auth
```

## Auth & authorization
Better Auth (in the client repo) issues JWTs (`jwt()` plugin). `verifyToken` verifies Bearer tokens against `${CLIENT_URL}/api/auth/jwks` (JWKS), then loads the user + role from MongoDB `user` collection. `verifyCustomer / verifyOwner / verifyAdmin` gate routes. Frontend-supplied IDs/roles/prices/payment status are never trusted. `POST /users/sync-role` only accepts `customer|owner`; only admins can change roles (`PATCH /users/:id/role`).

## API overview
| Group | Endpoints |
|---|---|
| Users | `GET /users/me`, `PATCH /users/me`, `POST /users/sync-role`, `GET /users` (admin), `PATCH /users/:id/role` (admin) |
| Equipment | `GET /equipment` (search/filter/sort/pagination, approved only), `GET /equipment/featured|recent`, `GET /equipment/:id`, `POST /equipment` (owner, starts `pending`), `GET /equipment/mine|pending|all`, `PATCH /equipment/:id` (owner/admin; important edits to approved items revert to `pending`), `DELETE /equipment/:id`, `PATCH /equipment/:id/approve|reject` (admin), `GET /equipment/:id/availability` |
| Favorites | `GET /favorites`, `POST /favorites` (unique index prevents dupes), `DELETE /favorites/:equipmentId` (customer, own records only) |
| Uploads | `POST /uploads/image` {imageBase64} → ImageBB URL (key server-side) |
| Bookings | `POST /bookings` (customer → availability check → `pending_payment` reservation, 30 min → Stripe Checkout), `GET /bookings/my|owner|admin`, `GET /bookings/:id`, `PATCH /bookings/:id/status` (validated transitions) |
| Payments | `POST /payments/webhook` (raw-body signature verification, idempotent via `processedStripeEvents` + unique `checkoutSessionId`), `GET /payments`, `GET /payments/admin`, `GET /payments/booking/:bookingId` |
| Analytics | `GET /analytics/customer|owner|admin` (real MongoDB aggregates; revenue counts `paymentStatus=paid` only) |

## Pricing & availability
Half-open UTC date intervals `[start, end)`. `days=ceil((end-start)/86400000)` (min 1); Daily=days, Weekly=ceil(days/7), Monthly=ceil(days/30); total = price × units × quantity recomputed from the equipment document. Availability: sweep-line maximum concurrently-reserved quantity over overlapping `confirmed/active/pending_payment(unexpired)` bookings; `available = availableQuantity − maxReserved`. Reservation safety: MongoDB transaction when available (Atlas/replica set), otherwise insert + re-validate with rollback. Expired/failed checkouts release holds (`expired`/`failed`).

## Booking/payment statuses
Bookings: `pending_payment → (webhook-verified payment) → pending_approval → confirmed → active → completed`, plus `rejected`, `cancelled`, `expired` (enforced via transition table; confirming requires a paid record in `payments`). Payments: `unpaid | paid | failed | refunded`.

## Stripe test mode (pilot) & going live

- **Pilot:** use only `sk_test_…` keys. Locally, run `stripe login` then `stripe listen --forward-to localhost:5000/payments/webhook` (keep it running while testing) and put its printed `whsec_…` in `.env`. Pay with card `4242 4242 4242 4242`, any future expiry, any 3-digit CVC — no real money moves. The server logs `Stripe mode: TEST` at startup.
- **Going live (checklist, no code changes):** replace with `sk_live_…`, create a *live* webhook endpoint (`https://<domain>/payments/webhook`, events `checkout.session.completed` + `checkout.session.expired`) and use its `whsec_…`, redeploy, remove the test-card hint in the booking modal, and smoke-test one small real payment + refund.

## Collections
`user/session/account/verification` (Better Auth), `equipment`, `favorites` (unique userId+equipmentId), `bookings`, `payments` (unique checkoutSessionId), `processedStripeEvents` (unique eventId), legacy `event-info`, `joined-user`.
