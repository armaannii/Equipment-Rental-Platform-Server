import express from 'express';
import cors from 'cors';
import 'dotenv/config';

const app = express();
const port = process.env.PORT || 5000;
app.use(cors());
app.use(express.json());
app.get('/', (req, res) => res.json({ name: 'Equipment Rental Platform API', status: 'ok' }));
// ---------- start (skip listen when imported by Vercel) ----------
const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop()) ;
if (process.env.VERCEL !== '1') app.listen(port, () => console.log(`Server running on port ${port}`));
export default app;
