import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import mongoose from 'mongoose';
import rateLimit from 'express-rate-limit';
import authRoutes from './routes/authRoutes.js';
import fileRoutes from './routes/fileRoutes.js';
import auditRoutes from './routes/auditRoutes.js';
import { errorHandler } from './middleware/errorHandler.js';

const app = express();
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: process.env.CLIENT_ORIGIN || 'http://localhost:5173' }));
app.use(express.json({ limit: '2mb' }));
app.use(morgan('dev'));
app.use('/api', rateLimit({ windowMs: 60_000, limit: 180 }));
app.get('/api/health', (_req, res) => res.json({ ok: true, service: 'SecureVault API' }));
app.use('/api/auth', authRoutes);
app.use('/api/files', fileRoutes);
app.use('/api/audit', auditRoutes);
app.use(errorHandler);

const port = process.env.PORT || 5000;
await mongoose.connect(process.env.MONGO_URI);
app.listen(port, () => console.log(`SecureVault API listening on ${port}`));
