import crypto from 'node:crypto';
import File from '../models/File.js';
import Share from '../models/Share.js';
import User from '../models/User.js';
import { saveChunk, readChunk } from '../services/storage.js';
import { audit } from '../utils/audit.js';

const MAX = Number(process.env.MAX_FILE_SIZE || 2147483648);
async function permission(fileId, userId) {
  const file = await File.findById(fileId);
  if (!file || file.status !== 'ready') return { file: null, role: null };
  if (file.owner.equals(userId)) return { file, role: 'owner' };
  const share = await Share.findOne({ file: fileId, recipient: userId, active: true });
  return { file, role: share?.role || null, share };
}
export async function initUpload(req, res, next) {
  try {
    const { filename, size, chunkSize, chunkCount, mimeType } = req.body;
    if (!filename || !Number.isSafeInteger(size) || size < 1 || size > MAX ||
        !Number.isInteger(chunkSize) || chunkSize < 64 * 1024 || chunkSize > 16 * 1024 * 1024 ||
        !Number.isInteger(chunkCount) || chunkCount !== Math.ceil(size / chunkSize))
      return res.status(400).json({ message: 'Invalid upload metadata or file size limit exceeded' });
    const file = await File.create({ owner: req.user._id, filename: String(filename).slice(0, 255),
      size, chunkSize, chunkCount, mimeType: String(mimeType || 'application/octet-stream').slice(0, 120) });
    await audit(req, file._id, 'upload_initialized');
    res.status(201).json({ fileId: file._id });
  } catch (e) { next(e); }
}
export async function putChunk(req, res, next) {
  try {
    const file = await File.findOne({ _id: req.params.fileId, owner: req.user._id, status: 'uploading' });
    const index = Number(req.params.index);
    if (!file) return res.status(404).json({ message: 'Upload not found' });
    if (!Number.isInteger(index) || index < 0 || index >= file.chunkCount)
      return res.status(400).json({ message: 'Invalid chunk index' });
    const chunks = [];
    for await (const part of req) chunks.push(part);
    const body = Buffer.concat(chunks);
    if (body.length < 29 || body.length > file.chunkSize + 64)
      return res.status(400).json({ message: 'Invalid encrypted chunk size' });
    await saveChunk(file._id, index, body);
    res.json({ uploaded: index });
  } catch (e) { next(e); }
}
export async function completeUpload(req, res, next) {
  try {
    const file = await File.findOne({ _id: req.params.fileId, owner: req.user._id, status: 'uploading' });
    if (!file) return res.status(404).json({ message: 'Upload not found' });
    // Ensure every expected chunk exists before marking ready.
    for (let i = 0; i < file.chunkCount; i++) {
      try { await readChunk(file._id, i); } catch { return res.status(400).json({ message: `Missing chunk ${i}` }); }
    }
    file.status = 'ready';
    await file.save();
    await audit(req, file._id, 'upload_completed');
    res.json({ message: 'Upload completed', file });
  } catch (e) { next(e); }
}
export async function listFiles(req, res, next) {
  try {
    const owned = await File.find({ owner: req.user._id, status: 'ready' }).lean();
    const shares = await Share.find({ recipient: req.user._id, active: true }).populate({ path: 'file', match: { status: 'ready' } }).lean();
    const shared = shares.filter(s => s.file).map(s => ({ ...s.file, role: s.role, sharedBy: s.owner }));
    res.json({ files: [...owned.map(f => ({ ...f, role: 'owner' })), ...shared] });
  } catch (e) { next(e); }
}
export async function getChunk(req, res, next) {
  try {
    const { file, role } = await permission(req.params.fileId, req.user._id);
    if (!file || !role) return res.status(403).json({ message: 'Access denied' });
    const index = Number(req.params.index);
    if (!Number.isInteger(index) || index < 0 || index >= file.chunkCount) return res.status(400).json({ message: 'Invalid chunk index' });
    const body = await readChunk(file._id, index);
    await audit(req, file._id, 'chunk_downloaded', { index });
    res.set('Content-Type', 'application/octet-stream').set('Cache-Control', 'no-store').send(body);
  } catch (e) { next(e); }
}
export async function shareFile(req, res, next) {
  try {
    const file = await File.findOne({ _id: req.params.fileId, owner: req.user._id, status: 'ready' });
    if (!file) return res.status(404).json({ message: 'File not found' });
    const { email, envelope } = req.body;
    if (!email || !envelope?.ciphertext || !envelope?.iv || !envelope?.ephemeralPublicKey)
      return res.status(400).json({ message: 'Recipient email and encrypted key envelope required' });
    const recipient = await User.findOne({ email: email.toLowerCase() });
    if (!recipient) return res.status(404).json({ message: 'Recipient must register first' });
    if (!recipient.publicKey) return res.status(400).json({ message: 'Recipient has no registered encryption public key' });
    if (recipient._id.equals(req.user._id)) return res.status(400).json({ message: 'Cannot share with yourself' });
    const share = await Share.findOneAndUpdate({ file: file._id, recipient: recipient._id },
      { owner: req.user._id, role: 'viewer', envelope, active: true }, { upsert: true, new: true, setDefaultsOnInsert: true });
    await audit(req, file._id, 'share_created', { recipient: recipient.email });
    res.status(201).json({ shareId: share._id, recipient: recipient.email, role: share.role });
  } catch (e) { next(e); }
}
export async function getEnvelope(req, res, next) {
  try {
    const { file, role, share } = await permission(req.params.fileId, req.user._id);
    if (!file || !role) return res.status(403).json({ message: 'Access denied' });
    if (role === 'owner') return res.status(400).json({ message: 'Owner already has the original key' });
    await audit(req, file._id, 'key_envelope_retrieved');
    res.set('Cache-Control', 'no-store').json({ envelope: share.envelope });
  } catch (e) { next(e); }
}
export async function revokeShare(req, res, next) {
  try {
    const share = await Share.findOne({ _id: req.params.shareId, file: req.params.fileId, owner: req.user._id, active: true });
    if (!share) return res.status(404).json({ message: 'Active share not found' });
    share.active = false;
    await share.save();
    await audit(req, share.file, 'share_revoked', { recipient: share.recipient });
    res.json({ message: 'Share revoked. Previously downloaded content or keys cannot be recalled.' });
  } catch (e) { next(e); }
}
export async function listShares(req, res, next) {
  try {
    const file = await File.findOne({ _id: req.params.fileId, owner: req.user._id });
    if (!file) return res.status(404).json({ message: 'File not found' });
    const shares = await Share.find({ file: file._id }).populate('recipient', 'name email').lean();
    res.json({ shares });
  } catch (e) { next(e); }
}
