import { Router } from 'express';
import AuditLog from '../models/AuditLog.js';
import File from '../models/File.js';
import Share from '../models/Share.js';
import { auth } from '../middleware/auth.js';
const router = Router();
router.get('/:fileId', auth, async (req, res, next) => {
  try {
    const file = await File.findById(req.params.fileId);
    if (!file) return res.status(404).json({ message: 'File not found' });
    const allowed = file.owner.equals(req.user._id) ||
      await Share.exists({ file: file._id, recipient: req.user._id, active: true });
    if (!allowed) return res.status(403).json({ message: 'Access denied' });
    const logs = await AuditLog.find({ file: file._id }).populate('actor', 'name email').sort({ createdAt: -1 }).limit(500).lean();
    res.json({ logs });
  } catch (e) { next(e); }
});
export default router;
