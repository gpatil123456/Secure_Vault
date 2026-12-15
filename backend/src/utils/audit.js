import AuditLog from '../models/AuditLog.js';
export async function audit(req, fileId, action, details = {}) {
  await AuditLog.create({ file: fileId, actor: req.user._id, action, ip: req.ip, details });
}
