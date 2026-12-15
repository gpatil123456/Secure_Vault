import mongoose from 'mongoose';
const auditSchema = new mongoose.Schema({
  file: { type: mongoose.Schema.Types.ObjectId, ref: 'File', required: true, index: true },
  actor: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  action: { type: String, required: true },
  ip: String,
  details: { type: Object, default: {} }
}, { timestamps: true });
export default mongoose.model('AuditLog', auditSchema);
