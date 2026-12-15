import mongoose from 'mongoose';
const shareSchema = new mongoose.Schema({
  file: { type: mongoose.Schema.Types.ObjectId, ref: 'File', required: true, index: true },
  owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  recipient: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  role: { type: String, enum: ['viewer'], default: 'viewer' },
  envelope: { type: Object, required: true }, // ciphertext + IV + ephemeral public JWK
  active: { type: Boolean, default: true, index: true }
}, { timestamps: true });
shareSchema.index({ file: 1, recipient: 1 }, { unique: true });
export default mongoose.model('Share', shareSchema);
