import mongoose from 'mongoose';
const fileSchema = new mongoose.Schema({
  owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  filename: { type: String, required: true },
  size: { type: Number, required: true },
  chunkSize: { type: Number, required: true },
  chunkCount: { type: Number, required: true },
  status: { type: String, enum: ['uploading', 'ready'], default: 'uploading', index: true },
  mimeType: { type: String, default: 'application/octet-stream' }
}, { timestamps: true });
export default mongoose.model('File', fileSchema);
