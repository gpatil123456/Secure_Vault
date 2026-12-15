import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import User from '../models/User.js';

function tokenFor(user) {
  return jwt.sign({ sub: user._id.toString() }, process.env.JWT_SECRET, { expiresIn: '12h' });
}
export async function register(req, res, next) {
  try {
    const { name, email, password, publicKey } = req.body;
    if (!name || !email || !password || password.length < 12)
      return res.status(400).json({ message: 'Name, email and password (minimum 12 characters) are required' });
    if (await User.exists({ email: email.toLowerCase() }))
      return res.status(409).json({ message: 'Email already registered' });
    const user = await User.create({ name, email, passwordHash: await bcrypt.hash(password, 12), publicKey });
    res.status(201).json({ token: tokenFor(user), user: { id: user._id, name, email: user.email, publicKey } });
  } catch (e) { next(e); }
}
export async function login(req, res, next) {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email: String(email || '').toLowerCase() });
    if (!user || !(await bcrypt.compare(password || '', user.passwordHash)))
      return res.status(401).json({ message: 'Invalid email or password' });
    res.json({ token: tokenFor(user), user: { id: user._id, name: user.name, email: user.email, publicKey: user.publicKey } });
  } catch (e) { next(e); }
}
export async function me(req, res) {
  res.json({ user: { id: req.user._id, name: req.user.name, email: req.user.email, publicKey: req.user.publicKey } });
}
export async function setPublicKey(req, res, next) {
  try {
    const { publicKey } = req.body;
    if (!publicKey || publicKey.kty !== 'EC' || publicKey.crv !== 'P-256')
      return res.status(400).json({ message: 'A P-256 public JWK is required' });
    req.user.publicKey = publicKey;
    await req.user.save();
    res.json({ publicKey });
  } catch (e) { next(e); }
}

export async function getPublicKey(req, res) {
  const email = String(req.query.email || '').toLowerCase();
  if (!email) return res.status(400).json({ message: 'Recipient email is required' });
  const recipient = await User.findOne({ email }).select('email publicKey');
  if (!recipient || !recipient.publicKey) return res.status(404).json({ message: 'Recipient or public key not found' });
  res.json({ email: recipient.email, publicKey: recipient.publicKey });
}
