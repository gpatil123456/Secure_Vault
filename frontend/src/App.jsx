import React, { useEffect, useState } from 'react';
import { Upload, LockKeyhole, FileText, Share2, ShieldCheck, LogOut, RefreshCw, Trash2, Download } from 'lucide-react';
import api from './api';
import { makeIdentity, encryptChunk, decryptChunk, createEnvelope, openEnvelope } from './crypto';

const CHUNK = 4 * 1024 * 1024;
export default function App() {
  const [user, setUser] = useState(null);
  const [files, setFiles] = useState([]);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [mode, setMode] = useState('login');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [privateJwk, setPrivateJwk] = useState(null);
  const [drag, setDrag] = useState(false);

  async function establishIdentity() {
    let saved = localStorage.getItem('sv_private_jwk');
    let priv;
    if (!saved) {
      const pair = await makeIdentity();
      saved = JSON.stringify(pair.privateKey);
      localStorage.setItem('sv_private_jwk', saved);
      await api.put('/auth/public-key', { publicKey: pair.publicKey });
      priv = pair.privateKey;
    } else {
      priv = JSON.parse(saved);
      const me = await api.get('/auth/me');
      if (!me.data.user.publicKey) {
        // If local identity was cleared on server, this device cannot reconstruct the public key.
        throw new Error('No public key registered. Clear this browser identity and register a new account/device key.');
      }
    }
    setPrivateJwk(priv);
  }
  async function load() {
    const me = await api.get('/auth/me');
    setUser(me.data.user);
    await establishIdentity();
    const result = await api.get('/files');
    setFiles(result.data.files);
  }
  useEffect(() => {
    if (localStorage.getItem('sv_token')) load().catch(e => setMessage(e.response?.data?.message || e.message));
  }, []);
  async function authenticate(e) {
    e.preventDefault(); setBusy(true); setMessage('');
    try {
      if (mode === 'register') {
        const identity = await makeIdentity();
        const result = await api.post('/auth/register', { name, email, password, publicKey: identity.publicKey });
        localStorage.setItem('sv_token', result.data.token);
        localStorage.setItem('sv_private_jwk', JSON.stringify(identity.privateKey));
        setPrivateJwk(identity.privateKey); setUser(result.data.user);
        setFiles([]);
      } else {
        const result = await api.post('/auth/login', { email, password });
        localStorage.setItem('sv_token', result.data.token);
        setUser(result.data.user);
        await establishIdentity();
        const list = await api.get('/files'); setFiles(list.data.files);
      }
    } catch (e) { setMessage(e.response?.data?.message || e.message); }
    finally { setBusy(false); }
  }
  function logout() { localStorage.removeItem('sv_token'); setUser(null); setFiles([]); setPrivateJwk(null); }
  async function upload(file) {
    if (!file || !privateJwk) return;
    setBusy(true); setMessage('Encrypting and uploading…');
    try {
      const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
      const count = Math.ceil(file.size / CHUNK);
      const init = await api.post('/files/init', { filename: file.name, size: file.size, chunkSize: CHUNK, chunkCount: count, mimeType: file.type });
      for (let i = 0; i < count; i++) {
        const slice = file.slice(i * CHUNK, Math.min(file.size, (i + 1) * CHUNK));
        const plain = await slice.arrayBuffer();
        const encrypted = await encryptChunk(key, plain);
        await api.put(`/files/${init.data.fileId}/chunks/${i}`, encrypted, { headers: { 'Content-Type': 'application/octet-stream' } });
        setMessage(`Encrypted and uploaded chunk ${i + 1} of ${count}`);
      }
      const rawKey = await crypto.subtle.exportKey('raw', key);
      // Owner key is stored only on this browser. This demo persists it locally for owner downloads.
      const keyMap = JSON.parse(localStorage.getItem('sv_file_keys') || '{}');
      keyMap[init.data.fileId] = Array.from(new Uint8Array(rawKey));
      localStorage.setItem('sv_file_keys', JSON.stringify(keyMap));
      await api.post(`/files/${init.data.fileId}/complete`);
      const list = await api.get('/files'); setFiles(list.data.files);
      setMessage('Upload complete. The server received ciphertext only.');
    } catch (e) { setMessage(e.response?.data?.message || e.message); }
    finally { setBusy(false); }
  }
  async function getKey(file) {
    if (file.role === 'owner') {
      const map = JSON.parse(localStorage.getItem('sv_file_keys') || '{}');
      if (!map[file._id]) throw new Error('Owner key not found on this browser. This demo has no key recovery.');
      return crypto.subtle.importKey('raw', new Uint8Array(map[file._id]), 'AES-GCM', false, ['decrypt']);
    }
    const response = await api.get(`/files/${file._id}/key-envelope`);
    return openEnvelope(response.data.envelope, privateJwk);
  }
  async function download(file) {
    setBusy(true); setMessage('Downloading encrypted chunks and decrypting locally…');
    try {
      const key = await getKey(file);
      const parts = [];
      for (let i = 0; i < file.chunkCount; i++) {
        const response = await api.get(`/files/${file._id}/chunks/${i}`, { responseType: 'arraybuffer' });
        parts.push(await decryptChunk(key, response.data));
        setMessage(`Downloaded and decrypted chunk ${i + 1} of ${file.chunkCount}`);
      }
      const blob = new Blob(parts, { type: file.mimeType || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = file.filename; a.click();
      URL.revokeObjectURL(url);
      setMessage('Download decrypted in your browser.');
    } catch (e) { setMessage(e.response?.data?.message || e.message); }
    finally { setBusy(false); }
  }
  async function share(file) {
    const recipientEmail = prompt('Enter the registered recipient email:');
    if (!recipientEmail) return;
    setBusy(true);
    try {
      const recipient = await api.get('/auth/public-key', { params: { email: recipientEmail } });
      const envelope = await createEnvelope(await getKey(file), recipient.data.publicKey);
      await api.post(`/files/${file._id}/share`, { email: recipientEmail, envelope });
      setMessage('Encrypted key envelope shared with recipient.');
    } catch (e) { setMessage(e.response?.data?.message || e.message); }
    finally { setBusy(false); }
  }
  async function revoke(file) {
    try {
      const result = await api.get(`/files/${file._id}/shares`);
      const active = result.data.shares.filter(s => s.active);
      if (!active.length) return setMessage('No active shares.');
      const chosen = active[0];
      if (!confirm(`Revoke access for ${chosen.recipient.email}?`)) return;
      await api.delete(`/files/${file._id}/shares/${chosen._id}`);
      setMessage('Share revoked for future access.');
    } catch (e) { setMessage(e.response?.data?.message || e.message); }
  }
  async function audit(file) {
    try {
      const r = await api.get(`/audit/${file._id}`);
      alert(r.data.logs.map(x => `${new Date(x.createdAt).toLocaleString()} — ${x.actor?.email || 'user'} — ${x.action}`).join('\n') || 'No events');
    } catch (e) { setMessage(e.response?.data?.message || e.message); }
  }

  if (!user) return <main className="auth-wrap"><form className="auth card" onSubmit={authenticate}>
    <div className="brand"><div className="logo"><LockKeyhole/></div><div><h1>SecureVault</h1><p>Private files. Your keys. Your control.</p></div></div>
    <h2>{mode === 'login' ? 'Welcome back' : 'Create your vault'}</h2>
    {mode === 'register' && <label>Full name<input value={name} onChange={e=>setName(e.target.value)} required /></label>}
    <label>Email<input type="email" value={email} onChange={e=>setEmail(e.target.value)} required /></label>
    <label>Password<input type="password" minLength="12" value={password} onChange={e=>setPassword(e.target.value)} required /></label>
    <button className="primary" disabled={busy}>{busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}</button>
    <button type="button" className="link" onClick={()=>setMode(mode === 'login' ? 'register' : 'login')}>{mode === 'login' ? 'New here? Create account' : 'Already registered? Sign in'}</button>
    {message && <p className="notice">{message}</p>}
  </form></main>;

  return <main className="shell">
    <header><div className="brand"><div className="logo"><LockKeyhole/></div><div><h1>SecureVault</h1><p>Zero-knowledge file workspace</p></div></div>
      <div className="user"><span>{user.email}</span><button className="icon-btn" onClick={logout} title="Sign out"><LogOut size={18}/></button></div>
    </header>
    <section className="welcome"><div><p className="eyebrow">YOUR PRIVATE WORKSPACE</p><h2>Good to see you, {user.name}</h2><p>Files are encrypted in this browser before upload.</p></div><div className="secure"><ShieldCheck/> End-to-end encrypted</div></section>
    <section className={`drop card ${drag ? 'drag' : ''}`} onDragOver={e=>{e.preventDefault();setDrag(true)}} onDragLeave={()=>setDrag(false)} onDrop={e=>{e.preventDefault();setDrag(false);upload(e.dataTransfer.files[0])}}>
      <div className="upload-icon"><Upload/></div><h3>Upload a private file</h3><p>Drop a file here, or choose from your device. Files are encrypted in 4MB chunks.</p>
      <label className="primary choose">Choose file<input type="file" hidden disabled={busy} onChange={e=>upload(e.target.files[0])}/></label>
      <small>Development local storage • 2GB configured limit</small>
    </section>
    {message && <div className="notice">{message}</div>}
    <section className="files-head"><div><h2>Your files</h2><p>{files.length} encrypted item(s)</p></div><button className="icon-btn" onClick={()=>api.get('/files').then(r=>setFiles(r.data.files))}><RefreshCw size={18}/></button></section>
    <section className="file-list">
      {files.map(file=><article className="file-row card" key={file._id}><div className="file-icon"><FileText/></div><div className="file-info"><strong>{file.filename}</strong><span>{(file.size/1024/1024).toFixed(2)} MB · {file.role}</span></div>
        <button className="icon-btn" title="Download and decrypt" onClick={()=>download(file)} disabled={busy}><Download size={18}/></button>
        {file.role === 'owner' && <><button className="icon-btn" title="Share" onClick={()=>share(file)}><Share2 size={18}/></button><button className="icon-btn" title="Revoke first active share" onClick={()=>revoke(file)}><Trash2 size={18}/></button></>}
        <button className="icon-btn" title="Audit log" onClick={()=>audit(file)}>⋯</button>
      </article>)}
      {!files.length && <div className="empty card">Your vault is empty. Upload your first encrypted file.</div>}
    </section>
    <footer>SecureVault demo · Never upload real sensitive data until independently security-reviewed.</footer>
  </main>;
}
