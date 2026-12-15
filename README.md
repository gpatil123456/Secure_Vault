# SecureVault — Zero-Knowledge File Sharing (MERN)

A runnable educational starter for browser-side encrypted file storage. The browser encrypts each file chunk with AES-256-GCM before sending it to Express. The server stores ciphertext only, plus metadata, ACLs, wrapped keys, and audit events.

## Requirements
- Node.js 20+
- MongoDB 6+
- npm
- Git

## 1. Configure and run backend
```powershell
cd backend
Copy-Item .env.example .env
npm install
npm run dev
```
Edit `backend/.env`: set `MONGO_URI` and a long random `JWT_SECRET`.

## 2. Run frontend (new terminal)
```powershell
cd frontend
Copy-Item .env.example .env
npm install
npm run dev
```
Open the Vite URL, register two users, upload a file, and share with the second user's exact email.

## 3. GitHub
Create an empty repository named `SecureVault_GauravPatil`, then from this project root:
```powershell
git init
git add .
git commit -m "Initial SecureVault implementation"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/SecureVault_GauravPatil.git
git push -u origin main
```

## Architecture
- React + Vite UI
- Express + Mongoose API
- MongoDB users, file metadata, ACL/share records, audit events
- Browser Web Crypto API: AES-256-GCM per chunk; random per-file key
- Local disk ciphertext storage by default; storage adapter boundary is in `backend/src/services/storage.js`
- JWT auth; owner/viewer ACL checks on every file operation

## Security notes and limitations
1. **Zero-knowledge boundary:** backend receives ciphertext and wrapped keys only. Do not add server-side decryption.
2. **Key handling:** the file key is generated in the browser and held in browser memory. This starter exports the raw AES key only in memory to wrap it for a recipient; it is never sent raw to the API.
3. **Sharing:** recipient public keys are stored as public JWKs. Sender uses ECDH P-256 + HKDF-SHA-256 to derive a wrapping key and AES-GCM to wrap the file key. Recipient unwraps in their browser.
4. **Revocation:** revocation blocks future API authorization and key-envelope retrieval. It cannot erase plaintext, ciphertext, or keys a recipient already downloaded. For future versions, rotate the file key and re-encrypt the content.
5. **Password security:** passwords are hashed with bcrypt on the server. This starter does not derive encryption keys from account passwords; account recovery and device key backup require a separately designed protocol.
6. **Chunking:** files are read and encrypted one chunk at a time to avoid loading a 1GB file into one giant buffer. The local adapter writes chunk files to disk. Configure production object storage with S3 multipart upload and lifecycle cleanup.
7. **Nonce safety:** every chunk gets a fresh random 96-bit AES-GCM IV. Never reuse an IV with the same AES key.
8. **Metadata:** filenames are currently stored as metadata and are visible to the server. For stricter privacy, encrypt filenames and other sensitive metadata client-side.
9. **Audit logs:** audit records capture authenticated user actions and metadata, not file contents or keys. Logs are not tamper-proof in this demo; production should ship them to append-only/WORM storage.
10. **Transport:** deploy only behind HTTPS. Use secure cookies or short-lived tokens and MFA for production.
11. **Threat model:** this is a learning/reference implementation, not a certified product. Conduct independent cryptographic review, penetration testing, rate limiting, malware policy review, backup/recovery design, and privacy/legal review before handling real medical, legal, or enterprise-sensitive data.

## Performance profiling
No 1GB / under-5-minute result is claimed without measuring on the target machine and network. Benchmark with representative hardware, browser, chunk size, concurrency, and S3 region. Record upload throughput, retry rate, peak browser memory, server CPU, and S3 multipart completion time. The current local-disk adapter is for development; production S3 multipart is a deployment task.

## API overview
- `POST /api/auth/register`
- `POST /api/auth/login`
- `GET /api/auth/me`
- `POST /api/files/init`
- `PUT /api/files/:fileId/chunks/:index`
- `POST /api/files/:fileId/complete`
- `GET /api/files`
- `GET /api/files/:fileId/chunks/:index`
- `POST /api/files/:fileId/share`
- `GET /api/files/:fileId/key-envelope`
- `DELETE /api/files/:fileId/shares/:shareId`
- `GET /api/audit/:fileId`

## Data model
`File`: owner, filename, size, chunk count, encrypted chunk metadata.
`Share`: file, owner, recipient, role, wrapped key envelope, active flag.
`AuditLog`: actor, file, action, timestamp, IP.
