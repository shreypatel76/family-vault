# Family Vault — Secure Family Digital Document Wallet

**Family Vault** is a zero-knowledge-oriented, mobile-first digital document wallet built on **Google Apps Script**, **Google Drive**, **Google Sheets**, **HTML5/CSS3**, **Vanilla JavaScript**, and the browser **Web Crypto API**.

Every family member receives an individual overlapping-card digital wallet. All uploaded documents (`PDF`, `JPG`, `JPEG`, `PNG`) and sensitive details (`documentNumber`, `notes`) are encrypted **client-side in the browser** with `AES-256-GCM` before ever reaching Google Apps Script or Google Drive.

---

## 1. Source Files Overview

| File | Purpose |
| :--- | :--- |
| `appsscript.json` | Apps Script manifest (`V8` runtime, `USER_DEPLOYING`, `ANYONE`, explicit OAuth scopes) |
| `Code.gs` | Web App entrypoint (`doGet`), HTML template loader (`include`), authenticated `api*` endpoints, trigger entrypoint `runScheduledBackup` |
| `Auth.gs` | Google identity verification (`Session.getActiveUser` + server-verified GIS ID token), allowlist, RBAC (`OWNER`, `FAMILY_MEMBER`, `VIEWER`), wallet & document permissions |
| `Database.gs` | Private Google Drive folder creation and 7-table Google Sheets database (`FamilyMembers`, `Documents`, `Categories`, `Permissions`, `Invitations`, `ActivityLogs`, `BackupRecords`) |
| `Security.gs` | Server-side SHA-256 / HMAC-SHA256 helpers, constant-time checks, session token signing/revocation, anti-formula injection, `FVENC1` envelope & `publicKeyJwk` validation |
| `Storage.gs` | Staged encrypted file uploads, Drive read-back SHA-256 verification, duplicate-upload detection, key rotation, private avatar storage, and safe deletion |
| `Sharing.gs` | Cryptographically random, hashed, single-use, expiring, revocable invitations & WhatsApp `wa.me` click-to-chat sharing |
| `Backup.gs` | Automated time-driven backups, SHA-256 archive/manifest verification, non-destructive restore testing, and verify-before-delete restoration |
| `Index.html` | Application shell, gate screens, mobile top/bottom navigation, desktop sidebar, and modal container |
| `CSS.html` | Deep forest green & emerald theme, responsive layouts, overlapping wallet card-stack styling, and reduced-motion support |
| `Encryption.html` | Browser Web Crypto engine (`RSA-OAEP-4096`, `AES-256-GCM`, `PBKDF2` 600,000 iterations, `HKDF` recovery key, `FVENC1` binary framing) |
| `JavaScript.html` | Frontend state, authentication gates, stacked-card wallet UI, multi-part upload pipeline with retry, decryption previewer, and admin panels |
| `README.md` | Architecture, setup, deployment, authentication, security model, and disaster recovery guide |

---

## 2. Google Drive Setup

You **do not** need to create folders manually—the Owner's first-time initialization wizard creates the private structure automatically via `Db_.initializeDatabaseAndDrive()`.

```text
Family Vault/                  (Private to Owner)
├── Encrypted Documents/       (Subfolder per docId containing *.fvenc blobs)
├── Encrypted Backups/         (Verified ZIP archives of encrypted blobs + manifest)
├── Member Avatars/            (Private member profile images)
└── Family Vault Metadata      (Private Google Sheet)
```

- **Strict Privacy**: Neither folders nor files are ever shared via public links (`ANYONE_WITH_LINK`).
- **Secondary Backup Location (Recommended)**: Create a separate folder in Google Drive (or a separate Google Shared Drive / folder path), copy its Folder ID from the Drive URL, and configure it in **Security & Backups → Optional Separate Secondary Drive Folder ID**.

---

## 3. Google Sheets Database Setup

Automatically created by the initialization wizard inside `Family Vault/Family Vault Metadata` with Plain Text (`@`) cell formatting and spreadsheet formula-injection sanitization:

1. **`FamilyMembers`**: Member profiles, normalized emails, roles, status, RSA-OAEP public keys, PBKDF2-wrapped private keys, HKDF-recovery-wrapped private keys, and RSA-wrapped deduplication keys.
2. **`Documents`**: Document metadata, categories, issue/expiry dates, AES-GCM encrypted `encryptedDetailsJson` (holds document number & notes), encrypted Drive `partsJson` references & SHA-256 hashes, and HMAC `dedupTag`.
3. **`Categories`**: Seeded with the 9 default categories (*Identity, Driving, Travel, Banking, Medical, Education, Property, Insurance, Other*) plus Owner-managed custom categories.
4. **`Permissions`**: Wallet-level access rules (`WALLET` rows) and per-document RSA-OAEP wrapped DEKs (`DOCUMENT` rows).
5. **`Invitations`**: Stores **only SHA-256 hashes** of invitation tokens (`tokenHash`), expiry timestamps, single-use status, and invited email/role.
6. **`ActivityLogs`**: Sanitized audit trail (never logs document numbers, contents, passphrases, tokens, or keys).
7. **`BackupRecords`**: Backup history, archive/manifest SHA-256 checksums, verification status, and restore-test outcomes.

---

## 4. Authentication Configuration (Important Apps Script Security Requirement)

Because **Family Vault** protects private Drive files and Sheets metadata, the backend executes as `USER_DEPLOYING` so family members and viewers **never** receive direct Google Drive or Google Sheets edit access.

Google Apps Script enforces a critical platform distinction for `Session.getActiveUser().getEmail()`:

### Option A: Google Workspace Family Domain (Recommended Zero-Config SSO)
1. In `appsscript.json`, change `"access": "ANYONE"` to `"access": "DOMAIN"`.
2. Deploy within your Google Workspace domain. Apps Script populates `Session.getActiveUser().getEmail()` automatically for every family member in the domain.

### Option B: Consumer `@gmail.com` Accounts (Requires Google OAuth Client ID)
In consumer `@gmail.com` deployments with `executeAs: "USER_DEPLOYING"`, Google Apps Script strips `Session.getActiveUser().getEmail()` (returning `""`) for visitors other than the Owner. **Family Vault fails closed** rather than trusting an unverified email from the browser.

To authenticate `@gmail.com` family members securely:
1. Open [Google Cloud Console](https://console.cloud.google.com/) and create/select a project linked to your Apps Script project (or standalone OAuth client).
2. Configure **OAuth Consent Screen** (External or Testing with your family members' Gmail addresses listed as Test Users).
3. Create **Credentials → OAuth Client ID → Web Application**.
4. Add `https://script.google.com` and your Apps Script `googleusercontent.com` frame origin (if needed) to **Authorized JavaScript Origins**.
5. In Apps Script **Project Settings → Script Properties**, add:
   - Property: `FV_GOOGLE_OAUTH_CLIENT_ID`
   - Value: `<your-client-id>.apps.googleusercontent.com`
   *(Or configure it after Owner initialization inside **Security & Backups → Recovery Instructions & Consumer OAuth Configuration**.)*

> **NEVER deploy with `"access": "ANYONE_ANONYMOUS"`**. Anonymous public execution with owner-level Drive permissions violates zero-trust authentication.

---

## 5. Deployment Instructions

### Via Apps Script Web UI
1. Go to [script.google.com](https://script.google.com/) and click **New Project**.
2. In **Project Settings**, enable **"Show 'appsscript.json' manifest file in editor"**.
3. Replace `appsscript.json` and create each `.gs` and `.html` file matching the exact filenames in this repository (`Code.gs`, `Auth.gs`, `Database.gs`, `Storage.gs`, `Security.gs`, `Sharing.gs`, `Backup.gs`, `Index.html`, `CSS.html`, `Encryption.html`, `JavaScript.html`).
4. Click **Deploy → New deployment → Web app**:
   - **Execute as**: `Me (owner email)` (`USER_DEPLOYING`)
   - **Who has access**: `Anyone with Google account` (`ANYONE`) or `Anyone within [Workspace]` (`DOMAIN`).
5. Authorize the requested scopes as the Owner.
6. Open the Web App `/exec` URL in your browser and complete the **Initialize Family Vault** wizard (creates Drive folders, Sheets database, RSA-OAEP-4096 keys, and displays your one-time **Recovery Key**).
7. **Windows Desktop App Shortcut (Optional)**: Run `.\Create-Desktop-Shortcut.ps1 -WebAppUrl "<YOUR_EXEC_URL>" -OwnerEmail "<YOUR_GOOGLE_EMAIL>"` in PowerShell to create a standalone **Family Vault** window shortcut on your Windows Desktop pinned to the matching Chrome profile (prevents Google's multi-account *"Sorry, unable to open the file at present"* Drive error).

### Via `clasp` CLI
```powershell
npm install -g @google/clasp
clasp login
clasp create --type webapp --title "Family Vault"
clasp push
clasp deploy --description "Family Vault v1.0"
```

---

## 6. WhatsApp Invitation Setup

1. Open **Family & Sharing → Share with Family (WhatsApp)**.
2. Enter the member's **Name**, **Phone number with country code** (e.g., `+919876543210`), **Verified Google email address**, **Role** (`FAMILY_MEMBER` or `VIEWER`), **Expiration**, and **Initial Wallet Permissions**.
3. Click **Generate Secure Invitation Link**, then click **Share via WhatsApp** (opens `https://wa.me/<digits>?text=...` with a prefilled message).
4. **Security guarantees & limitations**:
   - The invitation token is 256-bit random, stored hashed (`SHA-256`) in `Invitations`, single-use, expiring, and revocable.
   - The link contains **no document URLs and no encryption keys**.
   - WhatsApp click-to-chat does **not** send OTPs or verify phone ownership; phone numbers are **not** treated as proof of identity.
   - The recipient **must** sign in with Google and verify the exact invited email address before generating their own RSA-OAEP keypair and vault passphrase.
   - Once the invited member enrolls their public key, the Owner (or wallet editor) opens their unlocked vault to auto-sync (`RSA-OAEP` wrap) document DEKs for the newly enrolled member.

---

## 7. Security Architecture & Honest Limitations

### Cryptographic Design
- **Document & Details Encryption**: Fresh random 256-bit `AES-GCM` Document Encryption Key (`DEK`) per document, fresh 96-bit random IV (`crypto.getRandomValues`) per encrypted file and details envelope, with AAD bound to `docId|partId|role` and `docId|details`.
- **File Framing (`FVENC1`)**: Binary header verified server-side on upload along with `SHA-256` ciphertext checksums read back from Google Drive.
- **Per-User Key Hierarchy**: `RSA-OAEP` (`4096`-bit modulus, `SHA-256`).
  - Private key wrapped by user passphrase via `PBKDF2-HMAC-SHA256` (`600,000` iterations) + `AES-256-GCM`.
  - Backup private-key wrapper encrypted with `HKDF-SHA256` derived from a 256-bit checksummed `Recovery Key` (`FV-...`).
- **No Persistent Plaintext Key Storage**: Unlocked `CryptoKey` handles stay strictly in JS memory (`extractable: false` during normal unlock), and `ObjectURL`s are revoked on lock, modal close, or idle timeout.

### Honest Security Limitations
1. **Losing BOTH Passphrase and Recovery Key**: Because neither the server nor Google ever holds your passphrase, recovery key, or plaintext private key, losing both makes your private key and documents encrypted solely to you **permanently unrecoverable**.
2. **Revocation & Prior Downloads**: Revoking a member removes their backend permissions and wrapped DEKs immediately, but cannot erase plaintext files a member already decrypted/saved while authorized. Always use **Edit → Rotate DEK & Re-encrypt** on sensitive documents after revoking a member.
3. **Searchable Metadata in Sheets**: Document names, category names, upload timestamps, and issue/expiry dates are stored in the Owner's private Google Sheet to support search, expiry reminders, and audit trails; document files, document numbers, and notes are encrypted.
4. **Google Session Logout**: Family Vault's **Secure Logout** wipes all browser keys, object URLs, and server-signed GIS session tokens, but Google Apps Script cannot terminate a user's global `accounts.google.com` browser session across other Google services.

---

## 8. Backup & Disaster Recovery

1. **Automated Backups**: In **Security & Backups**, select `Daily` or `Weekly` to install the Apps Script time-driven trigger (`runScheduledBackup`). The trigger handler verifies an authentic registered trigger UID from `ScriptApp.getProjectTriggers()` before running.
2. **Backup Contents**: Archives all `.fvenc` encrypted document blobs plus a SHA-256-hashed `manifest.json` of metadata tables into `Family Vault/Encrypted Backups/` (and optionally into your separate Secondary Backup Folder).
   - For zero-knowledge offline backups where even `manifest.json` is encrypted, click **Download Client-Sealed Backup** (`.fvbackup` sealed with AES-256-GCM + Owner's RSA-OAEP public key).
3. **Verification & Restore Testing**:
   - Click **Verify** to unzip and validate every `.fvenc` blob and manifest SHA-256 against `BackupRecords`.
   - Click **Test Restore** to perform a non-destructive dry run checking live Drive blobs against the verified backup.
4. **Safe Restoration**:
   - Click **Restore** on a `VERIFIED` backup. Missing or corrupted Drive blobs are written and SHA-256 verified **before** any metadata pointers are updated.
   - No storage system can mathematically eliminate all data loss (e.g., catastrophic account loss without offline backups); maintain an offline **Client-Sealed Backup** alongside your **Recovery Key**.
