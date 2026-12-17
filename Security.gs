/**
 * Security.gs
 * Server-side cryptographic helpers, envelope verification, input validation,
 * anti-formula-injection, session token signing, and sensitive-data redaction.
 *
 * All internal helpers live on `Sec_` so Apps Script never exposes them to
 * `google.script.run` directly.
 */

var Sec_ = (function () {
  var PROP_SERVER_SECRET = 'FV_SERVER_HMAC_SECRET';
  var PROP_LOGOUT_PREFIX = 'FV_LOGOUT_EPOCH_';
  var SESSION_TTL_SEC = 15 * 60; // 15 minutes for server-signed GIS session tokens
  var MAX_UPLOAD_CIPHER_BYTES = 22 * 1024 * 1024; // ~15MB plaintext + framing/overhead
  var FVENC_MAGIC = [0x46, 0x56, 0x45, 0x4E, 0x43, 0x31]; // "FVENC1"
  var MIN_PBKDF2_ITERATIONS = 310000;

  function getScriptProps_() {
    return PropertiesService.getScriptProperties();
  }

  function bytesToHex_(bytes) {
    var out = [];
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i] & 0xff;
      out.push((b < 16 ? '0' : '') + b.toString(16));
    }
    return out.join('');
  }

  function bytesToBase64Url_(bytes) {
    return Utilities.base64EncodeWebSafe(bytes).replace(/=+$/g, '');
  }

  function base64UrlToBytes_(str) {
    var padded = str.replace(/-/g, '+').replace(/_/g, '/');
    while (padded.length % 4 !== 0) {
      padded += '=';
    }
    return Utilities.base64Decode(padded);
  }

  function sha256Hex(input) {
    var digest = Utilities.computeDigest(
      Utilities.DigestAlgorithm.SHA_256,
      String(input),
      Utilities.Charset.UTF_8
    );
    return bytesToHex_(digest);
  }

  function sha256BytesHex(bytes) {
    var digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, bytes);
    return bytesToHex_(digest);
  }

  function getServerSecret_() {
    var props = getScriptProps_();
    var secret = props.getProperty(PROP_SERVER_SECRET);
    if (!secret || secret.length < 32) {
      var lock = LockService.getScriptLock();
      lock.waitLock(10000);
      try {
        secret = props.getProperty(PROP_SERVER_SECRET);
        if (!secret || secret.length < 32) {
          var seed = Utilities.getUuid() + '|' + Utilities.getUuid() + '|' + Date.now() + '|' + Math.random();
          secret = sha256Hex(seed) + sha256Hex(Utilities.getUuid() + '|' + seed);
          props.setProperty(PROP_SERVER_SECRET, secret);
        }
      } finally {
        lock.releaseLock();
      }
    }
    return secret;
  }

  function hmacSha256Hex(secret, message) {
    var sig = Utilities.computeHmacSha256Signature(String(message), String(secret), Utilities.Charset.UTF_8);
    return bytesToHex_(sig);
  }

  function constantTimeEqual(a, b) {
    var sa = String(a || '');
    var sb = String(b || '');
    var len = Math.max(sa.length, sb.length);
    var diff = sa.length ^ sb.length;
    for (var i = 0; i < len; i++) {
      var ca = i < sa.length ? sa.charCodeAt(i) : 0;
      var cb = i < sb.length ? sb.charCodeAt(i) : 0;
      diff |= (ca ^ cb);
    }
    return diff === 0;
  }

  function generateSecureToken(numBytes) {
    var targetBytes = numBytes || 32;
    var secret = getServerSecret_();
    var raw = [];
    while (raw.length < targetBytes) {
      var chunk = Utilities.computeHmacSha256Signature(
        Utilities.getUuid() + ':' + Date.now() + ':' + raw.length + ':' + Math.random(),
        secret,
        Utilities.Charset.UTF_8
      );
      for (var i = 0; i < chunk.length && raw.length < targetBytes; i++) {
        raw.push(chunk[i]);
      }
    }
    return bytesToBase64Url_(raw);
  }

  function generateId(prefix) {
    return String(prefix || 'id') + '_' + Utilities.getUuid().replace(/-/g, '').slice(0, 16) +
      generateSecureToken(6).replace(/[^a-zA-Z0-9]/g, '').slice(0, 6);
  }

  function getUserLogoutEpoch(email) {
    var normalized = normalizeEmail(email);
    if (!normalized) return 0;
    var key = PROP_LOGOUT_PREFIX + sha256Hex(normalized).slice(0, 24);
    var val = getScriptProps_().getProperty(key);
    return val ? parseInt(val, 10) || 0 : 0;
  }

  function bumpUserLogoutEpoch(email) {
    var normalized = normalizeEmail(email);
    if (!normalized) return 0;
    var key = PROP_LOGOUT_PREFIX + sha256Hex(normalized).slice(0, 24);
    var next = Date.now();
    getScriptProps_().setProperty(key, String(next));
    return next;
  }

  function mintSessionToken(email) {
    var normalized = normalizeEmail(email);
    if (!normalized) {
      throw new Error('Cannot mint session token without valid email.');
    }
    var nowSec = Math.floor(Date.now() / 1000);
    var payload = {
      email: normalized,
      iat: nowSec,
      exp: nowSec + SESSION_TTL_SEC,
      epoch: getUserLogoutEpoch(normalized),
      jti: generateSecureToken(12)
    };
    var payloadBytes = Utilities.newBlob(JSON.stringify(payload), 'application/json').getBytes();
    var payloadB64 = bytesToBase64Url_(payloadBytes);
    var sigHex = hmacSha256Hex(getServerSecret_(), payloadB64);
    return payloadB64 + '.' + sigHex;
  }

  function verifySessionToken(token) {
    if (!token || typeof token !== 'string') return null;
    var parts = token.split('.');
    if (parts.length !== 2) return null;
    var payloadB64 = parts[0];
    var sigHex = parts[1];
    if (!/^[A-Za-z0-9_-]+$/.test(payloadB64) || !/^[a-f0-9]{64}$/.test(sigHex)) {
      return null;
    }
    var expectedSig = hmacSha256Hex(getServerSecret_(), payloadB64);
    if (!constantTimeEqual(sigHex, expectedSig)) {
      return null;
    }
    try {
      var payloadJson = Utilities.newBlob(base64UrlToBytes_(payloadB64)).getDataAsString('UTF-8');
      var payload = JSON.parse(payloadJson);
      var nowSec = Math.floor(Date.now() / 1000);
      if (!payload || !payload.email || typeof payload.exp !== 'number' || payload.exp <= nowSec) {
        return null;
      }
      var normalized = normalizeEmail(payload.email);
      if (!normalized) return null;
      var currentEpoch = getUserLogoutEpoch(normalized);
      if (Number(payload.epoch || 0) !== Number(currentEpoch)) {
        return null;
      }
      return {
        email: normalized,
        exp: payload.exp,
        iat: payload.iat
      };
    } catch (e) {
      return null;
    }
  }

  function normalizeEmail(email) {
    if (typeof email !== 'string') return '';
    var trimmed = email.trim().toLowerCase();
    if (!trimmed || trimmed.length > 254) return '';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(trimmed)) return '';
    return trimmed;
  }

  function normalizePhoneE164(phone) {
    if (typeof phone !== 'string') return '';
    var cleaned = phone.trim().replace(/[\s\-().]/g, '');
    if (!/^\+[1-9][0-9]{7,14}$/.test(cleaned)) return '';
    return cleaned;
  }

  function sanitizeText(str, maxLen) {
    if (str === null || str === undefined) return '';
    var s = String(str)
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
      .trim();
    if (maxLen && s.length > maxLen) {
      s = s.slice(0, maxLen);
    }
    return s;
  }

  function sanitizeSheetCell(val) {
    if (val === null || val === undefined) return '';
    if (typeof val === 'boolean' || typeof val === 'number') return val;
    var s = String(val).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
    // Prevent formula execution in spreadsheet clients / CSV exports
    if (/^[=+\-@\t\r]/.test(s)) {
      return "'" + s;
    }
    return s;
  }

  function unsanitizeSheetCell(val) {
    if (typeof val === 'string' && val.length > 1 && val.charAt(0) === "'" && /^[=+\-@\t\r]/.test(val.charAt(1))) {
      return val.slice(1);
    }
    return val;
  }

  function validateInviteTokenFormat(token) {
    if (typeof token !== 'string') return '';
    var trimmed = token.trim();
    return /^[A-Za-z0-9_-]{32,128}$/.test(trimmed) ? trimmed : '';
  }

  function validateIsoDate(dateStr) {
    if (!dateStr) return '';
    var s = String(dateStr).trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) {
      throw new Error('Invalid date format. Expected YYYY-MM-DD.');
    }
    return s;
  }

  function validatePublicKeyJwk(jwkInput) {
    var obj = typeof jwkInput === 'string' ? JSON.parse(jwkInput) : jwkInput;
    if (!obj || typeof obj !== 'object') {
      throw new Error('Invalid public key payload.');
    }
    if (obj.kty !== 'RSA') {
      throw new Error('Public key must use RSA.');
    }
    var forbiddenPrivateFields = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'];
    for (var i = 0; i < forbiddenPrivateFields.length; i++) {
      if (obj[forbiddenPrivateFields[i]] !== undefined) {
        throw new Error('Security rejection: private key parameters must never be uploaded.');
      }
    }
    if (!obj.n || !obj.e) {
      throw new Error('Invalid RSA public key JWK: missing modulus or exponent.');
    }
    var modBytes = base64UrlToBytes_(obj.n);
    if (modBytes.length < 256) {
      throw new Error('RSA key strength must be at least 2048 bits (4096 bits recommended).');
    }
    return JSON.stringify({
      kty: obj.kty,
      n: obj.n,
      e: obj.e,
      alg: obj.alg || 'RSA-OAEP-256',
      ext: true,
      key_ops: obj.key_ops || ['encrypt', 'wrapKey']
    });
  }

  function validateWrappedPrivateKey(wrappedInput, expectedMode) {
    var obj = typeof wrappedInput === 'string' ? JSON.parse(wrappedInput) : wrappedInput;
    if (!obj || typeof obj !== 'object') {
      throw new Error('Invalid wrapped private key envelope.');
    }
    if (!obj.ciphertextB64 || !obj.ivB64 || !obj.saltB64) {
      throw new Error('Wrapped private key missing ciphertext, IV, or salt.');
    }
    if (obj.alg !== 'AES-GCM-256') {
      throw new Error('Wrapped private key must use AES-GCM-256.');
    }
    if (expectedMode === 'PBKDF2') {
      if (obj.kdf !== 'PBKDF2-SHA256' || Number(obj.iterations || 0) < MIN_PBKDF2_ITERATIONS) {
        throw new Error('Passphrase KDF must use PBKDF2-SHA256 with at least ' + MIN_PBKDF2_ITERATIONS + ' iterations.');
      }
    } else if (expectedMode === 'RECOVERY') {
      if (obj.kdf !== 'HKDF-SHA256' && obj.kdf !== 'PBKDF2-SHA256') {
        throw new Error('Invalid recovery key KDF.');
      }
    }
    return JSON.stringify(obj);
  }

  function validateAesGcmJsonEnvelope(jsonInput, maxLen) {
    if (!jsonInput) return '';
    var raw = typeof jsonInput === 'string' ? jsonInput : JSON.stringify(jsonInput);
    if (raw.length > (maxLen || 32768)) {
      throw new Error('Encrypted details envelope exceeds allowed size.');
    }
    var obj = JSON.parse(raw);
    if (!obj || obj.alg !== 'AES-GCM-256' || !obj.ivB64 || !obj.ciphertextB64) {
      throw new Error('Invalid AES-256-GCM details envelope.');
    }
    var ivBytes = Utilities.base64Decode(obj.ivB64);
    if (ivBytes.length !== 12) {
      throw new Error('AES-GCM IV must be 12 bytes (96 bits).');
    }
    return JSON.stringify({
      v: 1,
      alg: 'AES-GCM-256',
      ivB64: obj.ivB64,
      ciphertextB64: obj.ciphertextB64,
      aad: obj.aad || ''
    });
  }

  function validateWrappedDek(wrappedDekInput) {
    var obj = typeof wrappedDekInput === 'string' ? JSON.parse(wrappedDekInput) : wrappedDekInput;
    if (!obj || obj.alg !== 'RSA-OAEP-SHA256' || !obj.wrappedDekB64) {
      throw new Error('Invalid wrapped DEK envelope.');
    }
    var bytes = Utilities.base64Decode(obj.wrappedDekB64);
    if (bytes.length < 256) {
      throw new Error('Wrapped DEK length does not match strong RSA-OAEP modulus.');
    }
    return JSON.stringify({
      v: 1,
      alg: 'RSA-OAEP-SHA256',
      wrappedDekB64: obj.wrappedDekB64,
      keyVersion: Number(obj.keyVersion || 1),
      grantedByMemberId: sanitizeText(obj.grantedByMemberId, 64),
      grantedAt: sanitizeText(obj.grantedAt, 40)
    });
  }

  function validateEncryptedBinaryBase64(b64Data, expectedSha256Hex) {
    if (!b64Data || typeof b64Data !== 'string') {
      throw new Error('Encrypted payload is required.');
    }
    if (!/^[a-f0-9]{64}$/.test(String(expectedSha256Hex || '').toLowerCase())) {
      throw new Error('Valid 64-char SHA-256 ciphertext hash is required.');
    }
    var bytes = Utilities.base64Decode(b64Data);
    if (bytes.length < 36 || bytes.length > MAX_UPLOAD_CIPHER_BYTES) {
      throw new Error('Encrypted payload length out of allowed range (' + bytes.length + ' bytes).');
    }
    // Check magic prefix "FVENC1"
    for (var i = 0; i < FVENC_MAGIC.length; i++) {
      if ((bytes[i] & 0xff) !== FVENC_MAGIC[i]) {
        throw new Error('Security rejection: file must be client-side encrypted with FVENC1 envelope before upload.');
      }
    }
    var actualSha256 = sha256BytesHex(bytes);
    if (!constantTimeEqual(actualSha256, expectedSha256Hex.toLowerCase())) {
      throw new Error('Integrity verification failed: uploaded ciphertext SHA-256 mismatch.');
    }
    return {
      bytes: bytes,
      byteLength: bytes.length,
      sha256: actualSha256
    };
  }

  function redactSummary(text) {
    var s = sanitizeText(text, 280);
    return s.replace(/(passphrase|password|token|secret|wrappedDek|privateKey|recoveryKey)\s*[:=]\s*\S+/gi, '$1=[REDACTED]');
  }

  return {
    sha256Hex: sha256Hex,
    sha256BytesHex: sha256BytesHex,
    hmacSha256Hex: hmacSha256Hex,
    constantTimeEqual: constantTimeEqual,
    generateSecureToken: generateSecureToken,
    generateId: generateId,
    getUserLogoutEpoch: getUserLogoutEpoch,
    bumpUserLogoutEpoch: bumpUserLogoutEpoch,
    mintSessionToken: mintSessionToken,
    verifySessionToken: verifySessionToken,
    normalizeEmail: normalizeEmail,
    normalizePhoneE164: normalizePhoneE164,
    sanitizeText: sanitizeText,
    sanitizeSheetCell: sanitizeSheetCell,
    unsanitizeSheetCell: unsanitizeSheetCell,
    validateInviteTokenFormat: validateInviteTokenFormat,
    validateIsoDate: validateIsoDate,
    validatePublicKeyJwk: validatePublicKeyJwk,
    validateWrappedPrivateKey: validateWrappedPrivateKey,
    validateAesGcmJsonEnvelope: validateAesGcmJsonEnvelope,
    validateWrappedDek: validateWrappedDek,
    validateEncryptedBinaryBase64: validateEncryptedBinaryBase64,
    redactSummary: redactSummary
  };
})();
