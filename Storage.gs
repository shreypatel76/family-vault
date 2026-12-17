/**
 * Storage.gs
 * Private Google Drive encrypted document storage, integrity verification,
 * duplicate detection, safe retry, avatar handling, and DEK key synchronization.
 */

var Storage_ = (function () {
  var ALLOWED_AVATAR_MIMES = {
    'image/jpeg': true,
    'image/png': true,
    'image/webp': true
  };
  var MAX_AVATAR_BYTES = 512 * 1024; // 512 KB

  function getDocDriveFolder_(docId, createIfMissing) {
    var ids = Db_.getIds();
    var docsRoot = DriveApp.getFolderById(ids.docsFolderId);
    var it = docsRoot.getFoldersByName(docId);
    if (it.hasNext()) {
      return it.next();
    }
    if (!createIfMissing) return null;
    var folder = docsRoot.createFolder(docId);
    Db_.setPrivateSharing(folder);
    return folder;
  }

  function saveAvatarFile(memberId, base64Data, mimeType, previousFileId) {
    if (!ALLOWED_AVATAR_MIMES[mimeType]) {
      throw new Error('Avatar must be JPEG, PNG, or WebP.');
    }
    var bytes = Utilities.base64Decode(base64Data);
    if (bytes.length === 0 || bytes.length > MAX_AVATAR_BYTES) {
      throw new Error('Avatar image must be under 512 KB.');
    }
    var expectedSha = Sec_.sha256BytesHex(bytes);
    var ids = Db_.getIds();
    var avatarsFolder = DriveApp.getFolderById(ids.avatarsFolderId);
    var ext = mimeType === 'image/png' ? 'png' : (mimeType === 'image/webp' ? 'webp' : 'jpg');
    var blob = Utilities.newBlob(bytes, mimeType, memberId + '_avatar.' + ext);
    var file = avatarsFolder.createFile(blob);
    Db_.setPrivateSharing(file);

    // Verify saved avatar integrity before deleting previous file
    var readBack = DriveApp.getFileById(file.getId()).getBlob().getBytes();
    if (!Sec_.constantTimeEqual(Sec_.sha256BytesHex(readBack), expectedSha)) {
      file.setTrashed(true);
      throw new Error('Avatar upload verification failed.');
    }
    if (previousFileId) {
      try {
        DriveApp.getFileById(previousFileId).setTrashed(true);
      } catch (e) {
        // Ignore if already removed
      }
    }
    return file.getId();
  }

  function getAvatarData(ctx, targetMemberId) {
    var m = Auth_.findMemberById(targetMemberId);
    if (!m || !m.avatarFileId) {
      return { base64: '', mimeType: '' };
    }
    // Only active family members can view member avatars; if non-owner, require self or wallet permission.
    if (ctx.member.role !== 'OWNER' && ctx.member.memberId !== targetMemberId) {
      var perm = Auth_.getWalletPermission(ctx.member, targetMemberId);
      if (!perm) {
        throw new Error('FORBIDDEN: Not authorized to view this member avatar.');
      }
    }
    var file = DriveApp.getFileById(m.avatarFileId);
    if (file.isTrashed()) return { base64: '', mimeType: '' };
    var blob = file.getBlob();
    return {
      base64: Utilities.base64Encode(blob.getBytes()),
      mimeType: blob.getContentType() || 'image/jpeg'
    };
  }

  function findDocumentById(docId) {
    var docs = Db_.readTable('Documents');
    for (var i = 0; i < docs.length; i++) {
      if (docs[i].docId === docId) {
        return docs[i];
      }
    }
    return null;
  }

  function findCategoryById(categoryId) {
    var cats = Db_.readTable('Categories');
    for (var i = 0; i < cats.length; i++) {
      if (cats[i].categoryId === categoryId) {
        return cats[i];
      }
    }
    return null;
  }

  function beginDocumentUpload(ctx, payload) {
    var p = payload || {};
    var walletMemberId = Sec_.sanitizeText(p.walletMemberId, 64);
    Auth_.assertCanUploadToWallet(ctx.member, walletMemberId);

    var docName = Sec_.sanitizeText(p.docName, 120);
    if (!docName) throw new Error('Document name is required.');

    var categoryId = Sec_.sanitizeText(p.categoryId, 64);
    var cat = findCategoryById(categoryId);
    if (!cat) throw new Error('Selected document category does not exist.');

    var issueDate = p.issueDate ? Sec_.validateIsoDate(p.issueDate) : '';
    var expiryDate = p.expiryDate ? Sec_.validateIsoDate(p.expiryDate) : '';
    var dedupTag = Sec_.sanitizeText(p.dedupTag || '', 128).toLowerCase();

    return Db_.withLock(function () {
      if (dedupTag && !p.allowDuplicate) {
        var existingDocs = Db_.readTable('Documents');
        for (var i = 0; i < existingDocs.length; i++) {
          var d = existingDocs[i];
          if (d.status === 'ACTIVE' && d.walletMemberId === walletMemberId && d.dedupTag === dedupTag) {
            return {
              duplicateDetected: true,
              existingDocument: {
                docId: d.docId,
                docName: d.docName,
                categoryName: d.categoryName,
                createdAt: d.createdAt
              }
            };
          }
        }
      }

      var docId = Sec_.generateId('doc');
      var now = new Date().toISOString();
      getDocDriveFolder_(docId, true);

      Db_.appendRow('Documents', {
        docId: docId,
        walletMemberId: walletMemberId,
        uploadedByMemberId: ctx.member.memberId,
        docName: docName,
        categoryId: cat.categoryId,
        categoryName: cat.name,
        issueDate: issueDate,
        expiryDate: expiryDate,
        encryptedDetailsJson: '',
        partsJson: '[]',
        dedupTag: dedupTag,
        isFavourite: 'false',
        keyVersion: '1',
        status: 'UPLOADING',
        createdAt: now,
        updatedAt: now
      });

      return {
        duplicateDetected: false,
        docId: docId,
        walletMemberId: walletMemberId
      };
    });
  }

  function uploadDocumentPart(ctx, payload) {
    var p = payload || {};
    var docId = Sec_.sanitizeText(p.docId, 64);
    var doc = findDocumentById(docId);
    if (!doc || doc.status === 'DELETED') {
      throw new Error('Document upload session not found.');
    }
    Auth_.assertCanUploadToWallet(ctx.member, doc.walletMemberId);

    var role = Sec_.sanitizeText(p.role, 24);
    if (role !== 'front' && role !== 'back' && role !== 'page') {
      throw new Error('Invalid document part role.');
    }
    var partId = Sec_.sanitizeText(p.partId || Sec_.generateId('part'), 64);
    var label = Sec_.sanitizeText(p.label || role, 60);

    // Validates "FVENC1" encrypted envelope and verifies SHA-256 of ciphertext
    var validated = Sec_.validateEncryptedBinaryBase64(p.encryptedBase64, p.ciphertextSha256);

    var folder = getDocDriveFolder_(docId, true);
    var fileName = partId + '_' + role + '.fvenc';
    var blob = Utilities.newBlob(validated.bytes, 'application/octet-stream', fileName);
    var driveFile = folder.createFile(blob);
    Db_.setPrivateSharing(driveFile);

    // Read back immediately from Drive and verify SHA-256 matches before acknowledging
    var persistedFile = DriveApp.getFileById(driveFile.getId());
    var persistedBytes = persistedFile.getBlob().getBytes();
    var persistedSha256 = Sec_.sha256BytesHex(persistedBytes);
    if (!Sec_.constantTimeEqual(persistedSha256, validated.sha256) || persistedBytes.length !== validated.byteLength) {
      try {
        persistedFile.setTrashed(true);
      } catch (e) {}
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'ERROR', 'DOCUMENT', docId, 'Drive read-back SHA-256 verification failed during part upload.', 'ERROR');
      throw new Error('Upload verification failed: Drive stored bytes did not match encrypted checksum.');
    }

    return {
      partId: partId,
      role: role,
      label: label,
      driveFileId: driveFile.getId(),
      ciphertextSha256: persistedSha256,
      byteLength: persistedBytes.length,
      uploadedAt: new Date().toISOString(),
      verified: true
    };
  }

  function finalizeDocumentUpload(ctx, payload) {
    var p = payload || {};
    var docId = Sec_.sanitizeText(p.docId, 64);
    var doc = findDocumentById(docId);
    if (!doc || doc.status === 'DELETED') {
      throw new Error('Document record not found for finalization.');
    }
    Auth_.assertCanUploadToWallet(ctx.member, doc.walletMemberId);

    var parts = Array.isArray(p.parts) ? p.parts : [];
    if (parts.length === 0) {
      throw new Error('At least one encrypted document page (Front) is required.');
    }

    // Verify all parts exist in Drive and match declared SHA-256 hashes before marking ACTIVE
    var verifiedParts = [];
    for (var i = 0; i < parts.length; i++) {
      var part = parts[i];
      var file = DriveApp.getFileById(Sec_.sanitizeText(part.driveFileId, 128));
      if (file.isTrashed()) {
        throw new Error('Uploaded file for part "' + part.label + '" is missing or trashed.');
      }
      var bytes = file.getBlob().getBytes();
      var actualSha = Sec_.sha256BytesHex(bytes);
      if (!Sec_.constantTimeEqual(actualSha, String(part.ciphertextSha256 || '').toLowerCase())) {
        throw new Error('Verification failed for part "' + part.label + '" during finalization.');
      }
      verifiedParts.push({
        partId: Sec_.sanitizeText(part.partId, 64),
        role: Sec_.sanitizeText(part.role, 24),
        label: Sec_.sanitizeText(part.label, 60),
        driveFileId: file.getId(),
        ciphertextSha256: actualSha,
        byteLength: bytes.length,
        uploadedAt: Sec_.sanitizeText(part.uploadedAt, 40),
        verified: true
      });
    }

    var encryptedDetailsJson = Sec_.validateAesGcmJsonEnvelope(p.encryptedDetailsJson, 65536);
    var wrappedDeks = Array.isArray(p.wrappedDeks) ? p.wrappedDeks : [];
    if (wrappedDeks.length === 0) {
      throw new Error('At least one RSA-OAEP wrapped DEK for an authorized member is required.');
    }

    return Db_.withLock(function () {
      var now = new Date().toISOString();
      var allMembers = Db_.readTable('FamilyMembers');
      var allPerms = Db_.readTable('Permissions');
      var memberMap = {};
      for (var m = 0; m < allMembers.length; m++) {
        memberMap[allMembers[m].memberId] = allMembers[m];
      }

      var validWrappedDeks = [];
      for (var w = 0; w < wrappedDeks.length; w++) {
        var entry = wrappedDeks[w];
        var targetMember = memberMap[entry.memberId];
        if (!targetMember || targetMember.status === 'REVOKED') continue;
        // Only grant wrapped DEK to members who actually hold wallet access (or Owner / self-uploader)
        var walletPerm = Auth_.getWalletPermission(targetMember, doc.walletMemberId, allPerms);
        if (!walletPerm && targetMember.role !== 'OWNER' && targetMember.memberId !== ctx.member.memberId) {
          continue;
        }
        var validatedDek = Sec_.validateWrappedDek(entry.wrappedDekJson);
        validWrappedDeks.push({
          memberId: targetMember.memberId,
          accessLevel: targetMember.role === 'OWNER' ? 'OWNER' : (walletPerm ? walletPerm.accessLevel : 'VIEW'),
          canDownload: (targetMember.role === 'OWNER' || (walletPerm && walletPerm.canDownload === 'true')) ? 'true' : 'false',
          wrappedDekJson: validatedDek
        });
      }

      if (validWrappedDeks.length === 0) {
        throw new Error('No valid authorized recipients for wrapped document key.');
      }

      var updatedDoc = Db_.updateRowByKey('Documents', 'docId', docId, {
        encryptedDetailsJson: encryptedDetailsJson,
        partsJson: JSON.stringify(verifiedParts),
        status: 'ACTIVE',
        updatedAt: now
      });

      for (var v = 0; v < validWrappedDeks.length; v++) {
        var wd = validWrappedDeks[v];
        Db_.appendRow('Permissions', {
          permissionId: Sec_.generateId('perm'),
          scopeType: 'DOCUMENT',
          targetId: docId,
          memberId: wd.memberId,
          accessLevel: wd.accessLevel,
          canDownload: wd.canDownload,
          canUpload: 'false',
          wrappedDekJson: wd.wrappedDekJson,
          status: 'ACTIVE',
          grantedBy: ctx.member.memberId,
          createdAt: now,
          updatedAt: now
        });
      }

      Db_.logActivity(
        ctx.member.memberId,
        ctx.auth.email,
        'DOCUMENT_UPLOAD',
        'DOCUMENT',
        docId,
        'Uploaded and verified encrypted document "' + updatedDoc.docName + '" (' + verifiedParts.length + ' part(s)).',
        'SUCCESS'
      );

      return {
        document: updatedDoc,
        verifiedPartCount: verifiedParts.length
      };
    });
  }

  function abortDocumentUpload(ctx, docId) {
    var doc = findDocumentById(docId);
    if (!doc) return { aborted: true };
    if (doc.status !== 'UPLOADING') {
      throw new Error('Can only abort in-progress uploads.');
    }
    Auth_.assertCanUploadToWallet(ctx.member, doc.walletMemberId);
    var folder = getDocDriveFolder_(docId, false);
    if (folder) {
      try {
        folder.setTrashed(true);
      } catch (e) {}
    }
    Db_.withLock(function () {
      Db_.deleteRowsMatching('Documents', function (d) { return d.docId === docId && d.status === 'UPLOADING'; });
    });
    return { aborted: true, docId: docId };
  }

  function fetchEncryptedPart(ctx, payload) {
    var p = payload || {};
    var docId = Sec_.sanitizeText(p.docId, 64);
    var partId = Sec_.sanitizeText(p.partId, 64);
    var action = p.action === 'DOWNLOAD' ? 'DOWNLOAD' : 'VIEW';

    var doc = findDocumentById(docId);
    if (!doc || doc.status !== 'ACTIVE') {
      throw new Error('Document not found or unavailable.');
    }
    var perm = Auth_.getDocumentPermission(ctx.member, doc);
    if (!perm) {
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'AUTH_FAILURE', 'DOCUMENT', docId, 'Unauthorized document access attempt.', 'DENIED');
      throw new Error('FORBIDDEN: You do not have permission to access this document.');
    }
    if (action === 'DOWNLOAD' && !perm.canDownload) {
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'AUTH_FAILURE', 'DOCUMENT', docId, 'Unauthorized document download attempt.', 'DENIED');
      throw new Error('FORBIDDEN: Download permission is not granted for your account on this document.');
    }

    var parts = JSON.parse(doc.partsJson || '[]');
    var targetPart = null;
    for (var i = 0; i < parts.length; i++) {
      if (parts[i].partId === partId) {
        targetPart = parts[i];
        break;
      }
    }
    if (!targetPart) {
      throw new Error('Document part not found.');
    }

    var file = DriveApp.getFileById(targetPart.driveFileId);
    if (file.isTrashed()) {
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'ERROR', 'DOCUMENT', docId, 'Encrypted Drive blob missing/trashed for ' + targetPart.label + '.', 'ERROR');
      throw new Error('Encrypted file is missing from Google Drive. Please restore from a verified backup.');
    }
    var bytes = file.getBlob().getBytes();
    var actualSha = Sec_.sha256BytesHex(bytes);
    if (!Sec_.constantTimeEqual(actualSha, targetPart.ciphertextSha256)) {
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'INTEGRITY_ERROR', 'DOCUMENT', docId, 'Ciphertext SHA-256 mismatch detected on ' + targetPart.label + '.', 'ERROR');
      throw new Error('INTEGRITY_CHECK_FAILED: Encrypted file checksum mismatch detected. File may be corrupted.');
    }

    Db_.logActivity(
      ctx.member.memberId,
      ctx.auth.email,
      action === 'DOWNLOAD' ? 'DOCUMENT_DOWNLOAD' : 'DOCUMENT_VIEW',
      'DOCUMENT',
      docId,
      (action === 'DOWNLOAD' ? 'Downloaded' : 'Viewed') + ' encrypted part "' + targetPart.label + '" of "' + doc.docName + '".',
      'SUCCESS'
    );

    return {
      docId: docId,
      partId: partId,
      role: targetPart.role,
      label: targetPart.label,
      ciphertextBase64: Utilities.base64Encode(bytes),
      ciphertextSha256: actualSha,
      wrappedDekJson: perm.wrappedDekJson
    };
  }

  function updateDocument(ctx, payload) {
    var p = payload || {};
    var docId = Sec_.sanitizeText(p.docId, 64);
    var doc = findDocumentById(docId);
    if (!doc || doc.status !== 'ACTIVE') {
      throw new Error('Document not found.');
    }
    var perm = Auth_.getDocumentPermission(ctx.member, doc);
    if (!perm || !perm.canEdit) {
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'AUTH_FAILURE', 'DOCUMENT', docId, 'Unauthorized document edit attempt.', 'DENIED');
      throw new Error('FORBIDDEN: You do not have edit permission for this document.');
    }

    var now = new Date().toISOString();
    var patch = { updatedAt: now };
    if (p.docName !== undefined) {
      var dn = Sec_.sanitizeText(p.docName, 120);
      if (!dn) throw new Error('Document name cannot be empty.');
      patch.docName = dn;
    }
    if (p.categoryId !== undefined) {
      var cat = findCategoryById(Sec_.sanitizeText(p.categoryId, 64));
      if (!cat) throw new Error('Selected category does not exist.');
      patch.categoryId = cat.categoryId;
      patch.categoryName = cat.name;
    }
    if (p.issueDate !== undefined) {
      patch.issueDate = p.issueDate ? Sec_.validateIsoDate(p.issueDate) : '';
    }
    if (p.expiryDate !== undefined) {
      patch.expiryDate = p.expiryDate ? Sec_.validateIsoDate(p.expiryDate) : '';
    }
    if (p.isFavourite !== undefined) {
      patch.isFavourite = p.isFavourite ? 'true' : 'false';
    }
    if (p.encryptedDetailsJson !== undefined) {
      patch.encryptedDetailsJson = Sec_.validateAesGcmJsonEnvelope(p.encryptedDetailsJson, 65536);
    }

    return Db_.withLock(function () {
      var updated = Db_.updateRowByKey('Documents', 'docId', docId, patch);
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'DOCUMENT_EDIT', 'DOCUMENT', docId, 'Updated document "' + updated.docName + '".', 'SUCCESS');
      return updated;
    });
  }

  function rotateDocumentEncryption(ctx, payload) {
    var p = payload || {};
    var docId = Sec_.sanitizeText(p.docId, 64);
    var doc = findDocumentById(docId);
    if (!doc || doc.status !== 'ACTIVE') throw new Error('Document not found.');
    var perm = Auth_.getDocumentPermission(ctx.member, doc);
    if (!perm || !perm.canEdit) {
      throw new Error('FORBIDDEN: Only authorized editors or Owner can rotate document encryption keys.');
    }

    var oldParts = JSON.parse(doc.partsJson || '[]');
    var newParts = Array.isArray(p.newParts) ? p.newParts : [];
    if (newParts.length === 0) throw new Error('New encrypted parts are required for key rotation.');

    // Verify all replacement Drive files BEFORE modifying metadata or deleting old blobs
    var verifiedNewParts = [];
    for (var i = 0; i < newParts.length; i++) {
      var part = newParts[i];
      var file = DriveApp.getFileById(Sec_.sanitizeText(part.driveFileId, 128));
      if (file.isTrashed()) throw new Error('Replacement encrypted blob is missing.');
      var bytes = file.getBlob().getBytes();
      var sha = Sec_.sha256BytesHex(bytes);
      if (!Sec_.constantTimeEqual(sha, String(part.ciphertextSha256 || '').toLowerCase())) {
        throw new Error('Replacement blob checksum mismatch during key rotation.');
      }
      verifiedNewParts.push({
        partId: Sec_.sanitizeText(part.partId, 64),
        role: Sec_.sanitizeText(part.role, 24),
        label: Sec_.sanitizeText(part.label, 60),
        driveFileId: file.getId(),
        ciphertextSha256: sha,
        byteLength: bytes.length,
        uploadedAt: Sec_.sanitizeText(part.uploadedAt, 40),
        verified: true
      });
    }

    var encryptedDetailsJson = Sec_.validateAesGcmJsonEnvelope(p.encryptedDetailsJson, 65536);
    var wrappedDeks = Array.isArray(p.wrappedDeks) ? p.wrappedDeks : [];
    var nextVersion = Number(doc.keyVersion || 1) + 1;

    var result = Db_.withLock(function () {
      var now = new Date().toISOString();
      var allMembers = Db_.readTable('FamilyMembers');
      var allPerms = Db_.readTable('Permissions');
      var memberMap = {};
      for (var m = 0; m < allMembers.length; m++) {
        memberMap[allMembers[m].memberId] = allMembers[m];
      }

      var validDeks = [];
      for (var w = 0; w < wrappedDeks.length; w++) {
        var entry = wrappedDeks[w];
        var tm = memberMap[entry.memberId];
        if (!tm || tm.status !== 'ACTIVE') continue;
        var wp = Auth_.getWalletPermission(tm, doc.walletMemberId, allPerms);
        if (!wp && tm.role !== 'OWNER') continue;
        validDeks.push({
          memberId: tm.memberId,
          accessLevel: tm.role === 'OWNER' ? 'OWNER' : wp.accessLevel,
          canDownload: (tm.role === 'OWNER' || wp.canDownload === 'true') ? 'true' : 'false',
          wrappedDekJson: Sec_.validateWrappedDek(entry.wrappedDekJson)
        });
      }
      if (validDeks.length === 0) throw new Error('Key rotation must include at least one valid authorized recipient.');

      Db_.deleteRowsMatching('Permissions', function (permRow) {
        return permRow.scopeType === 'DOCUMENT' && permRow.targetId === docId;
      });
      for (var v = 0; v < validDeks.length; v++) {
        Db_.appendRow('Permissions', {
          permissionId: Sec_.generateId('perm'),
          scopeType: 'DOCUMENT',
          targetId: docId,
          memberId: validDeks[v].memberId,
          accessLevel: validDeks[v].accessLevel,
          canDownload: validDeks[v].canDownload,
          canUpload: 'false',
          wrappedDekJson: validDeks[v].wrappedDekJson,
          status: 'ACTIVE',
          grantedBy: ctx.member.memberId,
          createdAt: now,
          updatedAt: now
        });
      }

      var updated = Db_.updateRowByKey('Documents', 'docId', docId, {
        encryptedDetailsJson: encryptedDetailsJson,
        partsJson: JSON.stringify(verifiedNewParts),
        keyVersion: String(nextVersion),
        updatedAt: now
      });

      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'KEY_ROTATION', 'DOCUMENT', docId, 'Rotated DEK (v' + nextVersion + ') and re-encrypted "' + doc.docName + '".', 'SUCCESS');
      return updated;
    });

    // Only after new parts and metadata are verified & committed, trash old Drive files
    var newIdSet = {};
    for (var n = 0; n < verifiedNewParts.length; n++) newIdSet[verifiedNewParts[n].driveFileId] = true;
    for (var o = 0; o < oldParts.length; o++) {
      if (!newIdSet[oldParts[o].driveFileId]) {
        try {
          DriveApp.getFileById(oldParts[o].driveFileId).setTrashed(true);
        } catch (e) {}
      }
    }

    return result;
  }

  function deleteDocument(ctx, docId) {
    var cleanId = Sec_.sanitizeText(docId, 64);
    var doc = findDocumentById(cleanId);
    if (!doc || doc.status === 'DELETED') {
      throw new Error('Document not found.');
    }
    var perm = Auth_.getDocumentPermission(ctx.member, doc);
    if (!perm || !perm.canDelete) {
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'AUTH_FAILURE', 'DOCUMENT', cleanId, 'Unauthorized document deletion attempt.', 'DENIED');
      throw new Error('FORBIDDEN: You do not have permission to delete this document.');
    }

    Db_.withLock(function () {
      var now = new Date().toISOString();
      Db_.updateRowByKey('Documents', 'docId', cleanId, {
        status: 'DELETED',
        updatedAt: now
      });
      Db_.deleteRowsMatching('Permissions', function (p) {
        return p.scopeType === 'DOCUMENT' && p.targetId === cleanId;
      });
    });

    var folder = getDocDriveFolder_(cleanId, false);
    if (folder) {
      try {
        folder.setTrashed(true);
      } catch (e) {}
    }

    Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'DOCUMENT_DELETE', 'DOCUMENT', cleanId, 'Deleted document "' + doc.docName + '" and trashed encrypted Drive blobs.', 'SUCCESS');
    return { deleted: true, docId: cleanId };
  }

  function syncWrappedKeys(ctx, wrappedEntries) {
    var entries = Array.isArray(wrappedEntries) ? wrappedEntries : [];
    var now = new Date().toISOString();
    return Db_.withLock(function () {
      var allDocs = Db_.readTable('Documents');
      var allMembers = Db_.readTable('FamilyMembers');
      var allPerms = Db_.readTable('Permissions');
      var docMap = {};
      for (var d = 0; d < allDocs.length; d++) docMap[allDocs[d].docId] = allDocs[d];
      var memberMap = {};
      for (var m = 0; m < allMembers.length; m++) memberMap[allMembers[m].memberId] = allMembers[m];

      var added = 0;
      for (var i = 0; i < entries.length; i++) {
        var e = entries[i];
        var doc = docMap[e.docId];
        var targetMember = memberMap[e.memberId];
        if (!doc || doc.status !== 'ACTIVE' || !targetMember || targetMember.status !== 'ACTIVE') continue;

        // Caller must hold edit/owner permission on this document
        var callerPerm = Auth_.getDocumentPermission(ctx.member, doc, allPerms);
        if (!callerPerm || !callerPerm.canEdit) continue;

        // Target member must hold active wallet permission on doc.walletMemberId
        var targetWalletPerm = Auth_.getWalletPermission(targetMember, doc.walletMemberId, allPerms);
        if (!targetWalletPerm && targetMember.role !== 'OWNER') continue;

        var validatedDek = Sec_.validateWrappedDek(e.wrappedDekJson);
        // Remove stale doc key row for this (docId, memberId) if present
        Db_.deleteRowsMatching('Permissions', function (perm) {
          return perm.scopeType === 'DOCUMENT' && perm.targetId === doc.docId && perm.memberId === targetMember.memberId;
        });

        Db_.appendRow('Permissions', {
          permissionId: Sec_.generateId('perm'),
          scopeType: 'DOCUMENT',
          targetId: doc.docId,
          memberId: targetMember.memberId,
          accessLevel: targetMember.role === 'OWNER' ? 'OWNER' : targetWalletPerm.accessLevel,
          canDownload: (targetMember.role === 'OWNER' || targetWalletPerm.canDownload === 'true') ? 'true' : 'false',
          canUpload: 'false',
          wrappedDekJson: validatedDek,
          status: 'ACTIVE',
          grantedBy: ctx.member.memberId,
          createdAt: now,
          updatedAt: now
        });
        added++;
      }

      if (added > 0) {
        Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'KEY_WRAP', 'PERMISSIONS', '', 'Synced ' + added + ' wrapped document key(s) for newly authorized members.', 'SUCCESS');
      }
      return { syncedCount: added };
    });
  }

  return {
    saveAvatarFile: saveAvatarFile,
    getAvatarData: getAvatarData,
    findDocumentById: findDocumentById,
    findCategoryById: findCategoryById,
    beginDocumentUpload: beginDocumentUpload,
    uploadDocumentPart: uploadDocumentPart,
    finalizeDocumentUpload: finalizeDocumentUpload,
    abortDocumentUpload: abortDocumentUpload,
    fetchEncryptedPart: fetchEncryptedPart,
    updateDocument: updateDocument,
    rotateDocumentEncryption: rotateDocumentEncryption,
    deleteDocument: deleteDocument,
    syncWrappedKeys: syncWrappedKeys
  };
})();
