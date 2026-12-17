/**
 * Backup.gs
 * Automated scheduled backups, encrypted backup archive creation, SHA-256 verification,
 * non-destructive restore testing, safe verify-before-delete restoration, and trigger setup.
 *
 * Security & Integrity notes:
 * - All stored document blobs inside backup archives remain AES-256-GCM encrypted client-side.
 * - All wrapped private keys, wrapped DEKs, and encryptedDetails remain encrypted.
 * - Never claims data loss is impossible; always verifies backup archives after writing.
 * - Never deletes or overwrites an existing live file until the replacement is written and verified.
 */

var Backup_ = (function () {
  function canonicalJson_(obj) {
    return JSON.stringify(obj);
  }

  function findBackupRecord_(backupId) {
    var rows = Db_.readTable('BackupRecords');
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].backupId === backupId) return rows[i];
    }
    return null;
  }

  function buildManifestAndBlobs_(backupId, backupType, createdBy) {
    var snapshot = Db_.snapshotAllTables();
    var docs = snapshot.Documents || [];
    var filesMeta = [];
    var zipBlobs = [];
    var activeDocCount = 0;
    var integrityIssues = [];

    for (var i = 0; i < docs.length; i++) {
      var doc = docs[i];
      if (doc.status !== 'ACTIVE') continue;
      activeDocCount++;
      var parts = [];
      try {
        parts = JSON.parse(doc.partsJson || '[]');
      } catch (e) {
        integrityIssues.push('Corrupt partsJson on ' + doc.docId);
        continue;
      }

      for (var p = 0; p < parts.length; p++) {
        var part = parts[p];
        try {
          var driveFile = DriveApp.getFileById(part.driveFileId);
          if (driveFile.isTrashed()) {
            integrityIssues.push('Missing/trashed Drive blob for ' + doc.docName + ' (' + part.label + ')');
            continue;
          }
          var blob = driveFile.getBlob();
          var bytes = blob.getBytes();
          var sha = Sec_.sha256BytesHex(bytes);
          if (!Sec_.constantTimeEqual(sha, part.ciphertextSha256)) {
            integrityIssues.push('SHA-256 mismatch on ' + doc.docName + ' (' + part.label + ')');
            continue;
          }
          var archivePath = 'encrypted_docs/' + doc.docId + '/' + part.partId + '.fvenc';
          zipBlobs.push(Utilities.newBlob(bytes, 'application/octet-stream', archivePath));
          filesMeta.push({
            docId: doc.docId,
            partId: part.partId,
            role: part.role,
            label: part.label,
            driveFileId: part.driveFileId,
            archivePath: archivePath,
            ciphertextSha256: sha,
            byteLength: bytes.length
          });
        } catch (err) {
          integrityIssues.push('Error reading ' + doc.docId + '/' + part.partId + ': ' + err.message);
        }
      }
    }

    var manifestBody = {
      version: 1,
      backupId: backupId,
      backupType: backupType,
      createdAt: new Date().toISOString(),
      createdBy: createdBy,
      integrityIssuesAtCreation: integrityIssues,
      tables: {
        FamilyMembers: snapshot.FamilyMembers || [],
        Documents: snapshot.Documents || [],
        Categories: snapshot.Categories || [],
        Permissions: snapshot.Permissions || [],
        Invitations: snapshot.Invitations || [],
        ActivityLogs: (snapshot.ActivityLogs || []).slice(-500)
      },
      files: filesMeta
    };

    var manifestSha256 = Sec_.sha256Hex(canonicalJson_(manifestBody));
    var manifestFull = {
      manifestSha256: manifestSha256,
      payload: manifestBody
    };
    zipBlobs.push(Utilities.newBlob(JSON.stringify(manifestFull, null, 2), 'application/json', 'manifest.json'));

    return {
      zipBlobs: zipBlobs,
      manifestFull: manifestFull,
      manifestSha256: manifestSha256,
      activeDocCount: activeDocCount,
      partCount: filesMeta.length,
      integrityIssues: integrityIssues
    };
  }

  function createAndVerifyBackup(backupType, actorMemberId, actorEmail) {
    if (!Db_.isInitialized()) {
      throw new Error('Family Vault is not initialized.');
    }

    var ids = Db_.getIds();
    var backupId = Sec_.generateId('bkp');
    var stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    var fileName = 'FamilyVault_Backup_' + stamp + '_' + backupId.slice(-6) + '.zip';

    var built = buildManifestAndBlobs_(backupId, backupType, actorEmail || 'SYSTEM');
    var zipBlob = Utilities.zip(built.zipBlobs, fileName);
    var primaryFolder = DriveApp.getFolderById(ids.backupsFolderId);
    var primaryFile = primaryFolder.createFile(zipBlob);
    Db_.setPrivateSharing(primaryFile);

    var savedBytes = DriveApp.getFileById(primaryFile.getId()).getBlob().getBytes();
    var archiveSha256 = Sec_.sha256BytesHex(savedBytes);

    var secondaryFileId = '';
    if (ids.secondaryBackupFolderId) {
      try {
        var secFolder = DriveApp.getFolderById(ids.secondaryBackupFolderId);
        var secCopy = secFolder.createFile(Utilities.newBlob(savedBytes, 'application/zip', fileName));
        Db_.setPrivateSharing(secCopy);
        var secBytes = DriveApp.getFileById(secCopy.getId()).getBlob().getBytes();
        if (Sec_.constantTimeEqual(Sec_.sha256BytesHex(secBytes), archiveSha256)) {
          secondaryFileId = secCopy.getId();
        } else {
          secCopy.setTrashed(true);
        }
      } catch (secErr) {
        Db_.logActivity(actorMemberId, actorEmail, 'ERROR', 'BACKUP', backupId, 'Secondary backup folder copy failed: ' + secErr.message, 'ERROR');
      }
    }

    var verification = verifyZipBytes_(savedBytes, built.manifestSha256);
    var verificationStatus = (verification.valid && built.integrityIssues.length === 0) ? 'VERIFIED' : 'FAILED';
    var notes = built.integrityIssues.length > 0
      ? ('Integrity warnings: ' + built.integrityIssues.join('; '))
      : (verification.valid ? 'Archive and all encrypted document checksums verified.' : verification.reason);

    var record = {
      backupId: backupId,
      backupType: backupType,
      driveFileId: primaryFile.getId(),
      driveFolderId: ids.backupsFolderId,
      secondaryDriveFileId: secondaryFileId,
      fileName: fileName,
      manifestSha256: built.manifestSha256,
      archiveSha256: archiveSha256,
      documentCount: String(built.activeDocCount),
      partCount: String(built.partCount),
      byteSize: String(savedBytes.length),
      verificationStatus: verificationStatus,
      restoreTestedAt: '',
      restoreTestStatus: 'NOT_TESTED',
      notes: Sec_.sanitizeText(notes, 400),
      createdBy: actorEmail || 'SYSTEM',
      createdAt: new Date().toISOString()
    };

    Db_.withLock(function () {
      Db_.appendRow('BackupRecords', record);
    });

    Db_.logActivity(
      actorMemberId || 'SYSTEM',
      actorEmail || 'system',
      'BACKUP_CREATED',
      'BACKUP',
      backupId,
      'Created ' + backupType + ' backup (' + built.activeDocCount + ' docs, ' + built.partCount + ' encrypted blobs) — ' + verificationStatus + '.',
      verificationStatus === 'VERIFIED' ? 'SUCCESS' : 'ERROR'
    );

    return record;
  }

  function verifyZipBytes_(zipBytes, expectedManifestSha) {
    try {
      var entries = Utilities.unzip(Utilities.newBlob(zipBytes, 'application/zip', 'verify.zip'));
      var entryMap = {};
      for (var i = 0; i < entries.length; i++) {
        entryMap[entries[i].getName()] = entries[i];
      }
      var manifestBlob = entryMap['manifest.json'];
      if (!manifestBlob) {
        return { valid: false, reason: 'manifest.json missing from backup archive.' };
      }
      var manifestFull = JSON.parse(manifestBlob.getDataAsString('UTF-8'));
      var actualManifestSha = Sec_.sha256Hex(canonicalJson_(manifestFull.payload));
      if (!Sec_.constantTimeEqual(actualManifestSha, manifestFull.manifestSha256)) {
        return { valid: false, reason: 'Backup manifest internal SHA-256 mismatch.' };
      }
      if (expectedManifestSha && !Sec_.constantTimeEqual(actualManifestSha, expectedManifestSha)) {
        return { valid: false, reason: 'Backup manifest SHA-256 does not match BackupRecords.' };
      }

      var files = (manifestFull.payload && manifestFull.payload.files) || [];
      for (var f = 0; f < files.length; f++) {
        var meta = files[f];
        var blob = entryMap[meta.archivePath];
        if (!blob) {
          return { valid: false, reason: 'Missing encrypted file in archive: ' + meta.archivePath };
        }
        var bytes = blob.getBytes();
        var sha = Sec_.sha256BytesHex(bytes);
        if (!Sec_.constantTimeEqual(sha, meta.ciphertextSha256)) {
          return { valid: false, reason: 'SHA-256 mismatch in archive for ' + meta.archivePath };
        }
      }
      return { valid: true, manifestFull: manifestFull, entryMap: entryMap, verifiedFiles: files.length };
    } catch (e) {
      return { valid: false, reason: 'Archive parse/unzip error: ' + e.message };
    }
  }

  function verifyBackupRecord(ctx, backupId) {
    var rec = findBackupRecord_(Sec_.sanitizeText(backupId, 64));
    if (!rec) throw new Error('Backup record not found.');

    var file = DriveApp.getFileById(rec.driveFileId);
    if (file.isTrashed()) {
      Db_.updateRowByKey('BackupRecords', 'backupId', rec.backupId, {
        verificationStatus: 'FAILED',
        notes: 'Primary backup archive is missing or trashed in Drive.'
      });
      throw new Error('Backup archive file is missing or trashed.');
    }

    var bytes = file.getBlob().getBytes();
    var actualArchiveSha = Sec_.sha256BytesHex(bytes);
    if (!Sec_.constantTimeEqual(actualArchiveSha, rec.archiveSha256)) {
      Db_.updateRowByKey('BackupRecords', 'backupId', rec.backupId, {
        verificationStatus: 'FAILED',
        notes: 'Archive file SHA-256 mismatch against stored record.'
      });
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'ERROR', 'BACKUP', rec.backupId, 'Backup verification failed: archive SHA-256 mismatch.', 'ERROR');
      throw new Error('Backup archive SHA-256 mismatch! File may be corrupted.');
    }

    var res = verifyZipBytes_(bytes, rec.manifestSha256);
    var status = res.valid ? 'VERIFIED' : 'FAILED';
    var note = res.valid ? ('Verified ' + res.verifiedFiles + ' encrypted document blobs and manifest SHA-256.') : res.reason;

    var updated = Db_.withLock(function () {
      return Db_.updateRowByKey('BackupRecords', 'backupId', rec.backupId, {
        verificationStatus: status,
        notes: Sec_.sanitizeText(note, 400)
      });
    });

    Db_.logActivity(
      ctx.member.memberId,
      ctx.auth.email,
      'BACKUP_VERIFIED',
      'BACKUP',
      rec.backupId,
      'Backup verification ' + status + ': ' + note,
      res.valid ? 'SUCCESS' : 'ERROR'
    );

    return {
      record: updated,
      valid: res.valid,
      verifiedFiles: res.verifiedFiles || 0,
      reason: res.reason || ''
    };
  }

  function testRestoreBackup(ctx, backupId) {
    var rec = findBackupRecord_(Sec_.sanitizeText(backupId, 64));
    if (!rec) throw new Error('Backup record not found.');

    var file = DriveApp.getFileById(rec.driveFileId);
    if (file.isTrashed()) throw new Error('Backup file is missing or trashed.');
    var bytes = file.getBlob().getBytes();
    if (!Sec_.constantTimeEqual(Sec_.sha256BytesHex(bytes), rec.archiveSha256)) {
      throw new Error('Backup archive failed outer SHA-256 check during restore test.');
    }

    var res = verifyZipBytes_(bytes, rec.manifestSha256);
    if (!res.valid) {
      Db_.withLock(function () {
        Db_.updateRowByKey('BackupRecords', 'backupId', rec.backupId, {
          restoreTestedAt: new Date().toISOString(),
          restoreTestStatus: 'FAILED',
          notes: Sec_.sanitizeText('Restore test failed: ' + res.reason, 400)
        });
      });
      throw new Error('Restore test failed: ' + res.reason);
    }

    // Compare archive contents against live Drive blobs non-destructively
    var files = (res.manifestFull.payload && res.manifestFull.payload.files) || [];
    var missingInLive = 0;
    var corruptedInLive = 0;
    var healthyInLive = 0;

    for (var i = 0; i < files.length; i++) {
      var meta = files[i];
      try {
        var liveFile = DriveApp.getFileById(meta.driveFileId);
        if (liveFile.isTrashed()) {
          missingInLive++;
        } else {
          var liveSha = Sec_.sha256BytesHex(liveFile.getBlob().getBytes());
          if (Sec_.constantTimeEqual(liveSha, meta.ciphertextSha256)) {
            healthyInLive++;
          } else {
            corruptedInLive++;
          }
        }
      } catch (e) {
        missingInLive++;
      }
    }

    var now = new Date().toISOString();
    var updated = Db_.withLock(function () {
      return Db_.updateRowByKey('BackupRecords', 'backupId', rec.backupId, {
        verificationStatus: 'VERIFIED',
        restoreTestedAt: now,
        restoreTestStatus: 'PASSED',
        notes: 'Restore test PASSED (' + files.length + ' archived blobs verified; live: ' + healthyInLive + ' healthy, ' + missingInLive + ' missing, ' + corruptedInLive + ' mismatched).'
      });
    });

    Db_.logActivity(
      ctx.member.memberId,
      ctx.auth.email,
      'RESTORE_TESTED',
      'BACKUP',
      rec.backupId,
      'Non-destructive restore test passed for ' + files.length + ' encrypted blobs.',
      'SUCCESS'
    );

    return {
      passed: true,
      record: updated,
      summary: {
        archivedDocuments: ((res.manifestFull.payload.tables && res.manifestFull.payload.tables.Documents) || []).filter(function (d) { return d.status === 'ACTIVE'; }).length,
        archivedBlobsVerified: files.length,
        liveHealthy: healthyInLive,
        liveMissing: missingInLive,
        liveCorrupted: corruptedInLive
      }
    };
  }

  function restoreFromBackup(ctx, backupId) {
    var rec = findBackupRecord_(Sec_.sanitizeText(backupId, 64));
    if (!rec) throw new Error('Backup record not found.');

    var file = DriveApp.getFileById(rec.driveFileId);
    if (file.isTrashed()) throw new Error('Backup archive missing from Drive.');
    var bytes = file.getBlob().getBytes();
    if (!Sec_.constantTimeEqual(Sec_.sha256BytesHex(bytes), rec.archiveSha256)) {
      throw new Error('Cannot restore: backup archive SHA-256 verification failed.');
    }

    var res = verifyZipBytes_(bytes, rec.manifestSha256);
    if (!res.valid) {
      throw new Error('Cannot restore from corrupted backup: ' + res.reason);
    }

    var payload = res.manifestFull.payload;
    var ids = Db_.getIds();
    var docsRoot = DriveApp.getFolderById(ids.docsFolderId);

    // Step 1: Write and verify any missing or damaged encrypted blobs in Drive BEFORE touching metadata
    var filesMeta = payload.files || [];
    var replacementDriveIdMap = {}; // oldDriveFileId -> verifiedDriveFileId
    var restoredBlobCount = 0;

    for (var i = 0; i < filesMeta.length; i++) {
      var meta = filesMeta[i];
      var needsRestore = false;
      try {
        var existingFile = DriveApp.getFileById(meta.driveFileId);
        if (existingFile.isTrashed()) {
          needsRestore = true;
        } else {
          var existingSha = Sec_.sha256BytesHex(existingFile.getBlob().getBytes());
          if (!Sec_.constantTimeEqual(existingSha, meta.ciphertextSha256)) {
            needsRestore = true;
          } else {
            replacementDriveIdMap[meta.driveFileId] = meta.driveFileId;
          }
        }
      } catch (e) {
        needsRestore = true;
      }

      if (needsRestore) {
        var zipEntry = res.entryMap[meta.archivePath];
        var docFolderIt = docsRoot.getFoldersByName(meta.docId);
        var docFolder = docFolderIt.hasNext() ? docFolderIt.next() : docsRoot.createFolder(meta.docId);
        Db_.setPrivateSharing(docFolder);

        var restoredFile = docFolder.createFile(
          Utilities.newBlob(zipEntry.getBytes(), 'application/octet-stream', meta.partId + '_' + meta.role + '_restored.fvenc')
        );
        Db_.setPrivateSharing(restoredFile);

        // Verify restored file SHA-256 before moving on
        var verifiedBytes = DriveApp.getFileById(restoredFile.getId()).getBlob().getBytes();
        if (!Sec_.constantTimeEqual(Sec_.sha256BytesHex(verifiedBytes), meta.ciphertextSha256)) {
          restoredFile.setTrashed(true);
          throw new Error('Restored Drive file verification failed for ' + meta.docId + '/' + meta.partId);
        }
        replacementDriveIdMap[meta.driveFileId] = restoredFile.getId();
        restoredBlobCount++;
      }
    }

    // Step 2: Update Document partsJson with verified Drive file IDs and restore tables atomically
    var restoredDocs = (payload.tables.Documents || []).map(function (doc) {
      if (doc.partsJson) {
        var parts = JSON.parse(doc.partsJson);
        for (var p = 0; p < parts.length; p++) {
          if (replacementDriveIdMap[parts[p].driveFileId]) {
            parts[p].driveFileId = replacementDriveIdMap[parts[p].driveFileId];
          }
        }
        doc.partsJson = JSON.stringify(parts);
      }
      return doc;
    });

    Db_.withLock(function () {
      Db_.replaceTableRows('Categories', payload.tables.Categories || []);
      Db_.replaceTableRows('FamilyMembers', payload.tables.FamilyMembers || []);
      Db_.replaceTableRows('Documents', restoredDocs);
      Db_.replaceTableRows('Permissions', payload.tables.Permissions || []);
    });

    Db_.logActivity(
      ctx.member.memberId,
      ctx.auth.email,
      'RECOVERY_RESTORE',
      'BACKUP',
      rec.backupId,
      'Restored vault metadata and ' + restoredBlobCount + ' missing/corrupted encrypted file(s) from verified backup ' + rec.fileName + '.',
      'SUCCESS'
    );

    return {
      restored: true,
      backupId: rec.backupId,
      restoredBlobs: restoredBlobCount,
      restoredDocuments: restoredDocs.filter(function (d) { return d.status === 'ACTIVE'; }).length
    };
  }

  function exportEncryptedBackupPackage(ctx) {
    // Returns all encrypted documents, metadata, and manifest JSON so the Owner's browser
    // can optionally wrap the entire bundle with AES-256-GCM + RSA-OAEP for offline download.
    var backupId = Sec_.generateId('exp');
    var built = buildManifestAndBlobs_(backupId, 'CLIENT_EXPORT', ctx.auth.email);
    var encodedFiles = [];
    for (var i = 0; i < built.zipBlobs.length; i++) {
      var b = built.zipBlobs[i];
      if (b.getName() !== 'manifest.json') {
        encodedFiles.push({
          archivePath: b.getName(),
          base64: Utilities.base64Encode(b.getBytes())
        });
      }
    }
    Db_.logActivity(
      ctx.member.memberId,
      ctx.auth.email,
      'BACKUP_CREATED',
      'BACKUP',
      backupId,
      'Exported encrypted backup package for client-side RSA-OAEP/AES-256-GCM sealing.',
      'SUCCESS'
    );
    return {
      backupId: backupId,
      manifest: built.manifestFull,
      encryptedFiles: encodedFiles
    };
  }

  function configureBackupSettings(ctx, payload) {
    var p = payload || {};
    var schedule = p.schedule === 'WEEKLY' ? 'WEEKLY' : (p.schedule === 'OFF' ? 'OFF' : 'DAILY');
    var secondaryFolderId = Sec_.sanitizeText(p.secondaryBackupFolderId || '', 128);

    if (secondaryFolderId) {
      var folder = DriveApp.getFolderById(secondaryFolderId);
      if (folder.isTrashed()) throw new Error('Secondary backup folder is trashed.');
      var ids = Db_.getIds();
      if (secondaryFolderId === ids.backupsFolderId || secondaryFolderId === ids.docsFolderId) {
        throw new Error('Secondary backup folder must be separate from primary storage folders.');
      }
    }

    Db_.setSecondaryBackupFolderId(secondaryFolderId);
    Db_.setBackupSchedule(schedule);

    // Replace existing scheduled backup triggers
    var existing = ScriptApp.getProjectTriggers();
    for (var i = 0; i < existing.length; i++) {
      if (existing[i].getHandlerFunction() === 'runScheduledBackup') {
        ScriptApp.deleteTrigger(existing[i]);
      }
    }

    if (schedule === 'DAILY') {
      ScriptApp.newTrigger('runScheduledBackup').timeBased().everyDays(1).atHour(2).create();
    } else if (schedule === 'WEEKLY') {
      ScriptApp.newTrigger('runScheduledBackup').timeBased().onWeekDay(ScriptApp.WeekDay.SUNDAY).atHour(2).create();
    }

    Db_.logActivity(
      ctx.member.memberId,
      ctx.auth.email,
      'BACKUP_CONFIG',
      'BACKUP',
      '',
      'Updated automated backup schedule to ' + schedule + (secondaryFolderId ? ' with separate secondary Drive folder.' : '.'),
      'SUCCESS'
    );

    return {
      schedule: schedule,
      secondaryBackupFolderId: secondaryFolderId
    };
  }

  function isAuthorizedTriggerEvent_(e) {
    if (!e || !e.triggerUid) return false;
    var triggers = ScriptApp.getProjectTriggers();
    for (var i = 0; i < triggers.length; i++) {
      if (triggers[i].getUniqueId() === e.triggerUid && triggers[i].getHandlerFunction() === 'runScheduledBackup') {
        return true;
      }
    }
    return false;
  }

  function handleScheduledTrigger(e) {
    var authorizedByTrigger = isAuthorizedTriggerEvent_(e);
    if (!authorizedByTrigger) {
      // Only allow manual trigger execution if called by authenticated Owner
      Auth_.requireOwner({});
    }
    if (!Db_.isInitialized()) return { skipped: true, reason: 'Vault not initialized' };
    return createAndVerifyBackup('SCHEDULED', 'TRIGGER', 'scheduled-trigger');
  }

  function listBackups() {
    var rows = Db_.readTable('BackupRecords');
    rows.sort(function (a, b) { return a.createdAt < b.createdAt ? 1 : -1; });
    return rows;
  }

  return {
    createAndVerifyBackup: createAndVerifyBackup,
    verifyBackupRecord: verifyBackupRecord,
    testRestoreBackup: testRestoreBackup,
    restoreFromBackup: restoreFromBackup,
    exportEncryptedBackupPackage: exportEncryptedBackupPackage,
    configureBackupSettings: configureBackupSettings,
    handleScheduledTrigger: handleScheduledTrigger,
    listBackups: listBackups
  };
})();
