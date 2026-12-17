/**
 * Code.gs
 * Google Apps Script Web App entrypoint, HTML template loader, and
 * authenticated server-side API endpoints for Family Vault.
 *
 * Security notes:
 * - All public `api*` functions verify Google identity & RBAC server-side before reading or mutating data.
 * - Never exposes OAuth access tokens to the browser.
 * - Only exposes `api*` endpoints and `runScheduledBackup` (trigger-verified) in the global namespace.
 */

function doGet(e) {
  var rawInvite = (e && e.parameter && e.parameter.invite) ? String(e.parameter.invite) : '';
  var safeInvite = Sec_.validateInviteTokenFormat(rawInvite);

  var template = HtmlService.createTemplateFromFile('Index');
  template.bootInviteToken = safeInvite;

  return template
    .evaluate()
    .setTitle('Family Vault — Secure Digital Document Wallet')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1, maximum-scale=5')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.DEFAULT);
}

function include(filename) {
  return HtmlService.createHtmlOutputFromFile(filename).getContent();
}

/**
 * Scheduled backup trigger entrypoint. Verifies either an authentic registered
 * Apps Script trigger UID or an authenticated Vault OWNER.
 */
function runScheduledBackup(e) {
  return Backup_.handleScheduledTrigger(e);
}

/**
 * Bootstraps the application state strictly scoped to the verified caller.
 */
function apiBootstrapApp(request) {
  var req = request || {};
  var inviteToken = Sec_.validateInviteTokenFormat(req.inviteToken || '');
  var authCtx = Auth_.resolveAuthContext(req);

  if (!authCtx.authenticated) {
    return {
      status: authCtx.code,
      oauthClientId: authCtx.oauthClientId || '',
      message: authCtx.message,
      invitePresent: !!inviteToken
    };
  }

  if (!Db_.isInitialized()) {
    if (authCtx.isScriptOwner) {
      return {
        status: 'OWNER_SETUP_REQUIRED',
        email: authCtx.email,
        sessionToken: authCtx.sessionToken || '',
        oauthClientId: authCtx.oauthClientId || ''
      };
    }
    return {
      status: 'VAULT_NOT_INITIALIZED',
      email: authCtx.email,
      message: 'Family Vault has not been initialized by the Owner yet.'
    };
  }

  var existingMember = Auth_.findMemberByEmail(authCtx.email);
  if (inviteToken && (!existingMember || existingMember.status === 'PENDING_INVITE')) {
    var inviteCheck = Sharing_.validateInvitationForUser(inviteToken, authCtx.email);
    if (inviteCheck.valid) {
      return {
        status: 'INVITE_READY',
        email: authCtx.email,
        sessionToken: authCtx.sessionToken || '',
        invite: inviteCheck
      };
    }
    return {
      status: inviteCheck.code,
      email: authCtx.email,
      sessionToken: authCtx.sessionToken || '',
      message: inviteCheck.message,
      expectedEmailHint: inviteCheck.expectedEmailHint || ''
    };
  }

  var ctx = Auth_.requireActiveMember(req);
  var now = new Date().toISOString();

  if (req.isInitialLogin) {
    Db_.withLock(function () {
      Db_.updateRowByKey('FamilyMembers', 'memberId', ctx.member.memberId, {
        lastLoginAt: now
      });
    });
    Db_.logActivity(
      ctx.member.memberId,
      ctx.auth.email,
      'LOGIN',
      'SESSION',
      ctx.member.memberId,
      'Signed in via ' + ctx.auth.authMethod + '.',
      'SUCCESS'
    );
  }

  var allMembers = Db_.readTable('FamilyMembers');
  var allCategories = Db_.readTable('Categories');
  var allDocs = Db_.readTable('Documents');
  var allPerms = Db_.readTable('Permissions');
  var allLogs = Db_.readTable('ActivityLogs');

  allCategories.sort(function (a, b) {
    return (parseInt(a.sortOrder, 10) || 999) - (parseInt(b.sortOrder, 10) || 999);
  });

  // Determine which wallets and documents this user is authorized to see
  var authorizedMemberIds = {};
  authorizedMemberIds[ctx.member.memberId] = true;

  var sanitizedMembers = [];
  var walletPermissionsForUi = [];
  for (var m = 0; m < allMembers.length; m++) {
    var mem = allMembers[m];
    if (mem.status === 'REVOKED' && ctx.member.role !== 'OWNER') continue;

    var wPerm = Auth_.getWalletPermission(ctx.member, mem.memberId, allPerms);
    if (ctx.member.role === 'OWNER' || wPerm || mem.memberId === ctx.member.memberId) {
      authorizedMemberIds[mem.memberId] = true;
      sanitizedMembers.push(Auth_.sanitizeMemberForClient(mem, ctx.member));
      walletPermissionsForUi.push({
        walletMemberId: mem.memberId,
        accessLevel: ctx.member.role === 'OWNER' ? 'OWNER' : (wPerm ? wPerm.accessLevel : 'VIEW'),
        canUpload: ctx.member.role === 'OWNER' || (ctx.member.role === 'FAMILY_MEMBER' && ctx.member.canUpload === 'true' && wPerm && wPerm.canUpload === 'true'),
        canDownload: ctx.member.role === 'OWNER' || (wPerm && wPerm.canDownload === 'true')
      });
    }
  }

  // Filter documents strictly by backend permissions
  var visibleDocs = [];
  var docPermByDocId = {};
  for (var d = 0; d < allDocs.length; d++) {
    var doc = allDocs[d];
    if (doc.status !== 'ACTIVE') continue;
    var perm = Auth_.getDocumentPermission(ctx.member, doc, allPerms);
    if (!perm) continue;

    docPermByDocId[doc.docId] = perm;
    var parts = [];
    try {
      parts = JSON.parse(doc.partsJson || '[]');
    } catch (e) {}

    visibleDocs.push({
      docId: doc.docId,
      walletMemberId: doc.walletMemberId,
      uploadedByMemberId: doc.uploadedByMemberId,
      docName: doc.docName,
      categoryId: doc.categoryId,
      categoryName: doc.categoryName,
      issueDate: doc.issueDate,
      expiryDate: doc.expiryDate,
      encryptedDetailsJson: doc.encryptedDetailsJson,
      parts: parts,
      isFavourite: doc.isFavourite === 'true',
      keyVersion: Number(doc.keyVersion || 1),
      createdAt: doc.createdAt,
      updatedAt: doc.updatedAt,
      // Caller-specific authorization & wrapped DEK
      accessLevel: perm.accessLevel,
      canDownload: perm.canDownload,
      canEdit: perm.canEdit,
      canDelete: perm.canDelete,
      wrappedDekJson: perm.wrappedDekJson
    });
  }

  visibleDocs.sort(function (a, b) {
    return a.createdAt < b.createdAt ? 1 : -1;
  });

  // Compute pending key sync items: authorized active members with public keys who still need a wrapped DEK
  var pendingKeySync = [];
  var docKeyMap = {};
  for (var p = 0; p < allPerms.length; p++) {
    var pr = allPerms[p];
    if (pr.scopeType === 'DOCUMENT' && pr.status === 'ACTIVE') {
      docKeyMap[pr.targetId + '|' + pr.memberId] = true;
    }
  }
  for (var vd = 0; vd < visibleDocs.length; vd++) {
    var vdoc = visibleDocs[vd];
    if (!vdoc.canEdit || !vdoc.wrappedDekJson) continue;
    for (var am = 0; am < allMembers.length; am++) {
      var cand = allMembers[am];
      if (cand.status !== 'ACTIVE' || !cand.publicKeyJwk) continue;
      if (docKeyMap[vdoc.docId + '|' + cand.memberId]) continue;
      var candWalletPerm = Auth_.getWalletPermission(cand, vdoc.walletMemberId, allPerms);
      if (cand.role === 'OWNER' || candWalletPerm) {
        pendingKeySync.push({
          docId: vdoc.docId,
          docName: vdoc.docName,
          recipientMemberId: cand.memberId,
          recipientDisplayName: cand.displayName,
          recipientPublicKeyJwk: cand.publicKeyJwk,
          callerWrappedDekJson: vdoc.wrappedDekJson,
          keyVersion: vdoc.keyVersion
        });
      }
    }
  }

  // Public keys of active members authorized on any wallet the caller can upload/edit,
  // so client-side upload/edit can wrap DEKs for all authorized wallet holders (including Owner).
  var editableWalletSet = {};
  for (var wpIdx = 0; wpIdx < walletPermissionsForUi.length; wpIdx++) {
    var wpItem = walletPermissionsForUi[wpIdx];
    if (wpItem.accessLevel === 'OWNER' || wpItem.accessLevel === 'EDIT' || wpItem.canUpload) {
      editableWalletSet[wpItem.walletMemberId] = true;
    }
  }
  var wrapRecipients = [];
  for (var rm = 0; rm < allMembers.length; rm++) {
    var recMem = allMembers[rm];
    if (recMem.status !== 'ACTIVE' || !recMem.publicKeyJwk) continue;
    var walletsForRecipient = [];
    for (var ewId in editableWalletSet) {
      if (!Object.prototype.hasOwnProperty.call(editableWalletSet, ewId)) continue;
      if (recMem.role === 'OWNER' || Auth_.getWalletPermission(recMem, ewId, allPerms)) {
        walletsForRecipient.push(ewId);
      }
    }
    if (walletsForRecipient.length > 0) {
      wrapRecipients.push({
        memberId: recMem.memberId,
        displayName: recMem.displayName,
        role: recMem.role,
        publicKeyJwk: recMem.publicKeyJwk,
        walletIds: walletsForRecipient
      });
    }
  }

  // Activity logs scoped appropriately
  var scopedLogs = [];
  for (var l = allLogs.length - 1; l >= 0 && scopedLogs.length < 60; l--) {
    var lg = allLogs[l];
    if (ctx.member.role === 'OWNER' || lg.actorMemberId === ctx.member.memberId) {
      scopedLogs.push(lg);
    }
  }

  // Owner-only data
  var ownerExtras = null;
  if (ctx.member.role === 'OWNER') {
    var ids = Db_.getIds();
    var walletAssignmentsMatrix = [];
    for (var wp = 0; wp < allPerms.length; wp++) {
      var prow = allPerms[wp];
      if (prow.scopeType === 'WALLET' && prow.status === 'ACTIVE') {
        walletAssignmentsMatrix.push({
          memberId: prow.memberId,
          walletMemberId: prow.targetId,
          accessLevel: prow.accessLevel,
          canDownload: prow.canDownload === 'true',
          canUpload: prow.canUpload === 'true'
        });
      }
    }
    ownerExtras = {
      invitations: Sharing_.listInvitationsForOwner(),
      backups: Backup_.listBackups(),
      backupSchedule: ids.backupSchedule,
      secondaryBackupFolderId: ids.secondaryBackupFolderId,
      walletAssignmentsMatrix: walletAssignmentsMatrix,
      oauthClientConfigured: !!Auth_.getConfiguredOAuthClientId(),
      storageSummary: {
        rootFolderId: ids.rootFolderId,
        spreadsheetId: ids.spreadsheetId
      }
    };
  }

  return {
    status: 'AUTHENTICATED',
    authMethod: ctx.auth.authMethod,
    sessionToken: ctx.auth.sessionToken || '',
    currentUser: Auth_.sanitizeMemberForClient(ctx.member, ctx.member),
    members: sanitizedMembers,
    wrapRecipients: wrapRecipients,
    walletPermissions: walletPermissionsForUi,
    categories: allCategories,
    documents: visibleDocs,
    pendingKeySync: pendingKeySync,
    recentActivity: scopedLogs,
    ownerExtras: ownerExtras
  };
}

/**
 * Initializes Drive vault, Sheets metadata database, default categories, and Owner keys.
 */
function apiInitializeVault(request) {
  var req = request || {};
  var authCtx = Auth_.resolveAuthContext(req);
  if (!authCtx.authenticated || !authCtx.isScriptOwner) {
    throw new Error('FORBIDDEN: Only the deploying script owner can initialize Family Vault.');
  }

  var displayName = Sec_.sanitizeText(req.displayName, 80);
  if (!displayName) throw new Error('Owner display name is required.');
  var relationshipLabel = Sec_.sanitizeText(req.relationshipLabel || 'Me', 40);
  var phoneE164 = req.phoneE164 ? Sec_.normalizePhoneE164(req.phoneE164) : '';

  var validatedPubKey = Sec_.validatePublicKeyJwk(req.publicKeyJwk);
  var validatedPrivKey = Sec_.validateWrappedPrivateKey(req.wrappedPrivateKey, 'PBKDF2');
  var validatedRecKey = Sec_.validateWrappedPrivateKey(req.recoveryWrappedPrivateKey, 'RECOVERY');
  var validatedDedupKey = Sec_.validateWrappedDek(req.wrappedDedupKey);
  var fingerprint = Sec_.sanitizeText(req.keyFingerprint, 128);
  if (!fingerprint) throw new Error('Key fingerprint is required.');

  var memberId = Sec_.generateId('mem');
  var ids = Db_.initializeDatabaseAndDrive({
    memberId: memberId,
    displayName: displayName,
    relationshipLabel: relationshipLabel,
    email: authCtx.email,
    phoneE164: phoneE164,
    publicKeyJwk: validatedPubKey,
    wrappedPrivateKey: validatedPrivKey,
    recoveryWrappedPrivateKey: validatedRecKey,
    wrappedDedupKey: validatedDedupKey,
    keyFingerprint: fingerprint
  });

  return {
    initialized: true,
    memberId: memberId,
    ids: ids
  };
}

function apiCompleteInviteSetup(request) {
  return Sharing_.completeInviteSetup(request);
}

function apiLogout(request) {
  try {
    var authCtx = Auth_.resolveAuthContext(request || {});
    if (authCtx.authenticated && authCtx.email) {
      Sec_.bumpUserLogoutEpoch(authCtx.email);
      var mem = Auth_.findMemberByEmail(authCtx.email);
      Db_.logActivity(mem ? mem.memberId : 'MEMBER', authCtx.email, 'LOGOUT', 'SESSION', '', 'User triggered secure logout and wiped session.', 'SUCCESS');
    }
  } catch (e) {}
  return { loggedOut: true };
}

function apiUpdateUserKeys(request) {
  var req = request || {};
  var ctx = Auth_.requireActiveMember(req);
  var mode = req.mode === 'RECOVERY' ? 'RECOVERY_EVENT' : 'PASSPHRASE_CHANGED';
  var validatedWrappedPriv = Sec_.validateWrappedPrivateKey(req.wrappedPrivateKey, 'PBKDF2');

  var nextVersion = Number(ctx.member.keyVersion || 1) + 1;
  var patch = {
    wrappedPrivateKey: validatedWrappedPriv,
    keyVersion: String(nextVersion),
    updatedAt: new Date().toISOString()
  };
  if (req.recoveryWrappedPrivateKey) {
    patch.recoveryWrappedPrivateKey = Sec_.validateWrappedPrivateKey(req.recoveryWrappedPrivateKey, 'RECOVERY');
  }

  Db_.withLock(function () {
    Db_.updateRowByKey('FamilyMembers', 'memberId', ctx.member.memberId, patch);
  });

  Db_.logActivity(
    ctx.member.memberId,
    ctx.auth.email,
    mode,
    'MEMBER',
    ctx.member.memberId,
    mode === 'RECOVERY_EVENT' ? 'Reset vault passphrase using recovery key.' : 'Changed vault passphrase (re-wrapped RSA private key).',
    'SUCCESS'
  );

  return {
    updated: true,
    keyVersion: nextVersion,
    wrappedPrivateKey: validatedWrappedPriv
  };
}

function apiBeginDocumentUpload(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.beginDocumentUpload(ctx, request);
}

function apiUploadDocumentPart(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.uploadDocumentPart(ctx, request);
}

function apiFinalizeDocumentUpload(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.finalizeDocumentUpload(ctx, request);
}

function apiAbortDocumentUpload(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.abortDocumentUpload(ctx, request && request.docId);
}

function apiFetchEncryptedDocumentPart(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.fetchEncryptedPart(ctx, request);
}

function apiUpdateDocument(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.updateDocument(ctx, request);
}

function apiRotateDocumentEncryption(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.rotateDocumentEncryption(ctx, request);
}

function apiDeleteDocument(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.deleteDocument(ctx, request && request.docId);
}

function apiSyncWrappedKeys(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.syncWrappedKeys(ctx, request && request.entries);
}

function apiGetMemberAvatar(request) {
  var ctx = Auth_.requireActiveMember(request);
  return Storage_.getAvatarData(ctx, request && request.targetMemberId);
}

function apiManageMember(request) {
  var ctx = Auth_.requireOwner(request);
  return Auth_.manageMember(ctx, request);
}

function apiManageCategory(request) {
  var ctx = Auth_.requireOwner(request);
  var req = request || {};
  var action = Sec_.sanitizeText(req.action, 24);
  var now = new Date().toISOString();

  return Db_.withLock(function () {
    var cats = Db_.readTable('Categories');
    if (action === 'CREATE') {
      var name = Sec_.sanitizeText(req.name, 50);
      if (!name) throw new Error('Category name is required.');
      for (var i = 0; i < cats.length; i++) {
        if (cats[i].name.toLowerCase() === name.toLowerCase()) {
          throw new Error('Category "' + name + '" already exists.');
        }
      }
      var newCat = {
        categoryId: Sec_.generateId('cat'),
        name: name,
        icon: Sec_.sanitizeText(req.icon || 'folder', 32),
        colorTheme: Sec_.sanitizeText(req.colorTheme || 'emerald', 24),
        isDefault: 'false',
        sortOrder: String(cats.length + 1),
        createdBy: ctx.member.memberId,
        createdAt: now,
        updatedAt: now
      };
      Db_.appendRow('Categories', newCat);
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'CATEGORY_CHANGE', 'CATEGORY', newCat.categoryId, 'Created custom category "' + name + '".', 'SUCCESS');
      return newCat;
    }

    if (action === 'RENAME') {
      var catId = Sec_.sanitizeText(req.categoryId, 64);
      var newName = Sec_.sanitizeText(req.name, 50);
      if (!newName) throw new Error('Category name cannot be empty.');
      var catPatch = {
        name: newName,
        updatedAt: now
      };
      if (req.icon) {
        catPatch.icon = Sec_.sanitizeText(req.icon, 32);
      }
      var updated = Db_.updateRowByKey('Categories', 'categoryId', catId, catPatch);
      if (!updated) throw new Error('Category not found.');

      // Update cached categoryName on matching documents
      var docs = Db_.readTable('Documents');
      for (var d = 0; d < docs.length; d++) {
        if (docs[d].categoryId === catId) {
          Db_.updateRowByKey('Documents', 'docId', docs[d].docId, { categoryName: newName, updatedAt: now });
        }
      }
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'CATEGORY_CHANGE', 'CATEGORY', catId, 'Renamed category to "' + newName + '".', 'SUCCESS');
      return updated;
    }

    if (action === 'DELETE') {
      var delId = Sec_.sanitizeText(req.categoryId, 64);
      var target = null;
      for (var c = 0; c < cats.length; c++) {
        if (cats[c].categoryId === delId) {
          target = cats[c];
          break;
        }
      }
      if (!target) throw new Error('Category not found.');
      if (target.isDefault === 'true') {
        throw new Error('Default categories cannot be deleted, though they can be renamed.');
      }
      // Move any documents in deleted category to Other Documents (cat_9)
      var allDocs = Db_.readTable('Documents');
      for (var k = 0; k < allDocs.length; k++) {
        if (allDocs[k].categoryId === delId) {
          Db_.updateRowByKey('Documents', 'docId', allDocs[k].docId, {
            categoryId: 'cat_9',
            categoryName: 'Other Documents',
            updatedAt: now
          });
        }
      }
      Db_.deleteRowsMatching('Categories', function (row) { return row.categoryId === delId; });
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'CATEGORY_CHANGE', 'CATEGORY', delId, 'Deleted custom category "' + target.name + '".', 'SUCCESS');
      return { deleted: true, categoryId: delId };
    }

    throw new Error('Unknown category action: ' + action);
  });
}

function apiCreateInvitation(request) {
  var ctx = Auth_.requireOwner(request);
  return Sharing_.createInvitation(ctx, request);
}

function apiRevokeInvitation(request) {
  var ctx = Auth_.requireOwner(request);
  return Sharing_.revokeInvitation(ctx, request && request.inviteId);
}

function apiRunBackup(request) {
  var ctx = Auth_.requireOwner(request);
  return Backup_.createAndVerifyBackup('MANUAL_SERVER', ctx.member.memberId, ctx.auth.email);
}

function apiVerifyBackup(request) {
  var ctx = Auth_.requireOwner(request);
  return Backup_.verifyBackupRecord(ctx, request && request.backupId);
}

function apiTestRestoreBackup(request) {
  var ctx = Auth_.requireOwner(request);
  return Backup_.testRestoreBackup(ctx, request && request.backupId);
}

function apiRestoreBackup(request) {
  var ctx = Auth_.requireOwner(request);
  return Backup_.restoreFromBackup(ctx, request && request.backupId);
}

function apiExportBackupPackage(request) {
  var ctx = Auth_.requireOwner(request);
  return Backup_.exportEncryptedBackupPackage(ctx);
}

function apiConfigureBackupSettings(request) {
  var ctx = Auth_.requireOwner(request);
  return Backup_.configureBackupSettings(ctx, request);
}

function apiConfigureOAuthClientId(request) {
  var ctx = Auth_.requireOwner(request);
  var clientId = Auth_.setConfiguredOAuthClientId(request && request.clientId);
  Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'SECURITY_CONFIG', 'AUTH', '', clientId ? 'Configured Google OAuth Client ID for GIS authentication.' : 'Cleared Google OAuth Client ID.', 'SUCCESS');
  return { configured: !!clientId };
}

function apiLogClientSecurityEvent(request) {
  var ctx = Auth_.requireActiveMember(request);
  var req = request || {};
  Db_.logActivity(
    ctx.member.memberId,
    ctx.auth.email,
    Sec_.sanitizeText(req.eventType || 'CLIENT_EVENT', 40),
    Sec_.sanitizeText(req.targetType || 'CLIENT', 40),
    Sec_.sanitizeText(req.targetId || '', 64),
    Sec_.redactSummary(req.summary || ''),
    req.status === 'ERROR' ? 'ERROR' : 'SUCCESS'
  );
  return { logged: true };
}
