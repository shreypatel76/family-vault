/**
 * Auth.gs
 * Google account identity verification, explicit family allowlist, role-based access control (RBAC),
 * wallet/document permission checks, and family member management.
 *
 * Security notes:
 * - Never trusts an unverified email string supplied by the browser.
 * - Never uses Session.getEffectiveUser() as the caller's identity.
 * - Fails closed when reliable account verification is unavailable (e.g., consumer @gmail.com
 *   USER_DEPLOYING without a configured Google OAuth Client ID for GIS ID token verification).
 */

var Auth_ = (function () {
  var PROP_GOOGLE_CLIENT_ID = 'FV_GOOGLE_OAUTH_CLIENT_ID';
  var VALID_ROLES = {
    OWNER: true,
    FAMILY_MEMBER: true,
    VIEWER: true
  };

  function getConfiguredOAuthClientId() {
    return (PropertiesService.getScriptProperties().getProperty(PROP_GOOGLE_CLIENT_ID) || '').trim();
  }

  function setConfiguredOAuthClientId(clientId) {
    var clean = Sec_.sanitizeText(clientId, 200);
    PropertiesService.getScriptProperties().setProperty(PROP_GOOGLE_CLIENT_ID, clean);
    return clean;
  }

  function verifyGoogleIdToken_(idToken, expectedClientId) {
    if (!idToken || typeof idToken !== 'string' || idToken.length > 4096) {
      throw new Error('Missing or invalid Google ID token.');
    }
    if (!expectedClientId) {
      throw new Error('Google OAuth Client ID is not configured.');
    }
    var url = 'https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(idToken);
    var response = UrlFetchApp.fetch(url, {
      method: 'get',
      muteHttpExceptions: true
    });
    if (response.getResponseCode() !== 200) {
      throw new Error('Google ID token verification failed (HTTP ' + response.getResponseCode() + ').');
    }
    var info = JSON.parse(response.getContentText() || '{}');
    if (info.aud !== expectedClientId) {
      throw new Error('Google ID token audience mismatch.');
    }
    if (info.iss !== 'https://accounts.google.com' && info.iss !== 'accounts.google.com') {
      throw new Error('Google ID token issuer mismatch.');
    }
    if (info.email_verified !== true && info.email_verified !== 'true') {
      throw new Error('Google account email is not verified.');
    }
    var nowSec = Math.floor(Date.now() / 1000);
    if (!info.exp || Number(info.exp) <= nowSec) {
      throw new Error('Google ID token has expired.');
    }
    var email = Sec_.normalizeEmail(info.email);
    if (!email) {
      throw new Error('Google ID token did not provide a valid email address.');
    }
    return {
      email: email,
      name: Sec_.sanitizeText(info.name || '', 80)
    };
  }

  function getActiveAppsScriptEmail_() {
    try {
      return Sec_.normalizeEmail(Session.getActiveUser().getEmail() || '');
    } catch (e) {
      return '';
    }
  }

  function getEffectiveAppsScriptEmail_() {
    try {
      return Sec_.normalizeEmail(Session.getEffectiveUser().getEmail() || '');
    } catch (e) {
      return '';
    }
  }

  /**
   * Resolves verified Google account identity without trusting client-claimed emails.
   */
  function resolveAuthContext(request) {
    var req = request || {};
    var activeEmail = getActiveAppsScriptEmail_();
    var effectiveEmail = getEffectiveAppsScriptEmail_();
    var clientId = getConfiguredOAuthClientId();

    if (activeEmail) {
      return {
        authenticated: true,
        email: activeEmail,
        authMethod: 'APPS_SCRIPT_SESSION',
        isScriptOwner: !!(effectiveEmail && activeEmail === effectiveEmail),
        sessionToken: '',
        oauthClientId: clientId
      };
    }

    if (req.sessionToken) {
      var verifiedSession = Sec_.verifySessionToken(req.sessionToken);
      if (verifiedSession) {
        return {
          authenticated: true,
          email: verifiedSession.email,
          authMethod: 'SIGNED_GIS_SESSION',
          isScriptOwner: !!(effectiveEmail && verifiedSession.email === effectiveEmail),
          sessionToken: req.sessionToken,
          oauthClientId: clientId
        };
      }
    }

    if (req.idToken) {
      if (!clientId) {
        return {
          authenticated: false,
          code: 'AUTH_CONFIGURATION_REQUIRED',
          message: 'Google OAuth Client ID is not configured for consumer Google account sign-in.'
        };
      }
      try {
        var verified = verifyGoogleIdToken_(req.idToken, clientId);
        var minted = Sec_.mintSessionToken(verified.email);
        return {
          authenticated: true,
          email: verified.email,
          authMethod: 'GIS_ID_TOKEN',
          isScriptOwner: !!(effectiveEmail && verified.email === effectiveEmail),
          sessionToken: minted,
          oauthClientId: clientId
        };
      } catch (err) {
        Db_.logActivity('UNVERIFIED', 'unknown', 'AUTH_FAILURE', 'SESSION', '', 'GIS ID token rejected: ' + err.message, 'DENIED');
        return {
          authenticated: false,
          code: 'GOOGLE_SIGNIN_FAILED',
          oauthClientId: clientId,
          message: 'Google sign-in verification failed: ' + err.message
        };
      }
    }

    if (!clientId) {
      return {
        authenticated: false,
        code: 'AUTH_CONFIGURATION_REQUIRED',
        message: 'Apps Script could not verify Session.getActiveUser() (standard restriction for consumer @gmail.com users in USER_DEPLOYING mode) and FV_GOOGLE_OAUTH_CLIENT_ID is not configured. Deploy inside a Google Workspace domain (access: DOMAIN) OR configure FV_GOOGLE_OAUTH_CLIENT_ID in Script Properties for server-verified Google Sign-In.'
      };
    }

    return {
      authenticated: false,
      code: 'GOOGLE_SIGNIN_REQUIRED',
      oauthClientId: clientId,
      message: 'Please sign in with your verified Google account.'
    };
  }

  function findMemberByEmail(email) {
    var norm = Sec_.normalizeEmail(email);
    if (!norm) return null;
    var members = Db_.readTable('FamilyMembers');
    for (var i = 0; i < members.length; i++) {
      if (Sec_.normalizeEmail(members[i].email) === norm) {
        return members[i];
      }
    }
    return null;
  }

  function findMemberById(memberId) {
    var members = Db_.readTable('FamilyMembers');
    for (var i = 0; i < members.length; i++) {
      if (members[i].memberId === memberId) {
        return members[i];
      }
    }
    return null;
  }

  /**
   * Authenticates caller and verifies active allowlist membership.
   */
  function requireActiveMember(request) {
    if (!Db_.isInitialized()) {
      throw new Error('VAULT_NOT_INITIALIZED: Family Vault has not been initialized yet.');
    }
    var authCtx = resolveAuthContext(request);
    if (!authCtx.authenticated) {
      throw new Error(authCtx.code + ': ' + authCtx.message);
    }
    var member = findMemberByEmail(authCtx.email);
    if (!member) {
      Db_.logActivity('UNLISTED', authCtx.email, 'AUTH_FAILURE', 'ALLOWLIST', '', 'Google account is not in the Family Vault allowlist.', 'DENIED');
      throw new Error('NOT_ALLOWLISTED: Your Google account (' + authCtx.email + ') is not authorized for this Family Vault.');
    }
    if (member.status === 'REVOKED') {
      Db_.logActivity(member.memberId, authCtx.email, 'AUTH_FAILURE', 'MEMBER', member.memberId, 'Revoked member attempted access.', 'DENIED');
      throw new Error('ACCESS_REVOKED: Your access to Family Vault has been revoked.');
    }
    if (member.status === 'PENDING_INVITE') {
      throw new Error('INVITE_PENDING: Complete your invitation setup before accessing the vault.');
    }
    if (member.status !== 'ACTIVE' || member.loginEnabled !== 'true') {
      throw new Error('ACCOUNT_DISABLED: Member account login is not enabled.');
    }
    if (!VALID_ROLES[member.role]) {
      throw new Error('INVALID_ROLE: Account role configuration is invalid.');
    }
    return {
      auth: authCtx,
      member: member
    };
  }

  function requireOwner(request) {
    var ctx = requireActiveMember(request);
    if (ctx.member.role !== 'OWNER') {
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'AUTH_FAILURE', 'OWNER_ONLY', '', 'Non-owner attempted privileged operation.', 'DENIED');
      throw new Error('FORBIDDEN: Only the Family Vault OWNER can perform this action.');
    }
    return ctx;
  }

  function getWalletPermission(member, walletMemberId, allPermissions) {
    if (!member || !walletMemberId) return null;
    if (member.role === 'OWNER') {
      // Check if an explicit WALLET permission exists; owner always retains administrative access.
      var explicitOwnerPerm = null;
      var perms = allPermissions || Db_.readTable('Permissions');
      for (var i = 0; i < perms.length; i++) {
        var p = perms[i];
        if (p.scopeType === 'WALLET' && p.targetId === walletMemberId && p.memberId === member.memberId && p.status === 'ACTIVE') {
          explicitOwnerPerm = p;
          break;
        }
      }
      return explicitOwnerPerm || {
        scopeType: 'WALLET',
        targetId: walletMemberId,
        memberId: member.memberId,
        accessLevel: 'OWNER',
        canDownload: 'true',
        canUpload: 'true',
        status: 'ACTIVE'
      };
    }

    var permsList = allPermissions || Db_.readTable('Permissions');
    for (var j = 0; j < permsList.length; j++) {
      var perm = permsList[j];
      if (
        perm.scopeType === 'WALLET' &&
        perm.targetId === walletMemberId &&
        perm.memberId === member.memberId &&
        perm.status === 'ACTIVE'
      ) {
        if (member.role === 'VIEWER') {
          // VIEWER ceiling: never allow EDIT/upload regardless of stray permission flags.
          return {
            permissionId: perm.permissionId,
            scopeType: 'WALLET',
            targetId: perm.targetId,
            memberId: perm.memberId,
            accessLevel: 'VIEW',
            canDownload: perm.canDownload === 'true' ? 'true' : 'false',
            canUpload: 'false',
            status: 'ACTIVE'
          };
        }
        return perm;
      }
    }
    return null;
  }

  function getDocumentPermission(member, doc, allPermissions) {
    if (!member || !doc || doc.status === 'DELETED') return null;
    var perms = allPermissions || Db_.readTable('Permissions');

    // Check explicit DOCUMENT row first (holds wrapped DEK for this member as well)
    var docPerm = null;
    for (var i = 0; i < perms.length; i++) {
      var p = perms[i];
      if (p.scopeType === 'DOCUMENT' && p.targetId === doc.docId && p.memberId === member.memberId && p.status === 'ACTIVE') {
        docPerm = p;
        break;
      }
    }

    var walletPerm = getWalletPermission(member, doc.walletMemberId, perms);
    if (!walletPerm && !docPerm) {
      return null;
    }

    var effectiveAccess = 'VIEW';
    if (member.role === 'OWNER') {
      effectiveAccess = 'OWNER';
    } else if (member.role === 'VIEWER') {
      effectiveAccess = 'VIEW';
    } else if (walletPerm && (walletPerm.accessLevel === 'EDIT' || walletPerm.accessLevel === 'OWNER')) {
      effectiveAccess = 'EDIT';
    } else if (docPerm && docPerm.accessLevel === 'EDIT') {
      effectiveAccess = 'EDIT';
    }

    var canDownload = false;
    if (member.role === 'OWNER') {
      canDownload = true;
    } else if (docPerm && docPerm.canDownload === 'true') {
      canDownload = true;
    } else if (walletPerm && walletPerm.canDownload === 'true') {
      canDownload = true;
    }

    return {
      accessLevel: effectiveAccess,
      canDownload: canDownload,
      canEdit: member.role !== 'VIEWER' && (effectiveAccess === 'OWNER' || effectiveAccess === 'EDIT'),
      canDelete: member.role !== 'VIEWER' && (effectiveAccess === 'OWNER' || effectiveAccess === 'EDIT'),
      wrappedDekJson: docPerm ? docPerm.wrappedDekJson : ''
    };
  }

  function assertCanUploadToWallet(member, walletMemberId) {
    var walletOwner = findMemberById(walletMemberId);
    if (!walletOwner || walletOwner.status === 'REVOKED') {
      throw new Error('Target family wallet does not exist or is revoked.');
    }
    if (member.role === 'VIEWER') {
      throw new Error('FORBIDDEN: VIEWER role cannot upload documents.');
    }
    if (member.role === 'OWNER') return true;

    if (member.canUpload !== 'true') {
      throw new Error('FORBIDDEN: Upload permission is disabled on your account.');
    }
    var walletPerm = getWalletPermission(member, walletMemberId);
    if (!walletPerm || walletPerm.canUpload !== 'true' || (walletPerm.accessLevel !== 'EDIT' && walletPerm.accessLevel !== 'OWNER')) {
      throw new Error('FORBIDDEN: You do not have upload permission for this wallet.');
    }
    return true;
  }

  /**
   * Sanitizes a FamilyMember record for client consumption, hiding raw private-key wrappers
   * of OTHER family members so each user only receives their own wrapped private key.
   */
  function sanitizeMemberForClient(m, viewerMember) {
    var isSelf = viewerMember && m.memberId === viewerMember.memberId;
    var isOwner = viewerMember && viewerMember.role === 'OWNER';
    return {
      memberId: m.memberId,
      displayName: m.displayName,
      relationshipLabel: m.relationshipLabel,
      email: (isSelf || isOwner) ? m.email : '',
      phoneE164: isOwner ? m.phoneE164 : '',
      role: m.role,
      status: m.status,
      loginEnabled: m.loginEnabled === 'true',
      canUpload: m.canUpload === 'true',
      avatarFileId: m.avatarFileId || '',
      hasKeys: !!(m.publicKeyJwk && m.wrappedPrivateKey),
      publicKeyJwk: m.publicKeyJwk || '',
      keyFingerprint: m.keyFingerprint || '',
      keyVersion: Number(m.keyVersion || 1),
      // Only return wrapped private key & dedup key to the account owner themselves
      wrappedPrivateKey: isSelf ? (m.wrappedPrivateKey || '') : '',
      recoveryWrappedPrivateKey: isSelf ? (m.recoveryWrappedPrivateKey || '') : '',
      wrappedDedupKey: isSelf ? (m.wrappedDedupKey || '') : '',
      createdAt: m.createdAt,
      lastLoginAt: m.lastLoginAt
    };
  }

  function manageMember(ctx, actionPayload) {
    var p = actionPayload || {};
    var action = Sec_.sanitizeText(p.action, 32);
    var now = new Date().toISOString();

    return Db_.withLock(function () {
      if (action === 'CREATE') {
        var displayName = Sec_.sanitizeText(p.displayName, 80);
        if (!displayName) throw new Error('Member name is required.');
        var relationshipLabel = Sec_.sanitizeText(p.relationshipLabel || 'Family', 40);
        var email = p.email ? Sec_.normalizeEmail(p.email) : '';
        var role = VALID_ROLES[p.role] ? p.role : 'FAMILY_MEMBER';
        if (role === 'OWNER') {
          throw new Error('Cannot create a second OWNER account directly.');
        }
        if (email && findMemberByEmail(email)) {
          throw new Error('A family member with email ' + email + ' already exists.');
        }
        var loginEnabled = !!(email && p.loginEnabled !== false);
        var memberId = Sec_.generateId('mem');
        var newMember = {
          memberId: memberId,
          displayName: displayName,
          relationshipLabel: relationshipLabel,
          email: email,
          phoneE164: p.phoneE164 ? Sec_.normalizePhoneE164(p.phoneE164) : '',
          role: role,
          status: loginEnabled ? 'PENDING_INVITE' : 'ACTIVE',
          loginEnabled: loginEnabled ? 'true' : 'false',
          canUpload: (role === 'FAMILY_MEMBER' && p.canUpload !== false) ? 'true' : 'false',
          avatarFileId: '',
          publicKeyJwk: '',
          wrappedPrivateKey: '',
          recoveryWrappedPrivateKey: '',
          wrappedDedupKey: '',
          keyFingerprint: '',
          keyVersion: '0',
          createdAt: now,
          updatedAt: now,
          lastLoginAt: ''
        };
        if (p.avatarBase64) {
          newMember.avatarFileId = Storage_.saveAvatarFile(memberId, p.avatarBase64, p.avatarMimeType);
        }
        Db_.appendRow('FamilyMembers', newMember);

        // Grant Owner administrative access to this wallet (so Owner can upload/manage on behalf of dependent/member)
        if (p.ownerHasAccess !== false) {
          Db_.appendRow('Permissions', {
            permissionId: Sec_.generateId('perm'),
            scopeType: 'WALLET',
            targetId: memberId,
            memberId: ctx.member.memberId,
            accessLevel: 'OWNER',
            canDownload: 'true',
            canUpload: 'true',
            wrappedDekJson: '',
            status: 'ACTIVE',
            grantedBy: ctx.member.memberId,
            createdAt: now,
            updatedAt: now
          });
        }
        // Grant the new member access to their own wallet
        Db_.appendRow('Permissions', {
          permissionId: Sec_.generateId('perm'),
          scopeType: 'WALLET',
          targetId: memberId,
          memberId: memberId,
          accessLevel: role === 'VIEWER' ? 'VIEW' : 'EDIT',
          canDownload: 'true',
          canUpload: (role === 'FAMILY_MEMBER' && p.canUpload !== false) ? 'true' : 'false',
          wrappedDekJson: '',
          status: 'ACTIVE',
          grantedBy: ctx.member.memberId,
          createdAt: now,
          updatedAt: now
        });

        Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'MEMBER_ADDED', 'MEMBER', memberId, 'Added family member ' + displayName + ' (' + role + ').', 'SUCCESS');
        return sanitizeMemberForClient(newMember, ctx.member);
      }

      if (action === 'UPDATE') {
        var targetId = Sec_.sanitizeText(p.memberId, 64);
        var existing = findMemberById(targetId);
        if (!existing) throw new Error('Member not found.');
        var patch = { updatedAt: now };
        if (p.displayName !== undefined) {
          var dn = Sec_.sanitizeText(p.displayName, 80);
          if (!dn) throw new Error('Display name cannot be empty.');
          patch.displayName = dn;
        }
        if (p.relationshipLabel !== undefined) {
          patch.relationshipLabel = Sec_.sanitizeText(p.relationshipLabel, 40);
        }
        if (p.phoneE164 !== undefined) {
          patch.phoneE164 = p.phoneE164 ? Sec_.normalizePhoneE164(p.phoneE164) : '';
        }
        if (existing.role !== 'OWNER') {
          if (p.role && VALID_ROLES[p.role] && p.role !== 'OWNER') {
            patch.role = p.role;
          }
          if (p.canUpload !== undefined) {
            var nextRole = patch.role || existing.role;
            patch.canUpload = (nextRole === 'FAMILY_MEMBER' && p.canUpload) ? 'true' : 'false';
          }
          if (p.email !== undefined) {
            var nextEmail = p.email ? Sec_.normalizeEmail(p.email) : '';
            if (p.email && !nextEmail) throw new Error('Invalid Google email address.');
            var collision = nextEmail ? findMemberByEmail(nextEmail) : null;
            if (collision && collision.memberId !== targetId) {
              throw new Error('Another member already uses ' + nextEmail);
            }
            patch.email = nextEmail;
          }
        }
        if (p.avatarBase64) {
          patch.avatarFileId = Storage_.saveAvatarFile(targetId, p.avatarBase64, p.avatarMimeType, existing.avatarFileId);
        }
        var updated = Db_.updateRowByKey('FamilyMembers', 'memberId', targetId, patch);
        Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'MEMBER_UPDATED', 'MEMBER', targetId, 'Updated profile details for ' + updated.displayName + '.', 'SUCCESS');
        return sanitizeMemberForClient(updated, ctx.member);
      }

      if (action === 'SET_WALLET_PERMISSIONS') {
        var granteeId = Sec_.sanitizeText(p.memberId, 64);
        var grantee = findMemberById(granteeId);
        if (!grantee || grantee.status === 'REVOKED') throw new Error('Target member not found.');
        if (grantee.role === 'OWNER') throw new Error('Owner permissions cannot be restricted.');

        var assignments = Array.isArray(p.walletAssignments) ? p.walletAssignments : [];
        // Replace active WALLET permissions for this grantee
        Db_.deleteRowsMatching('Permissions', function (perm) {
          return perm.scopeType === 'WALLET' && perm.memberId === granteeId;
        });

        var allowedWalletIds = {};
        for (var i = 0; i < assignments.length; i++) {
          var a = assignments[i];
          var wId = Sec_.sanitizeText(a.walletMemberId, 64);
          var wOwner = findMemberById(wId);
          if (!wOwner || wOwner.status === 'REVOKED') continue;
          var level = (grantee.role === 'VIEWER') ? 'VIEW' : (a.accessLevel === 'EDIT' ? 'EDIT' : 'VIEW');
          var canUploadFlag = (grantee.role === 'FAMILY_MEMBER' && grantee.canUpload === 'true' && level === 'EDIT' && a.canUpload) ? 'true' : 'false';
          var canDownloadFlag = a.canDownload !== false ? 'true' : 'false';
          allowedWalletIds[wId] = true;

          Db_.appendRow('Permissions', {
            permissionId: Sec_.generateId('perm'),
            scopeType: 'WALLET',
            targetId: wId,
            memberId: granteeId,
            accessLevel: level,
            canDownload: canDownloadFlag,
            canUpload: canUploadFlag,
            wrappedDekJson: '',
            status: 'ACTIVE',
            grantedBy: ctx.member.memberId,
            createdAt: now,
            updatedAt: now
          });
        }

        // Revoke DOCUMENT wrapped keys for wallets no longer permitted
        var allDocs = Db_.readTable('Documents');
        var docWalletMap = {};
        for (var d = 0; d < allDocs.length; d++) {
          docWalletMap[allDocs[d].docId] = allDocs[d].walletMemberId;
        }
        Db_.deleteRowsMatching('Permissions', function (perm) {
          if (perm.scopeType !== 'DOCUMENT' || perm.memberId !== granteeId) return false;
          var docWallet = docWalletMap[perm.targetId];
          return !allowedWalletIds[docWallet];
        });

        Db_.logActivity(
          ctx.member.memberId,
          ctx.auth.email,
          'PERMISSION_CHANGE',
          'MEMBER',
          granteeId,
          'Updated wallet access permissions for ' + grantee.displayName + ' (' + Object.keys(allowedWalletIds).length + ' wallets).',
          'SUCCESS'
        );
        return { success: true, memberId: granteeId };
      }

      if (action === 'REVOKE') {
        var revId = Sec_.sanitizeText(p.memberId, 64);
        var revMember = findMemberById(revId);
        if (!revMember) throw new Error('Member not found.');
        if (revMember.role === 'OWNER') throw new Error('Cannot revoke the primary Vault OWNER.');

        Db_.updateRowByKey('FamilyMembers', 'memberId', revId, {
          status: 'REVOKED',
          loginEnabled: 'false',
          canUpload: 'false',
          updatedAt: now
        });

        if (revMember.email) {
          Sec_.bumpUserLogoutEpoch(revMember.email);
        }

        // Remove all wallet & wrapped DEK permissions held by the revoked member
        var removedPerms = Db_.deleteRowsMatching('Permissions', function (perm) {
          return perm.memberId === revId;
        });

        // Revoke any pending invitations for this member
        var invites = Db_.readTable('Invitations');
        for (var k = 0; k < invites.length; k++) {
          if (invites[k].memberId === revId && invites[k].status === 'PENDING') {
            Db_.updateRowByKey('Invitations', 'inviteId', invites[k].inviteId, {
              status: 'REVOKED'
            });
          }
        }

        Db_.logActivity(
          ctx.member.memberId,
          ctx.auth.email,
          'ACCESS_REVOKED',
          'MEMBER',
          revId,
          'Revoked access for ' + revMember.displayName + ' and removed ' + removedPerms + ' permission/key records. Recommend DEK rotation on sensitive shared documents.',
          'SUCCESS'
        );

        return {
          success: true,
          memberId: revId,
          removedPermissions: removedPerms,
          recommendKeyRotation: true
        };
      }

      if (action === 'REMOVE') {
        var remId = Sec_.sanitizeText(p.memberId, 64);
        var remMember = findMemberById(remId);
        if (!remMember) throw new Error('Member not found.');
        if (remMember.role === 'OWNER') throw new Error('Cannot remove the primary Vault OWNER.');

        var allDocsForRem = Db_.readTable('Documents');
        var memberActiveDocs = [];
        for (var ad = 0; ad < allDocsForRem.length; ad++) {
          if (allDocsForRem[ad].walletMemberId === remId && allDocsForRem[ad].status === 'ACTIVE') {
            memberActiveDocs.push(allDocsForRem[ad]);
          }
        }
        if (memberActiveDocs.length > 0 && !p.deleteWalletDocs) {
          throw new Error('Member still has ' + memberActiveDocs.length + ' active document(s). Confirm wallet deletion or move/delete documents first.');
        }

        if (remMember.email) {
          Sec_.bumpUserLogoutEpoch(remMember.email);
        }

        // Delete active documents in this member's wallet if explicitly confirmed
        for (var dd = 0; dd < memberActiveDocs.length; dd++) {
          var targetDoc = memberActiveDocs[dd];
          Db_.updateRowByKey('Documents', 'docId', targetDoc.docId, {
            status: 'DELETED',
            updatedAt: now
          });
          var partsToTrash = [];
          try { partsToTrash = JSON.parse(targetDoc.partsJson || '[]'); } catch (e) {}
          for (var pt = 0; pt < partsToTrash.length; pt++) {
            try { DriveApp.getFileById(partsToTrash[pt].driveFileId).setTrashed(true); } catch (e) {}
          }
        }

        if (remMember.avatarFileId) {
          try { DriveApp.getFileById(remMember.avatarFileId).setTrashed(true); } catch (e) {}
        }

        // Remove all wallet & doc permissions involving this member (either as grantee or wallet target)
        Db_.deleteRowsMatching('Permissions', function (perm) {
          return perm.memberId === remId || (perm.scopeType === 'WALLET' && perm.targetId === remId);
        });

        // Revoke any pending invitations
        var remInvites = Db_.readTable('Invitations');
        for (var ri = 0; ri < remInvites.length; ri++) {
          if (remInvites[ri].memberId === remId && remInvites[ri].status === 'PENDING') {
            Db_.updateRowByKey('Invitations', 'inviteId', remInvites[ri].inviteId, { status: 'REVOKED' });
          }
        }

        Db_.deleteRowsMatching('FamilyMembers', function (m) {
          return m.memberId === remId;
        });

        Db_.logActivity(
          ctx.member.memberId,
          ctx.auth.email,
          'MEMBER_REMOVED',
          'MEMBER',
          remId,
          'Removed member profile ' + remMember.displayName + ' (' + memberActiveDocs.length + ' wallet doc(s) trashed).',
          'SUCCESS'
        );

        return {
          success: true,
          removed: true,
          memberId: remId,
          trashedDocuments: memberActiveDocs.length
        };
      }

      throw new Error('Unknown member management action: ' + action);
    });
  }

  return {
    getConfiguredOAuthClientId: getConfiguredOAuthClientId,
    setConfiguredOAuthClientId: setConfiguredOAuthClientId,
    resolveAuthContext: resolveAuthContext,
    findMemberByEmail: findMemberByEmail,
    findMemberById: findMemberById,
    requireActiveMember: requireActiveMember,
    requireOwner: requireOwner,
    getWalletPermission: getWalletPermission,
    getDocumentPermission: getDocumentPermission,
    assertCanUploadToWallet: assertCanUploadToWallet,
    sanitizeMemberForClient: sanitizeMemberForClient,
    manageMember: manageMember
  };
})();
