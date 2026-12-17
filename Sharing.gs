/**
 * Sharing.gs
 * Cryptographically random single-use, expiring, revocable invitations and
 * WhatsApp click-to-chat sharing link generator.
 *
 * Security notes:
 * - Stores ONLY the SHA-256 hash of each invitation token in Google Sheets.
 * - Never exposes document URLs or encryption keys in invitation links or WhatsApp messages.
 * - Never treats WhatsApp phone numbers as proof of identity; recipient must independently
 *   authenticate with the exact Google email specified on the invitation.
 * - WhatsApp click-to-chat does not send OTPs or verify phone ownership automatically.
 */

var Sharing_ = (function () {
  function getAppUrl_() {
    try {
      return ScriptApp.getService().getUrl() || '';
    } catch (e) {
      return '';
    }
  }

  function createInvitation(ctx, payload) {
    var p = payload || {};
    var invitedName = Sec_.sanitizeText(p.displayName, 80);
    if (!invitedName) throw new Error('Family member name is required.');

    var phoneE164 = Sec_.normalizePhoneE164(p.phoneE164);
    if (!phoneE164) {
      throw new Error('Valid phone number with country code is required (e.g., +14155552671).');
    }

    var invitedEmail = Sec_.normalizeEmail(p.email);
    if (!invitedEmail) {
      throw new Error('Verified Google email address is required.');
    }
    if (invitedEmail === Sec_.normalizeEmail(ctx.auth.email)) {
      throw new Error('You cannot send an invitation to your own Owner email.');
    }

    var role = p.role === 'VIEWER' ? 'VIEWER' : 'FAMILY_MEMBER';
    var expiryHours = Math.max(1, Math.min(168, parseInt(p.expiryHours, 10) || 48));
    var relationshipLabel = Sec_.sanitizeText(p.relationshipLabel || 'Family', 40);
    var canUpload = role === 'FAMILY_MEMBER' && p.canUpload !== false;
    var walletAssignments = Array.isArray(p.walletAssignments) ? p.walletAssignments : [];

    return Db_.withLock(function () {
      var now = new Date();
      var nowIso = now.toISOString();
      var expiresAt = new Date(now.getTime() + expiryHours * 3600 * 1000).toISOString();

      var existingByEmail = Auth_.findMemberByEmail(invitedEmail);
      var memberId = Sec_.sanitizeText(p.memberId || '', 64);

      if (existingByEmail && (!memberId || existingByEmail.memberId !== memberId)) {
        if (existingByEmail.status === 'ACTIVE') {
          throw new Error('An active family member already uses ' + invitedEmail + '.');
        }
        memberId = existingByEmail.memberId;
      }

      if (memberId) {
        var existingMember = Auth_.findMemberById(memberId);
        if (!existingMember) throw new Error('Referenced member profile not found.');
        if (existingMember.role === 'OWNER') throw new Error('Cannot invite Owner profile.');
        Db_.updateRowByKey('FamilyMembers', 'memberId', memberId, {
          displayName: invitedName,
          relationshipLabel: relationshipLabel,
          email: invitedEmail,
          phoneE164: phoneE164,
          role: role,
          status: existingMember.status === 'ACTIVE' ? 'ACTIVE' : 'PENDING_INVITE',
          loginEnabled: 'true',
          canUpload: canUpload ? 'true' : 'false',
          updatedAt: nowIso
        });
      } else {
        memberId = Sec_.generateId('mem');
        Db_.appendRow('FamilyMembers', {
          memberId: memberId,
          displayName: invitedName,
          relationshipLabel: relationshipLabel,
          email: invitedEmail,
          phoneE164: phoneE164,
          role: role,
          status: 'PENDING_INVITE',
          loginEnabled: 'true',
          canUpload: canUpload ? 'true' : 'false',
          avatarFileId: '',
          publicKeyJwk: '',
          wrappedPrivateKey: '',
          recoveryWrappedPrivateKey: '',
          wrappedDedupKey: '',
          keyFingerprint: '',
          keyVersion: '0',
          createdAt: nowIso,
          updatedAt: nowIso,
          lastLoginAt: ''
        });

        // Grant Owner admin access on the new member's wallet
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
          createdAt: nowIso,
          updatedAt: nowIso
        });
      }

      // Ensure member has self-wallet access included in walletAssignments if none supplied
      var normalizedAssignments = walletAssignments.slice();
      var hasSelf = false;
      for (var i = 0; i < normalizedAssignments.length; i++) {
        if (normalizedAssignments[i].walletMemberId === memberId) {
          hasSelf = true;
          break;
        }
      }
      if (!hasSelf) {
        normalizedAssignments.push({
          walletMemberId: memberId,
          accessLevel: role === 'VIEWER' ? 'VIEW' : 'EDIT',
          canDownload: true,
          canUpload: canUpload
        });
      }

      // Revoke any earlier pending invitations for this member
      var allInvites = Db_.readTable('Invitations');
      for (var j = 0; j < allInvites.length; j++) {
        if (allInvites[j].memberId === memberId && allInvites[j].status === 'PENDING') {
          Db_.updateRowByKey('Invitations', 'inviteId', allInvites[j].inviteId, {
            status: 'REVOKED'
          });
        }
      }

      var rawToken = Sec_.generateSecureToken(32);
      var tokenHash = Sec_.sha256Hex(rawToken);
      var inviteId = Sec_.generateId('inv');

      Db_.appendRow('Invitations', {
        inviteId: inviteId,
        memberId: memberId,
        invitedName: invitedName,
        invitedEmail: invitedEmail,
        phoneE164: phoneE164,
        role: role,
        walletPermissionsJson: JSON.stringify(normalizedAssignments),
        tokenHash: tokenHash,
        status: 'PENDING',
        expiresAt: expiresAt,
        acceptedAt: '',
        acceptedByEmail: '',
        createdByMemberId: ctx.member.memberId,
        createdAt: nowIso
      });

      var baseUrl = getAppUrl_();
      var inviteUrl = (baseUrl ? baseUrl : '') + '?invite=' + encodeURIComponent(rawToken);
      var waDigits = phoneE164.replace(/^\+/, '');
      var waMessage =
        'Hi ' + invitedName + ', you have been invited to join our private Family Vault (' + role + ' access).\n\n' +
        'Sign in using your Google account (' + invitedEmail + ') via this single-use link (expires in ' + expiryHours + ' hours):\n' +
        inviteUrl + '\n\n' +
        'Note: You will create your own private vault passphrase after verifying your Google account.';
      var whatsappUrl = 'https://wa.me/' + waDigits + '?text=' + encodeURIComponent(waMessage);

      Db_.logActivity(
        ctx.member.memberId,
        ctx.auth.email,
        'INVITE_CREATED',
        'INVITATION',
        inviteId,
        'Created single-use invitation for ' + invitedName + ' (' + invitedEmail + ', expires ' + expiresAt + ').',
        'SUCCESS'
      );

      return {
        inviteId: inviteId,
        memberId: memberId,
        invitedName: invitedName,
        invitedEmail: invitedEmail,
        phoneE164: phoneE164,
        role: role,
        expiresAt: expiresAt,
        inviteUrl: inviteUrl,
        whatsappUrl: whatsappUrl
      };
    });
  }

  function findInviteByToken_(rawToken) {
    var cleanToken = Sec_.validateInviteTokenFormat(rawToken);
    if (!cleanToken) return null;
    var hash = Sec_.sha256Hex(cleanToken);
    var invites = Db_.readTable('Invitations');
    for (var i = 0; i < invites.length; i++) {
      if (Sec_.constantTimeEqual(invites[i].tokenHash, hash)) {
        return invites[i];
      }
    }
    return null;
  }

  function validateInvitationForUser(rawToken, authenticatedEmail) {
    var invite = findInviteByToken_(rawToken);
    if (!invite) {
      return { valid: false, code: 'INVITE_INVALID', message: 'Invitation link is invalid or unrecognized.' };
    }
    if (invite.status === 'REVOKED') {
      return { valid: false, code: 'INVITE_REVOKED', message: 'This invitation was revoked by the family vault owner.' };
    }
    if (invite.status === 'ACCEPTED') {
      return { valid: false, code: 'INVITE_USED', message: 'This single-use invitation has already been accepted.' };
    }
    if (new Date(invite.expiresAt).getTime() <= Date.now()) {
      Db_.updateRowByKey('Invitations', 'inviteId', invite.inviteId, { status: 'EXPIRED' });
      return { valid: false, code: 'INVITE_EXPIRED', message: 'This invitation link has expired. Ask the owner for a new invitation.' };
    }
    if (invite.status !== 'PENDING') {
      return { valid: false, code: 'INVITE_INVALID', message: 'Invitation is no longer active.' };
    }

    var normAuth = Sec_.normalizeEmail(authenticatedEmail);
    var normInvited = Sec_.normalizeEmail(invite.invitedEmail);
    if (!normAuth || normAuth !== normInvited) {
      return {
        valid: false,
        code: 'INVITE_EMAIL_MISMATCH',
        expectedEmailHint: maskEmail_(normInvited),
        message: 'Authenticated Google account does not match the invited email address.'
      };
    }

    return {
      valid: true,
      inviteId: invite.inviteId,
      memberId: invite.memberId,
      invitedName: invite.invitedName,
      invitedEmail: normInvited,
      role: invite.role,
      expiresAt: invite.expiresAt
    };
  }

  function maskEmail_(email) {
    var parts = String(email || '').split('@');
    if (parts.length !== 2) return '***';
    var local = parts[0];
    var vis = local.slice(0, Math.min(2, local.length));
    return vis + '***@' + parts[1];
  }

  function completeInviteSetup(request) {
    var p = request || {};
    var authCtx = Auth_.resolveAuthContext(p);
    if (!authCtx.authenticated) {
      throw new Error(authCtx.code + ': ' + authCtx.message);
    }
    if (!Db_.isInitialized()) {
      throw new Error('VAULT_NOT_INITIALIZED: Family Vault is not initialized.');
    }

    var validatedPublicKey = Sec_.validatePublicKeyJwk(p.publicKeyJwk);
    var validatedWrappedPriv = Sec_.validateWrappedPrivateKey(p.wrappedPrivateKey, 'PBKDF2');
    var validatedRecoveryPriv = Sec_.validateWrappedPrivateKey(p.recoveryWrappedPrivateKey, 'RECOVERY');
    var validatedDedupKey = Sec_.validateWrappedDek(p.wrappedDedupKey);
    var fingerprint = Sec_.sanitizeText(p.keyFingerprint, 128);
    if (!fingerprint) throw new Error('Key fingerprint is required.');

    return Db_.withLock(function () {
      var check = validateInvitationForUser(p.inviteToken, authCtx.email);
      if (!check.valid) {
        Db_.logActivity('INVITE', authCtx.email, 'AUTH_FAILURE', 'INVITATION', '', 'Invitation rejected: ' + check.code, 'DENIED');
        throw new Error(check.code + ': ' + check.message);
      }

      var invite = findInviteByToken_(p.inviteToken);
      var now = new Date().toISOString();
      var member = Auth_.findMemberById(invite.memberId);
      if (!member) {
        throw new Error('Member profile associated with invitation was not found.');
      }

      var displayName = Sec_.sanitizeText(p.displayName || invite.invitedName || member.displayName, 80);

      // Mark invitation single-use ACCEPTED
      Db_.updateRowByKey('Invitations', 'inviteId', invite.inviteId, {
        status: 'ACCEPTED',
        acceptedAt: now,
        acceptedByEmail: authCtx.email
      });

      // Activate member with client-generated RSA-OAEP public key & passphrase-wrapped private key
      Db_.updateRowByKey('FamilyMembers', 'memberId', member.memberId, {
        displayName: displayName,
        email: authCtx.email,
        status: 'ACTIVE',
        loginEnabled: 'true',
        publicKeyJwk: validatedPublicKey,
        wrappedPrivateKey: validatedWrappedPriv,
        recoveryWrappedPrivateKey: validatedRecoveryPriv,
        wrappedDedupKey: validatedDedupKey,
        keyFingerprint: fingerprint,
        keyVersion: '1',
        updatedAt: now,
        lastLoginAt: now
      });

      // Apply initial wallet permissions specified in the invitation
      var assignments = JSON.parse(invite.walletPermissionsJson || '[]');
      Db_.deleteRowsMatching('Permissions', function (perm) {
        return perm.scopeType === 'WALLET' && perm.memberId === member.memberId;
      });
      for (var i = 0; i < assignments.length; i++) {
        var a = assignments[i];
        var level = invite.role === 'VIEWER' ? 'VIEW' : (a.accessLevel === 'EDIT' ? 'EDIT' : 'VIEW');
        var canUploadFlag = (invite.role === 'FAMILY_MEMBER' && member.canUpload === 'true' && level === 'EDIT' && a.canUpload) ? 'true' : 'false';
        Db_.appendRow('Permissions', {
          permissionId: Sec_.generateId('perm'),
          scopeType: 'WALLET',
          targetId: Sec_.sanitizeText(a.walletMemberId, 64),
          memberId: member.memberId,
          accessLevel: level,
          canDownload: a.canDownload !== false ? 'true' : 'false',
          canUpload: canUploadFlag,
          wrappedDekJson: '',
          status: 'ACTIVE',
          grantedBy: invite.createdByMemberId,
          createdAt: now,
          updatedAt: now
        });
      }

      Db_.logActivity(
        member.memberId,
        authCtx.email,
        'INVITE_ACCEPTED',
        'INVITATION',
        invite.inviteId,
        displayName + ' verified Google identity and enrolled encryption keys.',
        'SUCCESS'
      );

      return {
        accepted: true,
        memberId: member.memberId,
        sessionToken: authCtx.sessionToken || ''
      };
    });
  }

  function revokeInvitation(ctx, inviteId) {
    var cleanId = Sec_.sanitizeText(inviteId, 64);
    return Db_.withLock(function () {
      var invites = Db_.readTable('Invitations');
      var target = null;
      for (var i = 0; i < invites.length; i++) {
        if (invites[i].inviteId === cleanId) {
          target = invites[i];
          break;
        }
      }
      if (!target) throw new Error('Invitation not found.');
      if (target.status !== 'PENDING') {
        throw new Error('Only pending invitations can be revoked (current status: ' + target.status + ').');
      }
      Db_.updateRowByKey('Invitations', 'inviteId', cleanId, { status: 'REVOKED' });
      Db_.logActivity(ctx.member.memberId, ctx.auth.email, 'INVITE_REVOKED', 'INVITATION', cleanId, 'Revoked pending invitation for ' + target.invitedEmail + '.', 'SUCCESS');
      return { revoked: true, inviteId: cleanId };
    });
  }

  function listInvitationsForOwner() {
    var invites = Db_.readTable('Invitations');
    var nowMs = Date.now();
    var out = [];
    for (var i = 0; i < invites.length; i++) {
      var inv = invites[i];
      var status = inv.status;
      if (status === 'PENDING' && new Date(inv.expiresAt).getTime() <= nowMs) {
        status = 'EXPIRED';
      }
      out.push({
        inviteId: inv.inviteId,
        memberId: inv.memberId,
        invitedName: inv.invitedName,
        invitedEmail: inv.invitedEmail,
        phoneE164: inv.phoneE164,
        role: inv.role,
        status: status,
        expiresAt: inv.expiresAt,
        acceptedAt: inv.acceptedAt,
        createdAt: inv.createdAt
      });
    }
    out.sort(function (a, b) { return a.createdAt < b.createdAt ? 1 : -1; });
    return out;
  }

  return {
    createInvitation: createInvitation,
    validateInvitationForUser: validateInvitationForUser,
    completeInviteSetup: completeInviteSetup,
    revokeInvitation: revokeInvitation,
    listInvitationsForOwner: listInvitationsForOwner
  };
})();
