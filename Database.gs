/**
 * Database.gs
 * Private Google Drive folder hierarchy and Google Sheets metadata database layer.
 *
 * Logical Tables:
 * - FamilyMembers
 * - Documents
 * - Categories
 * - Permissions
 * - Invitations
 * - ActivityLogs
 * - BackupRecords
 *
 * Security notes:
 * - Never creates public Drive sharing links.
 * - Neutralizes spreadsheet formula injection via Plain Text ('@') formatting and escaping.
 * - Never stores plaintext encryption keys, passphrases, recovery keys, or document binaries in Sheets.
 */

var Db_ = (function () {
  var PROPS = {
    INITIALIZED: 'FV_INITIALIZED',
    ROOT_FOLDER_ID: 'FV_ROOT_FOLDER_ID',
    DOCS_FOLDER_ID: 'FV_DOCS_FOLDER_ID',
    BACKUPS_FOLDER_ID: 'FV_BACKUPS_FOLDER_ID',
    AVATARS_FOLDER_ID: 'FV_AVATARS_FOLDER_ID',
    SPREADSHEET_ID: 'FV_SPREADSHEET_ID',
    SECONDARY_BACKUP_FOLDER_ID: 'FV_SECONDARY_BACKUP_FOLDER_ID',
    BACKUP_SCHEDULE: 'FV_BACKUP_SCHEDULE'
  };

  var SCHEMA = {
    FamilyMembers: [
      'memberId',
      'displayName',
      'relationshipLabel',
      'email',
      'phoneE164',
      'role',
      'status',
      'loginEnabled',
      'canUpload',
      'avatarFileId',
      'publicKeyJwk',
      'wrappedPrivateKey',
      'recoveryWrappedPrivateKey',
      'wrappedDedupKey',
      'keyFingerprint',
      'keyVersion',
      'createdAt',
      'updatedAt',
      'lastLoginAt'
    ],
    Documents: [
      'docId',
      'walletMemberId',
      'uploadedByMemberId',
      'docName',
      'categoryId',
      'categoryName',
      'issueDate',
      'expiryDate',
      'encryptedDetailsJson',
      'partsJson',
      'dedupTag',
      'isFavourite',
      'keyVersion',
      'status',
      'createdAt',
      'updatedAt'
    ],
    Categories: [
      'categoryId',
      'name',
      'icon',
      'colorTheme',
      'isDefault',
      'sortOrder',
      'createdBy',
      'createdAt',
      'updatedAt'
    ],
    Permissions: [
      'permissionId',
      'scopeType',
      'targetId',
      'memberId',
      'accessLevel',
      'canDownload',
      'canUpload',
      'wrappedDekJson',
      'status',
      'grantedBy',
      'createdAt',
      'updatedAt'
    ],
    Invitations: [
      'inviteId',
      'memberId',
      'invitedName',
      'invitedEmail',
      'phoneE164',
      'role',
      'walletPermissionsJson',
      'tokenHash',
      'status',
      'expiresAt',
      'acceptedAt',
      'acceptedByEmail',
      'createdByMemberId',
      'createdAt'
    ],
    ActivityLogs: [
      'logId',
      'timestamp',
      'actorMemberId',
      'actorEmail',
      'eventType',
      'targetType',
      'targetId',
      'summary',
      'status'
    ],
    BackupRecords: [
      'backupId',
      'backupType',
      'driveFileId',
      'driveFolderId',
      'secondaryDriveFileId',
      'fileName',
      'manifestSha256',
      'archiveSha256',
      'documentCount',
      'partCount',
      'byteSize',
      'verificationStatus',
      'restoreTestedAt',
      'restoreTestStatus',
      'notes',
      'createdBy',
      'createdAt'
    ]
  };

  var DEFAULT_CATEGORIES = [
    { name: 'Identity Documents', icon: 'badge', colorTheme: 'forest' },
    { name: 'Driving Documents', icon: 'directions_car', colorTheme: 'emerald' },
    { name: 'Travel Documents', icon: 'flight_takeoff', colorTheme: 'teal' },
    { name: 'Banking Documents', icon: 'account_balance', colorTheme: 'pine' },
    { name: 'Medical Documents', icon: 'medical_services', colorTheme: 'mint' },
    { name: 'Education Documents', icon: 'school', colorTheme: 'sage' },
    { name: 'Property Documents', icon: 'home_work', colorTheme: 'moss' },
    { name: 'Insurance Documents', icon: 'health_and_safety', colorTheme: 'olive' },
    { name: 'Other Documents', icon: 'folder_copy', colorTheme: 'slate' }
  ];

  var _ssCache = null;

  function getProps_() {
    return PropertiesService.getScriptProperties();
  }

  function withLock(fn) {
    var lock = LockService.getScriptLock();
    lock.waitLock(25000);
    try {
      return fn();
    } finally {
      lock.releaseLock();
    }
  }

  function isInitialized() {
    var p = getProps_();
    return p.getProperty(PROPS.INITIALIZED) === 'true' && !!p.getProperty(PROPS.SPREADSHEET_ID);
  }

  function getIds() {
    var p = getProps_();
    return {
      rootFolderId: p.getProperty(PROPS.ROOT_FOLDER_ID) || '',
      docsFolderId: p.getProperty(PROPS.DOCS_FOLDER_ID) || '',
      backupsFolderId: p.getProperty(PROPS.BACKUPS_FOLDER_ID) || '',
      avatarsFolderId: p.getProperty(PROPS.AVATARS_FOLDER_ID) || '',
      spreadsheetId: p.getProperty(PROPS.SPREADSHEET_ID) || '',
      secondaryBackupFolderId: p.getProperty(PROPS.SECONDARY_BACKUP_FOLDER_ID) || '',
      backupSchedule: p.getProperty(PROPS.BACKUP_SCHEDULE) || 'DAILY'
    };
  }

  function setPrivateSharing_(driveItem) {
    try {
      driveItem.setSharing(DriveApp.Access.PRIVATE, DriveApp.Permission.NONE);
    } catch (e) {
      // Some Workspace policies disallow redundant sharing calls on newly created private items.
    }
  }

  function getSpreadsheet_() {
    if (_ssCache) return _ssCache;
    var ssId = getProps_().getProperty(PROPS.SPREADSHEET_ID);
    if (!ssId) {
      throw new Error('Family Vault database is not initialized.');
    }
    _ssCache = SpreadsheetApp.openById(ssId);
    return _ssCache;
  }

  function getSheet_(tableName) {
    if (!SCHEMA[tableName]) {
      throw new Error('Unknown database table: ' + tableName);
    }
    var ss = getSpreadsheet_();
    var sheet = ss.getSheetByName(tableName);
    if (!sheet) {
      sheet = ss.insertSheet(tableName);
      var headers = SCHEMA[tableName];
      sheet.getRange(1, 1, 1, headers.length).setValues([headers]);
      sheet.setFrozenRows(1);
    }
    return sheet;
  }

  function ensureHeaders_(sheet, headers) {
    sheet.getRange(1, 1, 1, headers.length).setValues([headers]);
    sheet.getRange(1, 1, 1, headers.length)
      .setFontWeight('bold')
      .setBackground('#0F2E22')
      .setFontColor('#FFFFFF');
    sheet.setFrozenRows(1);
  }

  function initializeDatabaseAndDrive(ownerSetup) {
    return withLock(function () {
      if (isInitialized()) {
        throw new Error('Family Vault is already initialized.');
      }

      var now = new Date().toISOString();
      var rootFolder = DriveApp.createFolder('Family Vault');
      setPrivateSharing_(rootFolder);

      var docsFolder = rootFolder.createFolder('Encrypted Documents');
      setPrivateSharing_(docsFolder);

      var backupsFolder = rootFolder.createFolder('Encrypted Backups');
      setPrivateSharing_(backupsFolder);

      var avatarsFolder = rootFolder.createFolder('Member Avatars');
      setPrivateSharing_(avatarsFolder);

      var ss = SpreadsheetApp.create('Family Vault Metadata');
      var ssFile = DriveApp.getFileById(ss.getId());
      setPrivateSharing_(ssFile);
      ssFile.moveTo(rootFolder);

      var tableNames = Object.keys(SCHEMA);
      var firstSheet = ss.getSheets()[0];
      firstSheet.setName(tableNames[0]);
      ensureHeaders_(firstSheet, SCHEMA[tableNames[0]]);

      for (var i = 1; i < tableNames.length; i++) {
        var s = ss.insertSheet(tableNames[i]);
        ensureHeaders_(s, SCHEMA[tableNames[i]]);
      }

      _ssCache = ss;

      // Seed default categories
      var catSheet = getSheet_('Categories');
      var catRows = [];
      for (var c = 0; c < DEFAULT_CATEGORIES.length; c++) {
        var catDef = DEFAULT_CATEGORIES[c];
        catRows.push([
          'cat_' + (c + 1),
          catDef.name,
          catDef.icon,
          catDef.colorTheme,
          'true',
          String(c + 1),
          ownerSetup.memberId,
          now,
          now
        ]);
      }
      var catRange = catSheet.getRange(2, 1, catRows.length, SCHEMA.Categories.length);
      catRange.setNumberFormat('@');
      catRange.setValues(catRows);

      // Insert Owner row
      var ownerRow = objToRow_('FamilyMembers', {
        memberId: ownerSetup.memberId,
        displayName: ownerSetup.displayName,
        relationshipLabel: ownerSetup.relationshipLabel || 'Owner',
        email: ownerSetup.email,
        phoneE164: ownerSetup.phoneE164 || '',
        role: 'OWNER',
        status: 'ACTIVE',
        loginEnabled: 'true',
        canUpload: 'true',
        avatarFileId: '',
        publicKeyJwk: ownerSetup.publicKeyJwk,
        wrappedPrivateKey: ownerSetup.wrappedPrivateKey,
        recoveryWrappedPrivateKey: ownerSetup.recoveryWrappedPrivateKey,
        wrappedDedupKey: ownerSetup.wrappedDedupKey,
        keyFingerprint: ownerSetup.keyFingerprint,
        keyVersion: '1',
        createdAt: now,
        updatedAt: now,
        lastLoginAt: now
      });
      var memSheet = getSheet_('FamilyMembers');
      var memRange = memSheet.getRange(2, 1, 1, SCHEMA.FamilyMembers.length);
      memRange.setNumberFormat('@');
      memRange.setValues([ownerRow]);

      // Grant Owner full WALLET permission on their own wallet
      var permRow = objToRow_('Permissions', {
        permissionId: Sec_.generateId('perm'),
        scopeType: 'WALLET',
        targetId: ownerSetup.memberId,
        memberId: ownerSetup.memberId,
        accessLevel: 'OWNER',
        canDownload: 'true',
        canUpload: 'true',
        wrappedDekJson: '',
        status: 'ACTIVE',
        grantedBy: ownerSetup.memberId,
        createdAt: now,
        updatedAt: now
      });
      var permSheet = getSheet_('Permissions');
      var permRange = permSheet.getRange(2, 1, 1, SCHEMA.Permissions.length);
      permRange.setNumberFormat('@');
      permRange.setValues([permRow]);

      var props = getProps_();
      props.setProperties({
        FV_ROOT_FOLDER_ID: rootFolder.getId(),
        FV_DOCS_FOLDER_ID: docsFolder.getId(),
        FV_BACKUPS_FOLDER_ID: backupsFolder.getId(),
        FV_AVATARS_FOLDER_ID: avatarsFolder.getId(),
        FV_SPREADSHEET_ID: ss.getId(),
        FV_BACKUP_SCHEDULE: 'DAILY',
        FV_INITIALIZED: 'true'
      });

      logActivity(
        ownerSetup.memberId,
        ownerSetup.email,
        'VAULT_INITIALIZED',
        'VAULT',
        rootFolder.getId(),
        'Initialized private Drive vault and metadata database.',
        'SUCCESS'
      );

      return getIds();
    });
  }

  function objToRow_(tableName, obj) {
    var headers = SCHEMA[tableName];
    var row = [];
    for (var i = 0; i < headers.length; i++) {
      var col = headers[i];
      var val = obj[col];
      row.push(Sec_.sanitizeSheetCell(val === undefined || val === null ? '' : String(val)));
    }
    return row;
  }

  function rowToObj_(headers, row) {
    var obj = {};
    for (var i = 0; i < headers.length; i++) {
      obj[headers[i]] = Sec_.unsanitizeSheetCell(row[i] === undefined || row[i] === null ? '' : String(row[i]));
    }
    return obj;
  }

  function readTable(tableName) {
    var sheet = getSheet_(tableName);
    var lastRow = sheet.getLastRow();
    var headers = SCHEMA[tableName];
    if (lastRow < 2) return [];
    var values = sheet.getRange(2, 1, lastRow - 1, headers.length).getValues();
    var results = [];
    for (var r = 0; r < values.length; r++) {
      // Skip completely empty trailing rows
      var hasData = false;
      for (var c = 0; c < values[r].length; c++) {
        if (values[r][c] !== '' && values[r][c] !== null) {
          hasData = true;
          break;
        }
      }
      if (hasData) {
        results.push(rowToObj_(headers, values[r]));
      }
    }
    return results;
  }

  function appendRow(tableName, obj) {
    var sheet = getSheet_(tableName);
    var headers = SCHEMA[tableName];
    var row = objToRow_(tableName, obj);
    var targetRow = Math.max(sheet.getLastRow() + 1, 2);
    var range = sheet.getRange(targetRow, 1, 1, headers.length);
    range.setNumberFormat('@');
    range.setValues([row]);
    return obj;
  }

  function updateRowByKey(tableName, keyCol, keyVal, patchObj) {
    var sheet = getSheet_(tableName);
    var headers = SCHEMA[tableName];
    var keyIdx = headers.indexOf(keyCol);
    if (keyIdx === -1) {
      throw new Error('Invalid key column ' + keyCol + ' on ' + tableName);
    }
    var lastRow = sheet.getLastRow();
    if (lastRow < 2) return null;
    var values = sheet.getRange(2, 1, lastRow - 1, headers.length).getValues();
    for (var r = 0; r < values.length; r++) {
      var cellVal = Sec_.unsanitizeSheetCell(String(values[r][keyIdx] || ''));
      if (cellVal === String(keyVal)) {
        var existing = rowToObj_(headers, values[r]);
        var updated = {};
        for (var k in existing) {
          if (Object.prototype.hasOwnProperty.call(existing, k)) {
            updated[k] = existing[k];
          }
        }
        for (var p in patchObj) {
          if (Object.prototype.hasOwnProperty.call(patchObj, p) && patchObj[p] !== undefined) {
            updated[p] = patchObj[p] === null ? '' : String(patchObj[p]);
          }
        }
        var newRow = objToRow_(tableName, updated);
        var range = sheet.getRange(r + 2, 1, 1, headers.length);
        range.setNumberFormat('@');
        range.setValues([newRow]);
        return updated;
      }
    }
    return null;
  }

  function deleteRowsMatching(tableName, predicateFn) {
    var sheet = getSheet_(tableName);
    var headers = SCHEMA[tableName];
    var lastRow = sheet.getLastRow();
    if (lastRow < 2) return 0;
    var values = sheet.getRange(2, 1, lastRow - 1, headers.length).getValues();
    var kept = [];
    var removed = 0;
    for (var r = 0; r < values.length; r++) {
      var obj = rowToObj_(headers, values[r]);
      if (predicateFn(obj)) {
        removed++;
      } else {
        kept.push(objToRow_(tableName, obj));
      }
    }
    if (removed > 0) {
      sheet.getRange(2, 1, lastRow - 1, headers.length).clearContent();
      if (kept.length > 0) {
        var range = sheet.getRange(2, 1, kept.length, headers.length);
        range.setNumberFormat('@');
        range.setValues(kept);
      }
    }
    return removed;
  }

  function logActivity(actorMemberId, actorEmail, eventType, targetType, targetId, summary, status) {
    try {
      if (!isInitialized()) return;
      appendRow('ActivityLogs', {
        logId: Sec_.generateId('log'),
        timestamp: new Date().toISOString(),
        actorMemberId: Sec_.sanitizeText(actorMemberId || 'SYSTEM', 64),
        actorEmail: Sec_.sanitizeText(actorEmail || 'system', 120),
        eventType: Sec_.sanitizeText(eventType, 48),
        targetType: Sec_.sanitizeText(targetType || '', 48),
        targetId: Sec_.sanitizeText(targetId || '', 80),
        summary: Sec_.redactSummary(summary || ''),
        status: Sec_.sanitizeText(status || 'SUCCESS', 24)
      });
    } catch (e) {
      // Never allow audit logging failure to mask upstream error context; log to Stackdriver.
      console.error('Activity log write error:', e && e.message);
    }
  }

  function snapshotAllTables() {
    var tableNames = Object.keys(SCHEMA);
    var snapshot = {};
    for (var i = 0; i < tableNames.length; i++) {
      snapshot[tableNames[i]] = readTable(tableNames[i]);
    }
    return snapshot;
  }

  function replaceTableRows(tableName, rows) {
    var sheet = getSheet_(tableName);
    var headers = SCHEMA[tableName];
    var lastRow = sheet.getLastRow();
    if (lastRow >= 2) {
      sheet.getRange(2, 1, lastRow - 1, headers.length).clearContent();
    }
    if (rows && rows.length > 0) {
      var matrix = [];
      for (var i = 0; i < rows.length; i++) {
        matrix.push(objToRow_(tableName, rows[i]));
      }
      var range = sheet.getRange(2, 1, matrix.length, headers.length);
      range.setNumberFormat('@');
      range.setValues(matrix);
    }
  }

  function setSecondaryBackupFolderId(folderId) {
    getProps_().setProperty(PROPS.SECONDARY_BACKUP_FOLDER_ID, Sec_.sanitizeText(folderId, 128));
  }

  function setBackupSchedule(scheduleMode) {
    getProps_().setProperty(PROPS.BACKUP_SCHEDULE, Sec_.sanitizeText(scheduleMode, 24));
  }

  return {
    SCHEMA: SCHEMA,
    DEFAULT_CATEGORIES: DEFAULT_CATEGORIES,
    withLock: withLock,
    isInitialized: isInitialized,
    getIds: getIds,
    setPrivateSharing: setPrivateSharing_,
    initializeDatabaseAndDrive: initializeDatabaseAndDrive,
    readTable: readTable,
    appendRow: appendRow,
    updateRowByKey: updateRowByKey,
    deleteRowsMatching: deleteRowsMatching,
    logActivity: logActivity,
    snapshotAllTables: snapshotAllTables,
    replaceTableRows: replaceTableRows,
    setSecondaryBackupFolderId: setSecondaryBackupFolderId,
    setBackupSchedule: setBackupSchedule
  };
})();
