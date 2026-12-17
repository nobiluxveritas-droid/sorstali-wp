# Biztonsági teszteredmények

Futtatás: 2026-12-17, PHP 8.3.6, WordPress 7.2.0, MariaDB 10.11, PHPUnit 9.6. Csak szintetikus adatok.
Környezet: `security/tests/integration/setup-env.sh` (tiszta újraépítés), majd `run-tests.sh`.

**Összesen: 103 teszt, 1388 állítás – 103 Passed, 0 Failed.** (Nyers JUnit: `SECURITY_TEST_RESULTS.junit.xml`.)

| Kategória | Szám |
|---|---|
| Passed | 103 |
| Failed | 0 |
| Blocked | lásd lent (9) |
| Not Tested | lásd lent (8) |

## AuditAlarmTest – Unit (17)

- Passed: `testAuditChainVerifiesAndDetectsTampering`
- Passed: `testAuditDetectsDeletedRow`
- Passed: `testAuditStoresNoPersonalData`
- Passed: `testRedactor`
- Passed: `testP1IsNotifiedImmediatelyOnAllChannels`
- Passed: `testDedupAndCooldown`
- Passed: `testFirstP1NeverSuppressedByOpenP2`
- Passed: `testP3IsDigestedAndP4IsAuditOnly`
- Passed: `testEscalationWithoutAck`
- Passed: `testAckStopsEscalation`
- Passed: `testDeliveryFailureRetriesWithBackoffAndUsesOtherChannel`
- Passed: `testNotificationsContainNoPersonalData`
- Passed: `testTestAlertIsMarked`
- Passed: `testHeartbeatCarriesAuditHead`
- Passed: `testWebhookSignatureAndHttpsOnly`
- Passed: `testMailChannelNeedsRecipients`
- Passed: `testVaultDenialRaisesAlarmWithCorrelationId`

## CryptoTest – Unit (18)

- Passed: `testRoundTrip`
- Passed: `testNonceIsRandomPerEncryption`
- Passed: `testManipulatedCiphertextIsRejected with data set "flip ciphertext byte"`
- Passed: `testManipulatedCiphertextIsRejected with data set "flip nonce byte"`
- Passed: `testManipulatedCiphertextIsRejected with data set "flip version byte"`
- Passed: `testManipulatedCiphertextIsRejected with data set "truncate"`
- Passed: `testManipulatedCiphertextIsRejected with data set "empty"`
- Passed: `testManipulatedCiphertextIsRejected with data set "append"`
- Passed: `testWrongKeyIsRejected`
- Passed: `testWrongContextIsRejected`
- Passed: `testAadIsUnambiguous`
- Passed: `testInvalidKeyLengthRejected`
- Passed: `testKeyringRequiresStrictPermissions`
- Passed: `testKeyringRejectedInsideWebRoot`
- Passed: `testKeyringRejectsSymlink`
- Passed: `testKekRotationKeepsOldKeyUntilRetired`
- Passed: `testActiveKekCannotBeRetired`
- Passed: `testBlindIndexIsDeterministicAndDomainSeparated`

## IdentityTest – Unit (4)

- Passed: `testInternalCodeFormat`
- Passed: `testInternalCodesAreUniqueInLargeSample`
- Passed: `testInternalCodeDistributionIsUniform`
- Passed: `testSubjectIdIsRandomUuidV4`

## ImageTest – Unit (6)

- Passed: `testReencodingStripsMetadataAndPayload`
- Passed: `testRejectsNonImagesAndPhpDisguisedAsJpeg`
- Passed: `testRejectsTinyAndHugeDimensions`
- Passed: `testDownscalesLargeImages`
- Passed: `testBlobStorageRejectsWebrootAndLoosePermissions`
- Passed: `testBlobStoragePathsCannotEscape`

## VaultTest – Unit (21)

- Passed: `testProvisionCreatesIndependentIdentity`
- Passed: `testEachMemberHasADifferentDek`
- Passed: `testOwnerRoundTripAndCiphertextAtRest`
- Passed: `testOtherMemberCannotRead`
- Passed: `testOtherMemberCannotWrite`
- Passed: `testPairViewNeedsApprovedPairAndNeverSeesProof`
- Passed: `testMissingOrInvalidPurposeIsDenied`
- Passed: `testUnknownFieldIsDenied`
- Passed: `testModeratorReadsAreAllowedButVolumeLimited`
- Passed: `testMonitorModeAllowsButAlerts`
- Passed: `testRecordMovedToAnotherMemberIsRejected`
- Passed: `testRecordMovedToAnotherFieldIsRejected`
- Passed: `testWrongKeyringIsRejectedAndNeverReturnsPlaintext`
- Passed: `testDekRotationReencryptsAndDestroysOldKey`
- Passed: `testKekRotationRewrapsAllDeks`
- Passed: `testShredMakesDataUnrecoverable`
- Passed: `testLockedSubjectAndLockdown`
- Passed: `testBlobSwapAndRollbackDetected`
- Passed: `testDsarExportNeedsRecentAuth`
- Passed: `testBlindIndexSearchStaffOnly`
- Passed: `testHealth`

## HttpRegressionTest – HTTP fekete doboz (php -S + valódi WP front controller) (14)

- Passed: `testPublicSiteStaysClosedInMaintenance`
- Passed: `testAdminSignInStaysReachable`
- Passed: `testHelloPackHealthWorksForAdminWithNonce`
- Passed: `testHelloPackExceptionIsNarrow with data set "anonymous"`
- Passed: `testHelloPackExceptionIsNarrow with data set "admin without nonce"`
- Passed: `testHelloPackExceptionIsNarrow with data set "subscriber with nonce"`
- Passed: `testHelloPackExceptionIsNarrow with data set "admin, rest_route smuggling"`
- Passed: `testHelloPackExceptionIsNarrow with data set "admin, other namespace"`
- Passed: `testHelloPackExceptionIsNarrow with data set "admin, path traversal"`
- Passed: `testHelloPackExceptionIsNarrow with data set "admin, sorstali namespace"`
- Passed: `testOpenSiteHeadersAndMemberRoutes`
- Passed: `testPhotoUrlsAreObjectLevelProtected`
- Passed: `testTwoFactorEnforcementOnMemberRoutes`
- Passed: `testRestRateLimit`

## VaultIntegrationTest – Integráció (valódi WP 7.2 + MariaDB 10.11) (23)

- Passed: `testRegistrationProvisionsIndependentIdentity`
- Passed: `testProfileRestRoundTripIsEncryptedAtRest`
- Passed: `testQuestionnaireCompleteSaveAndReadBack`
- Passed: `testOtherMemberCannotReadOrWriteAnothersData`
- Passed: `testAnonymousIsRejectedOnMemberRoutes`
- Passed: `testPairMembersSeeEachOtherButNeverTheProofSelfie`
- Passed: `testPhotosAreEncryptedOutsideWebRootAndStripped`
- Passed: `testRejectsMaliciousUpload`
- Passed: `testModeratorReviewAndQuota`
- Passed: `testAdminSearchUsesBlindIndex`
- Passed: `testMatchingStillWorksThroughVault`
- Passed: `testVaultOutageNeverDeletesMembers`
- Passed: `testAccountDeletionShredsVaultData`
- Passed: `testRuntimeDbAccountCannotRewriteAuditOrDropTables`
- Passed: `testWordPressDbAccountCannotReachVault`
- Passed: `testSessionRevocationAndRestriction`
- Passed: `testLockdownLimitsAccessToOwnData`
- Passed: `testPrivilegeEscalationRaisesP1AndNotifiesWebhook`
- Passed: `testIntegrityMonitoringDetectsChangesAndUploadsPhp`
- Passed: `testOutboundUnknownHostIsReported`
- Passed: `testLogsAndAlertsContainNoPersonalData`
- Passed: `testMigrationCopyVerifyCutoverRollback`
- Passed: `testKekRotationThroughLiveVault`

## Blocked (élő rendszer / hozzáférés nélkül nem tesztelhető)

1. WP 2FA valódi user-meta kulcsa (`wp_2fa_enabled_methods`) – a teszt szimulálja; élő WP 2FA 4.3.0-n ellenőrizendő.
2. Valódi HelloPack Client 3.2.12 – teszt-fixtúra helyettesíti azonos útvonallal (`hellopack/v1/health`).
3. Elementor, Fluent Forms/CRM/SMTP, Kadence, Loginizer együttműködés – licenc/élő oldal kell.
4. Tárhely: sodium/GD/pdo_mysql, táblaszintű GRANT a wePanelben, cron – élő ellenőrzés.
5. Riasztás valódi címzettnek – jóváhagyás nélkül tilos.
6. Éles migráció (valódi adatok) – jóváhagyás nélkül tilos.
7. React frontend (forrás nincs) – csak a build fájlok érhetők el.
8. Páros/support chat migráció – még nincs implementálva (F-05).
9. Független heartbeat-fogadó – szolgáltatás nincs kiválasztva.

## Not Tested

1. Mentés → visszaállítás → visszafejtés teljes kör a tárhelyen.
2. Teljesítmény nagy taglétszámnál (matching 5000-es kvóta, vak index).
3. Penetrációs teszt / független emberi auditor.
4. PHP 7.4 futás (csak szintaktikai ellenőrzés a CI-ban).
5. MySQL 8 (CI-ban fut majd; helyben MariaDB).
6. Több egyidejű kérés versenyhelyzetei a napló hash-láncán (MySQL `FOR UPDATE` van, terheléses teszt nincs).
7. Index-kulcs rotáció (nincs implementálva).
8. CSP enforce mód valódi oldalon.
