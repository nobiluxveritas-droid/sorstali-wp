# Biztonsági teszteredmények

Futtatás: 2026-12-17, PHP 8.3.6, WordPress 7.2.0, MariaDB 10.11, PHPUnit 9.6, tiszta környezet (`setup-env.sh`). Csak szintetikus adatok.
A GitHub Actions ugyanezt MySQL 8-cal is futtatja minden PR-en.

**Összesen: 126 teszt, 1590 állítás – 126 Passed, 0 Failed.** (Nyers JUnit: `SECURITY_TEST_RESULTS.junit.xml`.)

| Kategória | Szám |
|---|---|
| Passed | 126 |
| Failed | 0 |
| Blocked | 8 |
| Not Tested | 8 |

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

## ChannelTest – Unit (chat-titkosítás) (14)

- Passed: `testParticipantsRoundTripAndCiphertextAtRest`
- Passed: `testEachConversationHasItsOwnKey`
- Passed: `testNonParticipantIsAlwaysDeniedEvenInMonitorMode`
- Passed: `testOtherPurposesCannotOpenChats`
- Passed: `testSingleParticipantListIsRejected`
- Passed: `testMessageMovedToAnotherConversationFails`
- Passed: `testReattributedAuthorFails`
- Passed: `testTamperedCiphertextAndFormatAreRejected`
- Passed: `testRotationKeepsOldMessagesReadable`
- Passed: `testKekRotationRewrapsConversationKeys`
- Passed: `testShredMakesConversationUnreadable`
- Passed: `testLockdownBlocksChatButMigrationContinues`
- Passed: `testBulkConversationReadsAreLimited`
- Passed: `testAuditIsPerConversationNotPerMessageAndHasNoText`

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

## ChatIntegrationTest – Integráció – chat, migráció, telefonszám (6)

- Passed: `testPairChatIsEncryptedPerConversation`
- Passed: `testMovedMessageIsDropped`
- Passed: `testSupportChatIsEncryptedAndOnlyMemberAndModeratorRead`
- Passed: `testLegacyMessagesMigrateAndRollBack`
- Passed: `testDeletingThePairShredsTheConversation`
- Passed: `testOnlyHungarianPhoneNumbersAreAccepted`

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

## SetupAdminTest – Integráció – beállító/állapot oldal (3)

- Passed: `testChecksPassInConfiguredEnvironment`
- Passed: `testStepsAreIdempotentAndReportCounts`
- Passed: `testStatusPageShowsOnlyCiphertextAndIsAdminOnly`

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
## Blocked (élő rendszer / jóváhagyás nélkül nem tesztelhető)

1. WP 2FA valódi user-meta kulcsa (`wp_2fa_enabled_methods`) – a teszt szimulálja; élő WP 2FA 4.3.0-n ellenőrizendő.
2. Valódi HelloPack Client 3.2.12 – teszt-fixtúra helyettesíti azonos útvonallal (`hellopack/v1/health`).
3. Elementor, Fluent Forms/CRM/SMTP, Kadence, Loginizer együttműködés – licenc/élő oldal kell.
4. Tárhely: sodium/GD/pdo_mysql, táblaszintű GRANT a wePanelben, cron – élő ellenőrzés.
5. Riasztás valódi címzettnek (info@sorstali.hu) – tesztlevél csak külön jóváhagyással.
6. Éles migráció (valódi adatok, profil + chat) – jóváhagyás nélkül tilos.
7. React frontend (forrás nincs) – csak a build fájlok érhetők el; a +36 szabályt a szerver kényszeríti.
8. Független heartbeat-fogadó – szolgáltatás még nincs regisztrálva.

## Not Tested

1. Mentés → visszaállítás → visszafejtés teljes kör a tárhelyen.
2. Teljesítmény nagy taglétszámnál (matching kvóta, vak index, sok chatüzenet).
3. Penetrációs teszt / független emberi auditor.
4. PHP 7.4 futás (csak szintaktikai ellenőrzés a CI-ban).
5. Több egyidejű kérés versenyhelyzetei a napló hash-láncán terhelés alatt.
6. Index-kulcs rotáció (nincs implementálva).
7. CSP enforce mód valódi oldalon.
8. Valódi régi (0.9.38) chatüzenetek migrációja – csak szintetikus régi formátumú üzenetekkel tesztelve.
