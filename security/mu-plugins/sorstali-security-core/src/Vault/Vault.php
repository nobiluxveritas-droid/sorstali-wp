<?php
declare(strict_types=1);

namespace SorsTali\Security\Vault;

use PDO;
use SorsTali\Security\Alarm\Alarm;
use SorsTali\Security\Audit\AuditLog;
use SorsTali\Security\Crypto\Aead;
use SorsTali\Security\Crypto\CryptoException;
use SorsTali\Security\Crypto\KeyProvider;
use SorsTali\Security\Identity\IdentityGenerator;

/**
 * SorsTali Secure Vault (variant A: in-process library, separate database and
 * DB account, keyring outside the web root).
 *
 * Envelope encryption:
 *   KEK (keyring / KMS)  --wraps-->  per-member DEK (256 bit, versioned)
 *   DEK  --XChaCha20-Poly1305-->  field ciphertext
 * AAD binds every ciphertext to: subject uuid, field name, DEK version and
 * format version, so a record copied to another member, another field or an
 * old key version fails authentication.
 *
 * Every access is authorized by Policy, counted for bulk-access detection and
 * written to the hash-chained audit log. Failures never fall back to plaintext.
 */
final class Vault
{
    public const MODE_MONITOR = 'monitor';
    public const MODE_ENFORCE = 'enforce';

    /** @var PDO */
    private $db;
    /** @var string */
    private $p;
    /** @var KeyProvider */
    private $keys;
    /** @var Policy */
    private $policy;
    /** @var AuditLog */
    private $audit;
    /** @var Alarm|null */
    private $alarm;
    /** @var string */
    private $mode;
    /** @var bool */
    private $lockdown = false;
    /** @var array<string,string> DEK cache for this request only: "uuid:version" => key */
    private $dekCache = [];
    /** @var array<string,array<string,mixed>> */
    private $subjectCache = [];
    /** @var array<string,bool> distinct-subject counters already checked in this request */
    private $seen = [];
    /** @var int */
    private $decryptFailures = 0;
    /** @var BlobStorage|null */
    private $blobs;

    public function __construct(PDO $db, KeyProvider $keys, Policy $policy, AuditLog $audit, ?Alarm $alarm = null,
                                string $mode = self::MODE_ENFORCE, string $prefix = 'stv_')
    {
        $this->db = $db;
        $this->keys = $keys;
        $this->policy = $policy;
        $this->audit = $audit;
        $this->alarm = $alarm;
        $this->mode = $mode === self::MODE_MONITOR ? self::MODE_MONITOR : self::MODE_ENFORCE;
        $this->p = $prefix;
    }

    public function setLockdown(bool $on): void
    {
        $this->lockdown = $on;
    }

    public function mode(): string
    {
        return $this->mode;
    }

    // ------------------------------------------------------------------
    // Subjects (identity records)
    // ------------------------------------------------------------------

    /**
     * Create the member's vault identity: random subject uuid, 20-char internal
     * code, first DEK. Idempotent per WP user id.
     *
     * @return array{subject_uuid:string,internal_code:string,created:bool}
     */
    public function provision(int $wpUserId, string $actor = 'system:provision'): array
    {
        if ($wpUserId <= 0) {
            throw new VaultException('denied', 'invalid_user');
        }
        $existing = $this->subjectByWpId($wpUserId);
        if ($existing) {
            return ['subject_uuid' => $existing['subject_uuid'], 'internal_code' => $existing['internal_code'], 'created' => false];
        }
        $now = time();
        for ($attempt = 0; $attempt < 5; $attempt++) {
            $uuid = IdentityGenerator::subjectId();
            $code = IdentityGenerator::internalCode();
            $this->db->beginTransaction();
            try {
                // Uniqueness: UNIQUE indexes on subject_uuid, internal_code and wp_user_id.
                $this->db->prepare("INSERT INTO {$this->p}subjects (subject_uuid, wp_user_id, internal_code, status, created_at, updated_at)
                    VALUES (?,?,?,?,?,?)")->execute([$uuid, $wpUserId, $code, 'active', $now, $now]);
                $this->insertDek($uuid, 1, $now);
                $this->audit->append($actor, 'subject:provision', $uuid, AccessContext::SYSTEM, 'allow', '', ['dek_version' => 1, 'kek_id' => $this->keys->activeKekId()]);
                $this->db->commit();
                unset($this->subjectCache['wp:' . $wpUserId]);
                return ['subject_uuid' => $uuid, 'internal_code' => $code, 'created' => true];
            } catch (\PDOException $e) {
                $this->db->rollBack();
                $again = $this->subjectByWpId($wpUserId);
                if ($again) { // concurrent provisioning for the same user
                    return ['subject_uuid' => $again['subject_uuid'], 'internal_code' => $again['internal_code'], 'created' => false];
                }
                // else: uuid/code collision (astronomically unlikely) - retry with new values
            }
        }
        throw new VaultException('unavailable', 'provision_failed', isset($e) ? $e : null);
    }

    /** @return array<string,mixed>|null */
    public function subjectByWpId(int $wpUserId): ?array
    {
        $k = 'wp:' . $wpUserId;
        if (!array_key_exists($k, $this->subjectCache)) {
            $st = $this->db->prepare("SELECT * FROM {$this->p}subjects WHERE wp_user_id = ?");
            $st->execute([$wpUserId]);
            $this->subjectCache[$k] = $st->fetch(PDO::FETCH_ASSOC) ?: null;
        }
        return $this->subjectCache[$k];
    }

    public function setSubjectStatus(int $wpUserId, string $status, string $actor): void
    {
        if (!in_array($status, ['active', 'locked', 'revoked'], true)) {
            throw new \InvalidArgumentException('status');
        }
        $s = $this->requireSubject($wpUserId);
        $this->db->prepare("UPDATE {$this->p}subjects SET status = ?, updated_at = ? WHERE subject_uuid = ? AND status <> 'shredded'")
            ->execute([$status, time(), $s['subject_uuid']]);
        $this->subjectCache = [];
        $this->audit->append($actor, 'subject:' . $status, $s['subject_uuid'], AccessContext::SYSTEM, 'allow', '');
    }

    // ------------------------------------------------------------------
    // Field data
    // ------------------------------------------------------------------

    public function put(AccessContext $ctx, int $wpUserId, string $field, string $plaintext): void
    {
        $s = $this->authorize($ctx, $wpUserId, $field, Policy::WRITE);
        [$version, $dek] = $this->activeDek($s['subject_uuid']);
        $ct = Aead::encrypt($plaintext, self::recordAad($s['subject_uuid'], $field, $version), $dek);
        $this->upsertRecord($s['subject_uuid'], $field, $version, $ct);
        $this->audit->append($ctx->actor, 'write:' . $field, $s['subject_uuid'], $ctx->purpose, 'allow', $ctx->correlationId, ['field' => $field]);
    }

    public function get(AccessContext $ctx, int $wpUserId, string $field): ?string
    {
        $s = $this->authorize($ctx, $wpUserId, $field, Policy::READ);
        $st = $this->db->prepare("SELECT dek_version, ciphertext FROM {$this->p}records WHERE subject_uuid = ? AND field = ?");
        $st->execute([$s['subject_uuid'], $field]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if (!$row || $row['ciphertext'] === null) {
            return null;
        }
        $version = (int) $row['dek_version'];
        try {
            $pt = Aead::decrypt(self::blob($row['ciphertext']), self::recordAad($s['subject_uuid'], $field, $version), $this->dek($s['subject_uuid'], $version));
        } catch (CryptoException $e) {
            $this->integrityFailure($ctx, $s['subject_uuid'], $field, $e->getMessage());
            throw new VaultException('integrity', 'record_rejected');
        }
        $this->audit->append($ctx->actor, 'read:' . $field, $s['subject_uuid'], $ctx->purpose, 'allow', $ctx->correlationId, ['field' => $field]);
        return $pt;
    }

    /** Presence check without decryption (used for "is the photo uploaded" style logic). */
    public function has(int $wpUserId, string $field): bool
    {
        $s = $this->subjectByWpId($wpUserId);
        if (!$s || $s['status'] === 'shredded') {
            return false;
        }
        $st = $this->db->prepare("SELECT 1 FROM {$this->p}records WHERE subject_uuid = ? AND field = ? AND ciphertext IS NOT NULL");
        $st->execute([$s['subject_uuid'], $field]);
        return (bool) $st->fetchColumn();
    }

    public function delete(AccessContext $ctx, int $wpUserId, string $field): void
    {
        $s = $this->authorize($ctx, $wpUserId, $field, Policy::DELETE);
        $this->db->prepare("UPDATE {$this->p}records SET ciphertext = NULL, updated_at = ? WHERE subject_uuid = ? AND field = ?")
            ->execute([time(), $s['subject_uuid'], $field]);
        $this->audit->append($ctx->actor, 'delete:' . $field, $s['subject_uuid'], $ctx->purpose, 'allow', $ctx->correlationId, ['field' => $field]);
    }

    /**
     * All of a member's own data, for the GDPR access/portability request.
     * Requires purpose dsar_export with recent re-authentication.
     *
     * @return array<string,string>
     */
    public function export(AccessContext $ctx, int $wpUserId): array
    {
        $s = $this->requireSubject($wpUserId);
        $st = $this->db->prepare("SELECT field FROM {$this->p}records WHERE subject_uuid = ? AND ciphertext IS NOT NULL ORDER BY field");
        $st->execute([$s['subject_uuid']]);
        $out = [];
        foreach ($st->fetchAll(PDO::FETCH_COLUMN) as $field) {
            $v = $this->get($ctx, $wpUserId, (string) $field);
            if ($v !== null) {
                $out[(string) $field] = $v;
            }
        }
        return $out;
    }

    public function setBlobStorage(BlobStorage $storage): void
    {
        $this->blobs = $storage;
    }

    /**
     * Store a large binary (photo) outside the database. The vault record of
     * the field holds the SHA-256 of the encrypted blob, so an older or foreign
     * file put in its place is rejected on read.
     */
    public function putBlob(AccessContext $ctx, int $wpUserId, string $field, string $bytes): void
    {
        $s = $this->authorize($ctx, $wpUserId, $field, Policy::WRITE);
        $uuid = $s['subject_uuid'];
        [$version, $dek] = $this->activeDek($uuid);
        $blob = Aead::encrypt($bytes, self::recordAad($uuid, $field . '#blob', $version), $dek);
        $this->requireBlobs()->write($uuid, $field, $version, $blob);
        $this->upsertRecord($uuid, $field, $version, Aead::encrypt(hash('sha256', $blob), self::recordAad($uuid, $field, $version), $dek));
        $this->audit->append($ctx->actor, 'write:' . $field, $uuid, $ctx->purpose, 'allow', $ctx->correlationId, ['field' => $field]);
    }

    public function getBlob(AccessContext $ctx, int $wpUserId, string $field): ?string
    {
        $digest = $this->get($ctx, $wpUserId, $field); // authorizes, checks volume, audits
        if ($digest === null) {
            return null;
        }
        $s = $this->requireSubject($wpUserId);
        $uuid = $s['subject_uuid'];
        $version = $this->recordVersion($uuid, $field);
        $blob = $this->requireBlobs()->read($uuid, $field, $version);
        if ($blob === null || !hash_equals($digest, hash('sha256', $blob))) {
            $this->integrityFailure($ctx, $uuid, $field, 'blob_digest_mismatch');
            throw new VaultException('integrity', 'blob_rejected');
        }
        try {
            return Aead::decrypt($blob, self::recordAad($uuid, $field . '#blob', $version), $this->dek($uuid, $version));
        } catch (CryptoException $e) {
            $this->integrityFailure($ctx, $uuid, $field, $e->getMessage());
            throw new VaultException('integrity', 'blob_rejected');
        }
    }

    public function deleteBlob(AccessContext $ctx, int $wpUserId, string $field): void
    {
        $this->delete($ctx, $wpUserId, $field);
        $s = $this->requireSubject($wpUserId);
        $this->requireBlobs()->remove($s['subject_uuid'], $field);
    }

    private function recordVersion(string $uuid, string $field): int
    {
        $st = $this->db->prepare("SELECT dek_version FROM {$this->p}records WHERE subject_uuid = ? AND field = ?");
        $st->execute([$uuid, $field]);
        return (int) $st->fetchColumn();
    }

    private function requireBlobs(): BlobStorage
    {
        if (!$this->blobs) {
            throw new VaultException('unavailable', 'blob_storage_missing');
        }
        return $this->blobs;
    }

    // ------------------------------------------------------------------
    // Blind index (exact-match search without decrypting everyone)
    // ------------------------------------------------------------------

    /** @param string[] $values normalized search terms (e.g. name tokens, E.164 phone) */
    public function setBlindIndex(int $wpUserId, string $domain, array $values): void
    {
        $s = $this->requireSubject($wpUserId);
        $this->db->prepare("DELETE FROM {$this->p}blind_index WHERE subject_uuid = ? AND domain = ?")->execute([$s['subject_uuid'], $domain]);
        $ins = $this->db->prepare("INSERT INTO {$this->p}blind_index (subject_uuid, domain, token) VALUES (?,?,?)");
        foreach (array_unique(array_filter($values, 'strlen')) as $v) {
            $ins->execute([$s['subject_uuid'], $domain, $this->keys->blindIndex($domain, $v)]);
        }
    }

    /** @return int[] WP user ids whose index contains the exact term (staff only, quota-limited). */
    public function searchBlindIndex(AccessContext $ctx, string $domain, string $value, int $limit = 50): array
    {
        if (!$ctx->isStaff() || $ctx->purpose !== AccessContext::MODERATION) {
            $this->deny($ctx, '', 'search:' . $domain, 'not_staff');
            return [];
        }
        $st = $this->db->prepare("SELECT s.wp_user_id FROM {$this->p}blind_index b JOIN {$this->p}subjects s ON s.subject_uuid = b.subject_uuid
            WHERE b.domain = ? AND b.token = ? AND s.status = 'active' LIMIT " . max(1, min(200, $limit)));
        $st->execute([$domain, $this->keys->blindIndex($domain, $value)]);
        $ids = array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN));
        $this->audit->append($ctx->actor, 'search:' . $domain, '', $ctx->purpose, 'allow', $ctx->correlationId, ['count' => count($ids)]);
        return $ids;
    }

    // ------------------------------------------------------------------
    // Key lifecycle
    // ------------------------------------------------------------------

    /**
     * Re-wrap every DEK under the active KEK (KEK rotation). Data is not
     * re-encrypted. Old KEK may be retired only after this returns 0 failures.
     *
     * @return array{rewrapped:int,failed:int}
     */
    public function rewrapAll(string $actor): array
    {
        $target = $this->keys->activeKekId();
        $st = $this->db->prepare("SELECT subject_uuid, dek_version, kek_id, wrapped FROM {$this->p}deks WHERE status <> 'destroyed' AND kek_id <> ?");
        $st->execute([$target]);
        $ok = $fail = 0;
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) {
            try {
                $aad = self::dekAad($r['subject_uuid'], (int) $r['dek_version']);
                $dek = $this->keys->unwrap($r['kek_id'], self::blob($r['wrapped']), $aad);
                $new = $this->keys->wrap($target, $dek, $aad);
                sodium_memzero($dek);
                $this->db->prepare("UPDATE {$this->p}deks SET kek_id = ?, wrapped = ? WHERE subject_uuid = ? AND dek_version = ? AND kek_id = ?")
                    ->execute([$target, $new, $r['subject_uuid'], $r['dek_version'], $r['kek_id']]);
                $ok++;
            } catch (\Throwable $e) {
                $fail++;
            }
        }
        $this->dekCache = [];
        $this->audit->append($actor, 'key:kek_rotate', '', AccessContext::SYSTEM, $fail ? 'error' : 'allow', '',
            ['kek_id' => $target, 'count' => $ok, 'reason' => $fail ? 'failures' : 'ok']);
        if ($this->alarm) {
            $this->alarm->raise($fail ? 'KEY_ACCESS_ANOMALY' : 'KEY_ROTATED', 'vault', $fail ? 'KEK rotáció hibával' : 'KEK rotáció kész',
                ['kek_id' => $target, 'count' => $ok]);
        }
        return ['rewrapped' => $ok, 'failed' => $fail];
    }

    /**
     * New DEK version for one member; all fields re-encrypted, old DEK destroyed
     * after every record was verified under the new key.
     */
    public function rotateDek(int $wpUserId, string $actor): int
    {
        $s = $this->requireSubject($wpUserId);
        $uuid = $s['subject_uuid'];
        [$oldVersion] = $this->activeDek($uuid);
        $newVersion = $oldVersion + 1;
        $now = time();
        $this->db->beginTransaction();
        try {
            $this->insertDek($uuid, $newVersion, $now);
            $newDek = $this->dek($uuid, $newVersion);
            $st = $this->db->prepare("SELECT field, dek_version, ciphertext FROM {$this->p}records WHERE subject_uuid = ? AND ciphertext IS NOT NULL");
            $st->execute([$uuid]);
            $movedBlobs = [];
            foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $v = (int) $r['dek_version'];
                $pt = Aead::decrypt(self::blob($r['ciphertext']), self::recordAad($uuid, $r['field'], $v), $this->dek($uuid, $v));
                if (strpos($r['field'], 'photo:') === 0) {
                    // Re-encrypt the blob under the new DEK; the record holds its new digest.
                    $old = $this->requireBlobs()->read($uuid, $r['field'], $v);
                    if ($old === null || !hash_equals($pt, hash('sha256', $old))) {
                        throw new VaultException('integrity', 'rotation_blob_mismatch');
                    }
                    $bytes = Aead::decrypt($old, self::recordAad($uuid, $r['field'] . '#blob', $v), $this->dek($uuid, $v));
                    $newBlob = Aead::encrypt($bytes, self::recordAad($uuid, $r['field'] . '#blob', $newVersion), $newDek);
                    $this->requireBlobs()->write($uuid, $r['field'], $newVersion, $newBlob);
                    $movedBlobs[] = [$r['field'], $v];
                    $pt = hash('sha256', $newBlob);
                }
                $ct = Aead::encrypt($pt, self::recordAad($uuid, $r['field'], $newVersion), $newDek);
                if (Aead::decrypt($ct, self::recordAad($uuid, $r['field'], $newVersion), $newDek) !== $pt) {
                    throw new VaultException('integrity', 'rotation_verify_failed');
                }
                $this->db->prepare("UPDATE {$this->p}records SET dek_version = ?, ciphertext = ?, updated_at = ? WHERE subject_uuid = ? AND field = ?")
                    ->execute([$newVersion, $ct, $now, $uuid, $r['field']]);
            }
            $this->db->prepare("UPDATE {$this->p}deks SET status = 'destroyed', wrapped = NULL WHERE subject_uuid = ? AND dek_version < ?")
                ->execute([$uuid, $newVersion]);
            $this->audit->append($actor, 'key:dek_rotate', $uuid, AccessContext::SYSTEM, 'allow', '', ['dek_version' => $newVersion]);
            $this->db->commit();
            foreach ($movedBlobs as [$field, $v]) {
                $this->blobs->remove($uuid, $field, $v); // old ciphertext is useless now (DEK destroyed), remove anyway
            }
        } catch (\Throwable $e) {
            $this->db->rollBack();
            $this->dekCache = [];
            throw $e instanceof VaultException ? $e : new VaultException('unavailable', 'rotation_failed');
        }
        $this->dekCache = [];
        return $newVersion;
    }

    /**
     * Crypto-shredding for account deletion: destroys every wrapped DEK and
     * ciphertext of the member. Irreversible in the live database; copies in
     * older backups expire with the backup retention period.
     */
    public function shred(int $wpUserId, string $actor): bool
    {
        $s = $this->subjectByWpId($wpUserId);
        if (!$s) {
            return false;
        }
        $uuid = $s['subject_uuid'];
        $now = time();
        $this->db->beginTransaction();
        try {
            $this->db->prepare("UPDATE {$this->p}deks SET wrapped = NULL, status = 'destroyed' WHERE subject_uuid = ?")->execute([$uuid]);
            $this->db->prepare("UPDATE {$this->p}records SET ciphertext = NULL, updated_at = ? WHERE subject_uuid = ?")->execute([$now, $uuid]);
            $this->db->prepare("DELETE FROM {$this->p}blind_index WHERE subject_uuid = ?")->execute([$uuid]);
            // wp_user_id is detached so WordPress can reuse ids safely; the uuid stays as a tombstone for the audit trail.
            $this->db->prepare("UPDATE {$this->p}subjects SET status = 'shredded', wp_user_id = ?, updated_at = ? WHERE subject_uuid = ?")
                ->execute([-1 * (int) $s['id'], $now, $uuid]);
            $this->audit->append($actor, 'subject:shred', $uuid, AccessContext::SYSTEM, 'allow', '');
            $this->db->commit();
            if ($this->blobs) {
                $this->blobs->removeSubject($uuid);
            }
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw new VaultException('unavailable', 'shred_failed');
        }
        $this->subjectCache = [];
        $this->dekCache = [];
        return true;
    }

    /** @return array<string,mixed> */
    public function health(): array
    {
        try {
            $this->db->query("SELECT 1 FROM {$this->p}subjects LIMIT 1");
            $kek = $this->keys->activeKekId();
            $probe = Aead::keygen();
            $w = $this->keys->wrap($kek, $probe, 'health');
            $ok = hash_equals($probe, $this->keys->unwrap($kek, $w, 'health'));
            return ['ok' => $ok, 'kek' => $kek, 'mode' => $this->mode, 'lockdown' => $this->lockdown];
        } catch (\Throwable $e) {
            return ['ok' => false, 'error' => $e instanceof CryptoException ? $e->getMessage() : 'db_error'];
        }
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    public static function recordAad(string $uuid, string $field, int $version): string
    {
        return Aead::aad('sorstali-record', 'v1', $uuid, $field, (string) $version);
    }

    public static function dekAad(string $uuid, int $version): string
    {
        return Aead::aad('sorstali-dek', 'v1', $uuid, (string) $version);
    }

    /** @return array<string,mixed> */
    private function authorize(AccessContext $ctx, int $wpUserId, string $field, string $op): array
    {
        $s = $this->subjectByWpId($wpUserId);
        if (!$s) {
            if ($op === Policy::WRITE && in_array($ctx->purpose, [AccessContext::SELF, AccessContext::MIGRATION, AccessContext::REGISTRATION], true)) {
                $this->provision($wpUserId);
                $s = $this->subjectByWpId($wpUserId);
            }
            if (!$s) {
                throw new VaultException('denied', 'no_subject');
            }
        }
        $isSelf = $ctx->actorWpId > 0 && $ctx->actorWpId === $wpUserId;
        if ($this->lockdown && !($isSelf && $op === Policy::READ) && $ctx->purpose !== AccessContext::SYSTEM) {
            $this->deny($ctx, $s['subject_uuid'], $op . ':' . $field, 'lockdown', true);
        }
        if ($s['status'] !== 'active' && !($ctx->purpose === AccessContext::SYSTEM && $op === Policy::DELETE)) {
            $this->deny($ctx, $s['subject_uuid'], $op . ':' . $field, 'subject_' . $s['status'], true);
        }
        $decision = $this->policy->decide($ctx, $wpUserId, $field, $op);
        if ($decision !== true) {
            $this->deny($ctx, $s['subject_uuid'], $op . ':' . $field, (string) $decision);
        }
        if (!$isSelf && $op === Policy::READ) {
            $this->checkVolume($ctx, $s['subject_uuid']);
        }
        return $s;
    }

    /** Bulk-access detection: distinct members read per actor and purpose per hour. */
    private function checkVolume(AccessContext $ctx, string $uuid): void
    {
        $key = $ctx->actor . '|' . $uuid;
        if (isset($this->seen[$key])) {
            return;
        }
        $this->seen[$key] = true;
        $limit = $this->policy->quota($ctx->purpose);
        $count = $this->audit->distinctSubjects($ctx->actor, 'read:', time() - 3600, $ctx->purpose);
        if ($count >= $limit) {
            if ($this->alarm) {
                $this->alarm->raise('BULK_SENSITIVE_READ', 'vault', 'Szokatlan mennyiségű érzékeny adatlekérés',
                    ['purpose' => $ctx->purpose, 'count' => $count, 'limit' => $limit], $ctx->correlationId, 'bulk|' . $ctx->actor);
            }
            $this->deny($ctx, $uuid, 'read:quota', 'quota_exceeded', true);
        }
    }

    private function deny(AccessContext $ctx, string $uuid, string $action, string $reason, bool $hard = false): void
    {
        $enforce = $hard || $this->mode === self::MODE_ENFORCE;
        $this->audit->append($ctx->actor, $action, $uuid, $ctx->purpose, $enforce ? 'deny' : 'monitor', $ctx->correlationId, ['reason' => $reason]);
        if ($this->alarm) {
            $type = in_array($reason, ['not_owner', 'no_pair', 'not_staff', 'field_not_shared', 'system_only', 'migration_cli_only'], true)
                ? 'FORBIDDEN_OBJECT_ACCESS' : 'POLICY_VIOLATION';
            if ($reason === 'quota_exceeded') {
                $type = 'BULK_SENSITIVE_READ';
            }
            $this->alarm->raise($type, 'vault', 'Vault hozzáférés elutasítva: ' . $reason,
                ['reason' => $reason, 'purpose' => $ctx->purpose, 'mode' => $enforce ? 'enforce' : 'monitor'],
                $ctx->correlationId, $type . '|' . $ctx->actor . '|' . $reason);
        }
        if ($enforce) {
            throw new VaultException($reason === 'lockdown' || strpos($reason, 'subject_') === 0 ? 'locked' : 'denied', $reason);
        }
    }

    private function integrityFailure(AccessContext $ctx, string $uuid, string $field, string $code): void
    {
        $this->decryptFailures++;
        $this->audit->append($ctx->actor, 'read:' . $field, $uuid, $ctx->purpose, 'error', $ctx->correlationId, ['field' => $field, 'code' => $code]);
        if ($this->alarm) {
            $this->alarm->raise('DECRYPT_FAILURE_SERIES', 'vault', 'Hitelesített visszafejtés sikertelen',
                ['field' => $field, 'code' => $code, 'count' => $this->decryptFailures], $ctx->correlationId, 'decrypt|' . $uuid,
                $this->decryptFailures >= 3 ? 'P1' : 'P2');
        }
    }

    /** @return array<string,mixed> */
    private function requireSubject(int $wpUserId): array
    {
        $s = $this->subjectByWpId($wpUserId);
        if (!$s) {
            throw new VaultException('denied', 'no_subject');
        }
        return $s;
    }

    private function insertDek(string $uuid, int $version, int $now): void
    {
        $dek = Aead::keygen();
        $kek = $this->keys->activeKekId();
        $wrapped = $this->keys->wrap($kek, $dek, self::dekAad($uuid, $version));
        sodium_memzero($dek);
        $this->db->prepare("UPDATE {$this->p}deks SET status = 'retired' WHERE subject_uuid = ? AND status = 'active'")->execute([$uuid]);
        $this->db->prepare("INSERT INTO {$this->p}deks (subject_uuid, dek_version, kek_id, wrapped, status, created_at) VALUES (?,?,?,?,?,?)")
            ->execute([$uuid, $version, $kek, $wrapped, 'active', $now]);
    }

    /** @return array{0:int,1:string} */
    private function activeDek(string $uuid): array
    {
        $st = $this->db->prepare("SELECT dek_version FROM {$this->p}deks WHERE subject_uuid = ? AND status = 'active' ORDER BY dek_version DESC LIMIT 1");
        $st->execute([$uuid]);
        $v = $st->fetchColumn();
        if ($v === false) {
            throw new VaultException('unavailable', 'no_active_dek');
        }
        return [(int) $v, $this->dek($uuid, (int) $v)];
    }

    private function dek(string $uuid, int $version): string
    {
        $k = $uuid . ':' . $version;
        if (isset($this->dekCache[$k])) {
            return $this->dekCache[$k];
        }
        $st = $this->db->prepare("SELECT kek_id, wrapped FROM {$this->p}deks WHERE subject_uuid = ? AND dek_version = ?");
        $st->execute([$uuid, $version]);
        $r = $st->fetch(PDO::FETCH_ASSOC);
        if (!$r || $r['wrapped'] === null) {
            throw new VaultException('integrity', 'dek_missing');
        }
        try {
            $dek = $this->keys->unwrap($r['kek_id'], self::blob($r['wrapped']), self::dekAad($uuid, $version));
        } catch (CryptoException $e) {
            if ($this->alarm) {
                $this->alarm->raise('KEY_ACCESS_ANOMALY', 'vault', 'DEK kicsomagolása sikertelen', ['code' => $e->getMessage()], '', 'dek|' . $uuid);
            }
            throw new VaultException('integrity', 'dek_unwrap_failed');
        }
        return $this->dekCache[$k] = $dek;
    }

    private function upsertRecord(string $uuid, string $field, int $version, string $ct): void
    {
        $now = time();
        $up = $this->db->prepare("UPDATE {$this->p}records SET dek_version = ?, ciphertext = ?, updated_at = ? WHERE subject_uuid = ? AND field = ?");
        $up->execute([$version, $ct, $now, $uuid, $field]);
        if ($up->rowCount() === 0) {
            $chk = $this->db->prepare("SELECT 1 FROM {$this->p}records WHERE subject_uuid = ? AND field = ?");
            $chk->execute([$uuid, $field]);
            if (!$chk->fetchColumn()) {
                $this->db->prepare("INSERT INTO {$this->p}records (subject_uuid, field, dek_version, ciphertext, updated_at) VALUES (?,?,?,?,?)")
                    ->execute([$uuid, $field, $version, $ct, $now]);
            }
        }
    }

    /** @param mixed $v PDO may return LOB streams */
    private static function blob($v): string
    {
        if (is_resource($v)) {
            return (string) stream_get_contents($v);
        }
        return (string) $v;
    }
}
