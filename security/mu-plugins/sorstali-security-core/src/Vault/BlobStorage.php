<?php
declare(strict_types=1);

namespace SorsTali\Security\Vault;

/** Storage for large encrypted blobs (photos). Holds ciphertext only. */
interface BlobStorage
{
    public function read(string $subjectUuid, string $field, int $version): ?string;

    public function write(string $subjectUuid, string $field, int $version, string $blob): void;

    public function remove(string $subjectUuid, string $field, ?int $version = null): void;

    /** Remove every blob of a member (account deletion). */
    public function removeSubject(string $subjectUuid): void;
}
