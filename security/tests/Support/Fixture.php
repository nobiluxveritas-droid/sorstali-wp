<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Support;

use PDO;
use SorsTali\Security\Alarm\Alarm;
use SorsTali\Security\Alarm\Channel;
use SorsTali\Security\Audit\AuditLog;
use SorsTali\Security\Crypto\FileKeyProvider;
use SorsTali\Security\Files\FileBlobStorage;
use SorsTali\Security\Vault\Policy;
use SorsTali\Security\Vault\Schema;
use SorsTali\Security\Vault\Vault;

/** Synthetic, throw-away test fixtures. No real personal data anywhere. */
final class Fixture
{
    public static function tempDir(string $name): string
    {
        $dir = sys_get_temp_dir() . '/st-test-' . $name . '-' . bin2hex(random_bytes(4));
        mkdir($dir, 0700, true);
        return $dir;
    }

    public static function sqlite(): PDO
    {
        $db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        foreach (Schema::statements('sqlite') as $sql) {
            $db->exec($sql);
        }
        return $db;
    }

    public static function keyring(): string
    {
        $path = self::tempDir('keys') . '/keyring.json';
        FileKeyProvider::create($path, 'k1');
        return $path;
    }

    /**
     * @param array<string,int> $quotas
     * @return array{vault:Vault,db:PDO,audit:AuditLog,alarm:Alarm,channel:RecordingChannel,keyring:string,blobs:string,pairs:\ArrayObject}
     */
    public static function vault(string $mode = Vault::MODE_ENFORCE, array $quotas = []): array
    {
        $db = self::sqlite();
        $keyring = self::keyring();
        $audit = new AuditLog($db);
        $alarm = new Alarm($db, $audit, 'TEST');
        $channel = new RecordingChannel('webhook');
        $alarm->addChannel($channel);
        $pairs = new \ArrayObject();
        $policy = new Policy(static function (int $a, int $b) use ($pairs): bool {
            return isset($pairs[min($a, $b) . '-' . max($a, $b)]);
        }, $quotas);
        $vault = new Vault($db, new FileKeyProvider($keyring), $policy, $audit, $alarm, $mode);
        $blobs = self::tempDir('blobs');
        $vault->setBlobStorage(new FileBlobStorage($blobs));
        return compact('vault', 'db', 'audit', 'alarm', 'channel', 'keyring', 'blobs', 'pairs');
    }
}

final class RecordingChannel implements Channel
{
    /** @var array<int,array<string,string>> */
    public $sent = [];
    /** @var int number of next calls that fail */
    public $failNext = 0;
    /** @var string */
    private $name;

    public function __construct(string $name)
    {
        $this->name = $name;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function send(array $message)
    {
        if ($this->failNext > 0) {
            $this->failNext--;
            return 'http_500';
        }
        $this->sent[] = $message;
        return true;
    }
}
