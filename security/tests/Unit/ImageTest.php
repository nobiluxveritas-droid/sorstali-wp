<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SorsTali\Security\Files\FileBlobStorage;
use SorsTali\Security\Files\ImageSanitizer;
use SorsTali\Security\Tests\Support\Fixture;
use SorsTali\Security\Vault\VaultException;

final class ImageTest extends TestCase
{
    /** JPEG with an EXIF APP1 segment containing GPS-like marker text. */
    private static function jpegWithExif(string $dir): string
    {
        $im = imagecreatetruecolor(200, 150);
        imagefill($im, 0, 0, imagecolorallocate($im, 200, 30, 30));
        ob_start();
        imagejpeg($im);
        $jpeg = (string) ob_get_clean();
        $payload = "Exif\0\0" . 'GPSLatitude=47.4979;GPSLongitude=19.0402;CameraOwner=Teszt';
        $app1 = "\xFF\xE1" . pack('n', strlen($payload) + 2) . $payload;
        $path = $dir . '/exif.jpg';
        file_put_contents($path, substr($jpeg, 0, 2) . $app1 . substr($jpeg, 2) . '<?php echo "polyglot"; ?>');
        return $path;
    }

    public function testReencodingStripsMetadataAndPayload(): void
    {
        $dir = Fixture::tempDir('img');
        $r = ImageSanitizer::sanitize(self::jpegWithExif($dir));
        self::assertTrue($r['ok']);
        self::assertStringNotContainsString('GPSLatitude', $r['data']);
        self::assertStringNotContainsString('CameraOwner', $r['data']);
        self::assertStringNotContainsString('<?php', $r['data']);
        self::assertStringNotContainsString('Exif', $r['data']);
        self::assertSame("\xFF\xD8", substr($r['data'], 0, 2));
    }

    public function testRejectsNonImagesAndPhpDisguisedAsJpeg(): void
    {
        $dir = Fixture::tempDir('img');
        file_put_contents($dir . '/shell.jpg', '<?php system($_GET["c"]); ?>');
        self::assertFalse(ImageSanitizer::sanitize($dir . '/shell.jpg')['ok']);
        file_put_contents($dir . '/x.svg', '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
        self::assertSame('mime', ImageSanitizer::sanitize($dir . '/x.svg')['error']);
        $gif = imagecreatetruecolor(100, 100);
        imagegif($gif, $dir . '/a.gif');
        self::assertSame('mime', ImageSanitizer::sanitize($dir . '/a.gif')['error']);
    }

    public function testRejectsTinyAndHugeDimensions(): void
    {
        $dir = Fixture::tempDir('img');
        $im = imagecreatetruecolor(10, 10);
        imagepng($im, $dir . '/tiny.png');
        self::assertSame('dimensions', ImageSanitizer::sanitize($dir . '/tiny.png')['error']);
        // Header claims 20000x20000 (decompression bomb); rejected before decoding.
        $png = "\x89PNG\r\n\x1a\n" . pack('N', 13) . 'IHDR' . pack('NN', 20000, 20000) . "\x08\x02\x00\x00\x00";
        $png .= pack('N', crc32(substr($png, 12, 17)));
        file_put_contents($dir . '/bomb.png', $png . "\x00\x00\x00\x00IEND\xaeB`\x82");
        self::assertFalse(ImageSanitizer::sanitize($dir . '/bomb.png')['ok']);
    }

    public function testDownscalesLargeImages(): void
    {
        $dir = Fixture::tempDir('img');
        $im = imagecreatetruecolor(3000, 2000);
        imagejpeg($im, $dir . '/big.jpg');
        $r = ImageSanitizer::sanitize($dir . '/big.jpg');
        self::assertTrue($r['ok']);
        self::assertSame(1600, $r['width']);
    }

    public function testBlobStorageRejectsWebrootAndLoosePermissions(): void
    {
        $root = Fixture::tempDir('web');
        mkdir($root . '/private', 0700);
        try {
            new FileBlobStorage($root . '/private', $root);
            self::fail('inside web root accepted');
        } catch (VaultException $e) {
            self::assertSame('private_dir_inside_webroot', $e->getMessage());
        }
        $loose = Fixture::tempDir('loose');
        chmod($loose, 0755);
        $this->expectExceptionMessage('private_dir_permissions');
        new FileBlobStorage($loose);
    }

    public function testBlobStoragePathsCannotEscape(): void
    {
        $s = new FileBlobStorage(Fixture::tempDir('blob'));
        $this->expectException(VaultException::class);
        $s->write('../../etc', 'photo:profile', 1, 'x');
    }
}
