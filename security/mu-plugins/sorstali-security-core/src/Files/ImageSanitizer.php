<?php
declare(strict_types=1);

namespace SorsTali\Security\Files;

/**
 * Validates an uploaded image by its content and re-encodes it to a fresh
 * JPEG with GD. Re-encoding drops every metadata block (EXIF, GPS, XMP, IPTC,
 * ICC, comments) and any appended payload (polyglot files), because only the
 * decoded pixels are written back.
 */
final class ImageSanitizer
{
    public const MAX_INPUT = 25 * 1024 * 1024;
    public const MAX_OUTPUT = 2 * 1024 * 1024;
    public const MAX_PIXELS = 16000000;
    public const MAX_EDGE = 1600;
    public const MIN_EDGE = 64;

    /** @return array{ok:true,data:string,width:int,height:int}|array{ok:false,error:string} */
    public static function sanitize(string $path): array
    {
        $size = @filesize($path);
        if (!is_file($path) || is_link($path) || $size === false || $size <= 0 || $size > self::MAX_INPUT) {
            return ['ok' => false, 'error' => 'size'];
        }
        return self::sanitizeBytes((string) file_get_contents($path));
    }

    /**
     * Same as sanitize() but from memory, so decrypted images (migration)
     * never touch the disk in plaintext.
     *
     * @return array{ok:true,data:string,width:int,height:int}|array{ok:false,error:string}
     */
    public static function sanitizeBytes(string $bytes): array
    {
        if (!function_exists('imagecreatefromstring') || !function_exists('finfo_open')) {
            return ['ok' => false, 'error' => 'image_library_missing'];
        }
        if ($bytes === '' || strlen($bytes) > self::MAX_INPUT) {
            return ['ok' => false, 'error' => 'size'];
        }
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $mime = $finfo ? finfo_buffer($finfo, $bytes) : false;
        if ($finfo) {
            finfo_close($finfo);
        }
        $allowed = ['image/jpeg' => IMAGETYPE_JPEG, 'image/png' => IMAGETYPE_PNG, 'image/webp' => IMAGETYPE_WEBP];
        if (!is_string($mime) || !isset($allowed[$mime])) {
            return ['ok' => false, 'error' => 'mime'];
        }
        $info = @getimagesizefromstring($bytes);
        if (!$info || $info[2] !== $allowed[$mime] || min($info[0], $info[1]) < self::MIN_EDGE
            || $info[0] * $info[1] > self::MAX_PIXELS) {
            return ['ok' => false, 'error' => 'dimensions'];
        }
        // Dimensions are checked before decoding, so decompression bombs never reach GD.
        $src = @imagecreatefromstring($bytes);
        if (!$src) {
            return ['ok' => false, 'error' => 'decode'];
        }
        if ($mime === 'image/jpeg' && function_exists('exif_read_data')) {
            $stream = fopen('php://memory', 'r+b');
            fwrite($stream, $bytes);
            rewind($stream);
            $exif = @exif_read_data($stream);
            fclose($stream);
            $rotate = [3 => 180, 6 => -90, 8 => 90][(int) ($exif['Orientation'] ?? 1)] ?? 0;
            if ($rotate) {
                $r = imagerotate($src, $rotate, 0);
                if ($r) {
                    imagedestroy($src);
                    $src = $r;
                }
            }
        }
        $w = imagesx($src);
        $h = imagesy($src);
        $scale = min(1, self::MAX_EDGE / max($w, $h));
        $nw = max(1, (int) round($w * $scale));
        $nh = max(1, (int) round($h * $scale));
        $dst = imagecreatetruecolor($nw, $nh);
        $white = imagecolorallocate($dst, 255, 255, 255);
        imagefill($dst, 0, 0, $white); // flatten transparency
        imagecopyresampled($dst, $src, 0, 0, 0, 0, $nw, $nh, $w, $h);
        imagedestroy($src);
        $quality = 85;
        do {
            ob_start();
            imagejpeg($dst, null, $quality);
            $data = (string) ob_get_clean();
            $quality -= 10;
        } while (strlen($data) > self::MAX_OUTPUT && $quality >= 45);
        imagedestroy($dst);
        if ($data === '' || strlen($data) > self::MAX_OUTPUT) {
            return ['ok' => false, 'error' => 'encode'];
        }
        return ['ok' => true, 'data' => $data, 'width' => $nw, 'height' => $nh];
    }
}
