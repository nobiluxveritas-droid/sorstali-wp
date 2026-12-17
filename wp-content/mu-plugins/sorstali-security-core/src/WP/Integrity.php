<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use PDO;

/**
 * File integrity monitoring. The baseline lives in the vault database (not
 * in wp_options), so an attacker who can only write the WordPress database
 * cannot silently re-baseline.
 *
 *  - critical files (mu-plugins, SorsTali plugin, wp-config.php, .htaccess,
 *    index.php): any change -> CRITICAL_FILE_CHANGED (P1)
 *  - other plugin/theme/core-admin files: change -> FILE_CHANGED (P2)
 *  - any .php file under uploads -> CRITICAL_FILE_CHANGED (P1, webshell indicator)
 *
 * Quick scan compares size+mtime and hashes only changed files; the full scan
 * re-hashes everything. Re-baselining is a CLI step after an approved deploy.
 */
final class Integrity
{
    /** @return array<string,bool> root => critical */
    public static function roots(): array
    {
        $roots = [];
        if (defined('WPMU_PLUGIN_DIR')) {
            $roots[WPMU_PLUGIN_DIR] = true;
        }
        if (defined('WP_PLUGIN_DIR')) {
            $roots[WP_PLUGIN_DIR] = false;
            $roots[WP_PLUGIN_DIR . '/sorstali-public'] = true;
        }
        if (function_exists('get_theme_root')) {
            $roots[get_theme_root()] = false;
        }
        if (defined('ABSPATH')) {
            $roots[ABSPATH . 'wp-admin'] = false;
            $roots[ABSPATH . 'wp-includes'] = false;
        }
        return $roots;
    }

    /** @return string[] single critical files */
    public static function criticalFiles(): array
    {
        $files = [];
        if (defined('ABSPATH')) {
            foreach (['wp-config.php', '.htaccess', 'index.php', 'wp-login.php', 'wp-settings.php', 'wp-load.php'] as $f) {
                $files[] = ABSPATH . $f;
            }
            $files[] = dirname(ABSPATH) . '/wp-config.php';
        }
        return array_values(array_filter($files, 'is_file'));
    }

    /** @return \Generator<string,array{size:int,mtime:int,critical:bool}> */
    private static function walk(): \Generator
    {
        $seen = [];
        $roots = self::roots();
        // Critical roots first, so their flag wins over the parent root.
        uksort($roots, static function ($a, $b) { return strlen($b) <=> strlen($a); });
        foreach ($roots as $root => $critical) {
            if (!is_dir($root)) {
                continue;
            }
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $file) {
                /** @var \SplFileInfo $file */
                if (!$file->isFile() || $file->isLink()) {
                    continue;
                }
                $path = $file->getPathname();
                if (isset($seen[$path]) || !preg_match('/\.(php|phtml|phar|js|htaccess|json|html)$|\/\.htaccess$/i', $path)) {
                    continue;
                }
                $seen[$path] = true;
                yield $path => ['size' => (int) $file->getSize(), 'mtime' => (int) $file->getMTime(), 'critical' => $critical];
            }
        }
        foreach (self::criticalFiles() as $path) {
            if (!isset($seen[$path])) {
                yield $path => ['size' => (int) filesize($path), 'mtime' => (int) filemtime($path), 'critical' => true];
            }
        }
    }

    public static function baseline(): int
    {
        $db = Services::db();
        $t = Services::prefix() . 'integrity';
        $db->beginTransaction();
        $db->exec("DELETE FROM $t");
        $ins = $db->prepare("INSERT INTO $t (path_hash, path, sha256, size, mtime, critical, baseline_at) VALUES (?,?,?,?,?,?,?)");
        $n = 0;
        foreach (self::walk() as $path => $meta) {
            $ins->execute([hash('sha256', $path), substr($path, 0, 512), (string) hash_file('sha256', $path), $meta['size'], $meta['mtime'],
                $meta['critical'] ? 1 : 0, time()]);
            $n++;
        }
        $db->commit();
        Services::audit_event('integrity:baseline', '', 'allow', ['count' => $n]);
        return $n;
    }

    /**
     * @return array{changed:string[],added:string[],removed:string[],uploads_php:string[]}
     */
    public static function scan(bool $full = false): array
    {
        $db = Services::db();
        $t = Services::prefix() . 'integrity';
        $base = [];
        foreach ($db->query("SELECT path, sha256, size, mtime, critical FROM $t")->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $base[$r['path']] = $r;
        }
        $result = ['changed' => [], 'added' => [], 'removed' => [], 'uploads_php' => []];
        if (!$base) {
            return $result; // no baseline yet: nothing to compare (CLI must create one)
        }
        $current = [];
        foreach (self::walk() as $path => $meta) {
            $current[$path] = true;
            if (!isset($base[$path])) {
                $result['added'][] = $path;
                continue;
            }
            $b = $base[$path];
            if ($full || (int) $b['size'] !== $meta['size'] || (int) $b['mtime'] !== $meta['mtime']) {
                if (!hash_equals((string) $b['sha256'], (string) hash_file('sha256', $path))) {
                    $result['changed'][] = $path;
                }
            }
        }
        foreach ($base as $path => $_) {
            if (!isset($current[$path])) {
                $result['removed'][] = $path;
            }
        }
        $uploads = function_exists('wp_upload_dir') ? (string) (wp_upload_dir(null, false)['basedir'] ?? '') : '';
        if ($uploads !== '' && is_dir($uploads)) {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($uploads, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $file) {
                if ($file->isFile() && preg_match('/\.(php\d?|phtml|phar|pht)$/i', $file->getFilename())) {
                    $result['uploads_php'][] = $file->getPathname();
                }
            }
        }
        self::report($result, $base);
        return $result;
    }

    /** @param array<string,array<string,mixed>> $base */
    private static function report(array $r, array $base): void
    {
        $rel = static function (string $p): string {
            return defined('ABSPATH') ? str_replace(ABSPATH, '', $p) : basename($p);
        };
        $critical = [];
        $normal = [];
        foreach (['changed', 'removed'] as $k) {
            foreach ($r[$k] as $p) {
                if (!empty($base[$p]['critical'])) {
                    $critical[] = $rel($p);
                } else {
                    $normal[] = $rel($p);
                }
            }
        }
        foreach ($r['added'] as $p) {
            if (preg_match('~/mu-plugins/|/sorstali-public/~', $p)) {
                $critical[] = $rel($p);
            } else {
                $normal[] = $rel($p);
            }
        }
        if ($r['uploads_php']) {
            Services::raise('CRITICAL_FILE_CHANGED', 'guardian', 'PHP fájl a feltöltések mappában',
                ['file' => $rel($r['uploads_php'][0]), 'count' => count($r['uploads_php'])], 'uploads-php');
        }
        if ($critical) {
            Services::raise('CRITICAL_FILE_CHANGED', 'guardian', 'Kritikus fájl megváltozott',
                ['file' => $critical[0], 'count' => count($critical)], 'crit|' . md5(implode('|', $critical)));
        }
        if ($normal) {
            Services::raise('FILE_CHANGED', 'guardian', 'Fájlok változtak a jóváhagyott alapállapothoz képest',
                ['file' => $normal[0], 'count' => count($normal)], 'files|' . md5(implode('|', $normal)));
        }
    }
}
