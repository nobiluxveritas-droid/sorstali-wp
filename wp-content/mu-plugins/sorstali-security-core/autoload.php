<?php
declare(strict_types=1);

// PSR-4 style autoloader for SorsTali\Security\* (no Composer needed on the server).
spl_autoload_register(static function (string $class): void {
    $prefix = 'SorsTali\\Security\\';
    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    if (!preg_match('~^[A-Za-z0-9/]+$~D', $rel)) {
        return;
    }
    $file = __DIR__ . '/src/' . $rel . '.php';
    if (is_file($file)) {
        require $file;
    }
});
