<?php
declare(strict_types=1);

require_once __DIR__ . '/../autoload.php';
if (is_file(__DIR__ . '/../vendor/autoload.php')) {
    require_once __DIR__ . '/../vendor/autoload.php';
}
require_once __DIR__ . '/Support/Fixture.php';
require_once __DIR__ . '/Support/WpTestCase.php';
