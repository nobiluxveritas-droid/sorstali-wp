<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SorsTali\Security\Identity\IdentityGenerator;

final class IdentityTest extends TestCase
{
    public function testInternalCodeFormat(): void
    {
        for ($i = 0; $i < 500; $i++) {
            $c = IdentityGenerator::internalCode();
            self::assertSame(20, strlen($c));
            self::assertMatchesRegularExpression('/^[A-Za-z0-9]{20}$/D', $c);
        }
    }

    public function testInternalCodesAreUniqueInLargeSample(): void
    {
        $seen = [];
        for ($i = 0; $i < 20000; $i++) {
            $seen[IdentityGenerator::internalCode()] = true;
        }
        self::assertCount(20000, $seen);
    }

    /** Chi-square test over 62 symbols: a modulo-biased generator fails this. */
    public function testInternalCodeDistributionIsUniform(): void
    {
        $counts = array_fill_keys(str_split(IdentityGenerator::ALPHABET), 0);
        $n = 0;
        for ($i = 0; $i < 10000; $i++) {
            foreach (str_split(IdentityGenerator::internalCode()) as $ch) {
                $counts[$ch]++;
                $n++;
            }
        }
        $expected = $n / 62;
        $chi = 0.0;
        foreach ($counts as $c) {
            $chi += ($c - $expected) ** 2 / $expected;
        }
        // df = 61; p = 0.0001 critical value is ~110. A biased (byte % 62) generator gives > 400 at this sample size.
        self::assertLessThan(110, $chi);
    }

    public function testSubjectIdIsRandomUuidV4(): void
    {
        $a = IdentityGenerator::subjectId();
        self::assertTrue(IdentityGenerator::isSubjectId($a));
        self::assertNotSame($a, IdentityGenerator::subjectId());
    }
}
