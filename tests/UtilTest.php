<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests;

use ParagonIE\Paserk\PaserkException;
use PHPUnit\Framework\TestCase;
use ParagonIE\Paserk\Util;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

/**
 * Class UtilTest
 * @package ParagonIE\Paserk\Tests
 *
 * @covers Util
 */
class UtilTest extends TestCase
{
    /**
     * @throws PaserkException
     */
    public function testGetPaserkHeader()
    {
        $this->assertSame('k3', Util::getPaserkHeader(new Version3()));
        $this->assertSame('k4', Util::getPaserkHeader(new Version4()));
        $this->assertSame('k5', Util::getPaserkHeader(new Version5()));
        $this->assertSame('k6', Util::getPaserkHeader(new Version6()));
    }
}
