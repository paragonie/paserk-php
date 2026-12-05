<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\KAT;

use Exception;
use ParagonIE\ConstantTime\Hex;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Tests\KnownAnswers;
use ParagonIE\Paserk\Types\Lid;
use ParagonIE\Paseto\Exception\{
    InvalidVersionException,
    PasetoException
};
use ParagonIE\Paseto\Keys\SymmetricKey;
use ParagonIE\Paseto\ProtocolInterface;
use SodiumException;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

/**
 * @covers Lid
 */
class LidTest extends KnownAnswers
{
    public function testV3(): void
    {
        $this->doJsonTest(new Version3(), 'k3.lid.json');
    }

    public function testV4(): void
    {
        $this->doJsonTest(new Version4(), 'k4.lid.json');
    }

    public function testV5(): void
    {
        $this->doJsonTest(new Version5(), 'k5.lid.json');
    }

    public function testV6(): void
    {
        $this->doJsonTest(new Version6(), 'k6.lid.json');
    }

    /**
     * @throws SodiumException
     * @throws PaserkException
     * @throws InvalidVersionException
     * @throws PasetoException
     * @throws Exception
     */
    protected function genericTest(ProtocolInterface $version, string $name, array $tests): void
    {
        foreach ($tests as $test) {
            if ($test['expect-fail']) {
                try {
                    $localkey = new SymmetricKey(Hex::decode($test['key']), $version);
                    Lid::encodeLocal($localkey);
                    $this->fail($test['name'] . ': '. $test['comment']);
                } catch (PaserkException $ex) {
                    $this->assertInstanceOf(PaserkException::class, $ex);
                } catch (PasetoException $ex) {
                    $this->assertInstanceOf(PasetoException::class, $ex);
                }
                continue;
            } else {
                $localkey = new SymmetricKey(Hex::decode($test['key']), $version);
            }
            $this->assertSame($test['paserk'], Lid::encodeLocal($localkey), $test['name']);
        }
    }
}
