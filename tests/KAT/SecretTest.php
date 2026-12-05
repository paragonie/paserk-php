<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\KAT;

use InvalidArgumentException;
use Exception;
use FG\ASN1\Exception\ParserException;
use ParagonIE\ConstantTime\Hex;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Tests\KnownAnswers;
use ParagonIE\Paserk\Types\SecretType;
use ParagonIE\Paseto\Exception\PasetoException;
use ParagonIE\Paseto\Keys\AsymmetricSecretKey;
use ParagonIE\Paseto\ProtocolInterface;
use RangeException;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

/**
 * @covers Secret
 */
class SecretTest extends KnownAnswers
{
    public function testV3(): void
    {
        $this->doJsonTest(new Version3(), 'k3.secret.json');
    }

    public function testV4(): void
    {
        $this->doJsonTest(new Version4(), 'k4.secret.json');
    }

    public function testV5(): void
    {
        $this->doJsonTest(new Version5(), 'k5.secret.json');
    }

    public function testV6(): void
    {
        $this->doJsonTest(new Version6(), 'k6.secret.json');
    }

    /**
     * @param ProtocolInterface $version
     * @param string $key
     * @return AsymmetricSecretKey
     * @throws Exception
     */
    protected function getSecretKey(ProtocolInterface $version, string $key): AsymmetricSecretKey
    {
        return new AsymmetricSecretKey(Hex::decode($key), $version);
    }

    /**
     * @throws Exception
     * @throws PaserkException
     */
    protected function genericTest(ProtocolInterface $version, string $name, array $tests): void
    {
        foreach ($tests as $test) {
            $secret = (new SecretType($version));
            if ($test['expect-fail']) {

                if (!empty($test['paserk'])) {
                    try {
                        $secret->decode($test['paserk']);
                        $this->fail($test['name'] . ': ' . $test['comment']);
                    } catch (InvalidArgumentException | ParserException | RangeException | PasetoException | PaserkException $ex) {
                        $this->addToAssertionCount(1);
                    }
                    continue;
                }

                try {
                    $secretkey = $this->getSecretKey($version, $test['key']);
                    $secret->encode($secretkey);
                    $this->fail($test['name'] . ': '. $test['comment']);
                } catch (InvalidArgumentException | ParserException | RangeException | PasetoException | PaserkException $ex) {
                    $this->addToAssertionCount(1);
                }
                continue;
            }
            $secretkey = $this->getSecretKey($version, $test['key']);
            $this->assertSame(
                $test['public-key'],
                Hex::encode($secretkey->getPublicKey()->raw())
            );
            $this->assertSame($test['paserk'], $secret->encode($secretkey), $test['name']);
            $this->assertSame($secretkey->encode(), $secret->decode($test['paserk'])->encode(), $test['name']);
        }
    }
}
