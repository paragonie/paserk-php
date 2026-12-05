<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\KAT;

use Exception;
use ParagonIE\ConstantTime\Hex;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\Types\SecretPW;
use ParagonIE\Paserk\Tests\KnownAnswers;
use ParagonIE\Paseto\Keys\AsymmetricSecretKey;
use Throwable;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};
use ParagonIE\Paseto\ProtocolInterface;

/**
 * @covers SecretPW
 */
class SecretPWTest extends KnownAnswers
{
    public function testV3(): void
    {
        $this->doJsonTest(new Version3(), 'k3.secret-pw.json');
    }

    public function testV4(): void
    {
        $this->doJsonTest(new Version4(), 'k4.secret-pw.json');
    }

    public function testV5(): void
    {
        $this->doJsonTest(new Version5(), 'k5.secret-pw.json');
    }

    public function testV6(): void
    {
        $this->doJsonTest(new Version6(), 'k6.secret-pw.json');
    }

    /**
     * @param ProtocolInterface $version
     * @param string $name
     * @param array $tests
     *
     * @throws Exception
     */
    protected function genericTest(ProtocolInterface $version, string $name, array $tests): void
    {
        foreach ($tests as $test) {
            $wrapper = new SecretPW(
                new HiddenString($test['password']),
                $test['options'] ?? [],
                $version
            );
            if ($test['expect-fail']) {
                try {
                    $wrapper->decode($test['paserk']);
                } catch (Throwable $exception) {
                    $this->addToAssertionCount(1);
                    continue;
                }
                $this->fail($name . ' > ' . $test['name'] . ': '. $test['comment']);
            }
            if (empty($test['paserk'])) {
                var_dump($wrapper->encode(
                    new AsymmetricSecretKey(
                        Hex::decode($test['unwrapped']),
                        $version
                    )
                ));
                continue;
            }
            $unwrapped = $wrapper->decode($test['paserk']);
            if ($version::header() === 'v1') {
                $this->assertSame(
                    $test['unwrapped'],
                    $unwrapped->raw(),
                    $test['name']
                );
            } else {
                $this->assertSame(
                    $test['unwrapped'],
                    Hex::encode($unwrapped->raw()),
                    $test['name']
                );
            }
        }
    }
}
