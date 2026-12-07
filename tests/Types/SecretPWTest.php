<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Types;

use Exception;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\Types\SecretPW;
use ParagonIE\Paserk\Types\SecretType;
use ParagonIE\Paseto\Keys\AsymmetricSecretKey;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4
};
use ParagonIE\Paseto\ProtocolInterface;
use PHPUnit\Framework\TestCase;

/**
 * Class SecretPWTest
 * @package ParagonIE\Paserk\Tests\Types
 *
 * @covers SecretPW
 */
class SecretPWTest extends TestCase
{
    /** @var ProtocolInterface[] */
    protected array $versions = [];

    public function setUp(): void
    {
        $this->versions = [
            new Version3(),
            new Version4()
        ];
    }

    public function testSecretPW()
    {
        $password = new HiddenString('correct horse battery staple');
        $testConfig = [
            'iterations' => 1000,
            'memlimit' => SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
            'opslimit' => SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            'parallelism' => 1,
        ];

        foreach ($this->versions as $v) {
            $wrapper = new SecretPW($password, $testConfig, $v);
            $asym = AsymmetricSecretKey::generate($v);
            $wrapped = $wrapper->encode($asym);
            /** @var AsymmetricSecretKey $unwrap */
            $unwrap = $wrapper->decode($wrapped);
            $this->assertSame(
                $asym->encode(),
                $unwrap->encode()
            );
        }
    }

    /**
     * @throws Exception
     */
    public function testSecretPWV3EncryptsScalar(): void
    {
        $version = new Version3();
        $type = new SecretType($version);
        $generated = AsymmetricSecretKey::generate($version);
        $reloaded = $type->decode($type->encode($generated));
        $wrapper = new SecretPW(
            new HiddenString('test password'),
            ['iterations' => 1000],
            $version
        );

        foreach ([$generated, $reloaded] as $key) {
            $wrapped = $wrapper->encode($key);
            $payload = Base64UrlSafe::decodeNoPadding(explode('.', $wrapped)[2]);
            $this->assertSame(148, strlen($payload));
            $this->assertSame($generated->encode(), $wrapper->decode($wrapped)->encode());
        }
    }

    /**
     * @throws Exception
     */
    public function testSecretPWV3DecodesLegacyPem(): void
    {
        // Produced by the original PEM-encrypting implementation with 1000 iterations.
        $wrapped = 'k3.secret-pw.bKAXCSM1NS32gsw-XI3qnUZpg9LPGfanDDSAf3BY3KYAAAPojmJ5UyGxhJP5ijv0DdE3A1NlGOkClpReZ7LWOtvOZHqymQ8fsEHFUCNvgLvqooRUvpiJ5vtKZwngGF4X5zQDoYBLulzuVX7aimuF11tXYBC_EBpLum4KAmCf2EpIRly_GZ7TLYv5-UZcAkerz6QpehbZj6Ewr_ZDIG42qMIM40C9Ujrgb0s4CSsafay-vhoBj08EAsJGZt5Zn7V7bfLD1HIGYFeHYnn4_lggC3HDzddSn5vvgoHd0btrce-At53FU-1kRdxIyYnfUisLduKZS3TyygVhjvmuDvVO92dEghiUqAcuqlpjDNyQlKWkTdqp80Ou7U20VWLtJjs9RgkAwt3XYNvAXUuO-PkqCOxXo36YNZQ-Ra-LZ69F5HR8SQWd-qsl2-69KvpvkeRNNgR-JuWoe25_s1s8BjGnf6ytMl3S9hKt3dV_8astX2IQP-ezyRxL3VwbL3P6zjnaNM-Q';
        $wrapper = new SecretPW(new HiddenString('legacy password'), [], new Version3());

        $this->assertSame(
            'hULQuIPkGx0yLjnoh1GMHthiO2bJg4_3Kf4-yhFH0yI56TvSBuuBdvBgo8s8UtU5',
            $wrapper->decode($wrapped)->encode()
        );
    }
}
