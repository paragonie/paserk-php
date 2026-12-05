<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Types;

use Exception;
use PHPUnit\Framework\TestCase;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Types\SecretPW;
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\Paseto\Keys\AsymmetricSecretKey;
use ParagonIE\Paseto\Keys\Base\AsymmetricSecretKey as BaseAsymmetricSecretKey;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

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

    /**
     * @throws Exception
     */
    public function testSecretPW(): void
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
    public function testV5Wrap(): void
    {
        $version = new Version5();
        $wrapper = new SecretPW(
            new HiddenString('test password'),
            ['iterations' => 2, 'opslimit' => 1, 'memlimit' => 8192],
            $version
        );
        $key = BaseAsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version);
        $wrapped = $wrapper->encode($key);
        $unwrapped = $wrapper->decode($wrapped);
        $this->assertSame($key->raw(), $unwrapped->raw());
        $this->assertSame('v5', $unwrapped->getProtocol()::header());

        $pieces = explode('.', $wrapped);
        $payload = Base64UrlSafe::decodeNoPadding(array_pop($pieces));
        $payload[strlen($payload) - 1] = $payload[strlen($payload) - 1] ^ "\x01";
        $this->expectException(PaserkException::class);
        $wrapper->decode(implode('.', $pieces) . '.' . Base64UrlSafe::encodeUnpadded($payload));
    }

    /**
     * @throws Exception
     */
    public function testV5RejectWrongPassword(): void
    {
        $version = new Version5();
        $encoder = new SecretPW(
            new HiddenString('test password'),
            ['iterations' => 2, 'opslimit' => 1, 'memlimit' => 8192],
            $version
        );
        $wrapped = $encoder->encode(
            BaseAsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version)
        );
        $wrapper = new SecretPW(new HiddenString('wrong'), [], new Version5());
        $this->expectException(PaserkException::class);
        $wrapper->decode($wrapped);
    }

    /**
     * @throws Exception
     */
    public function testV6Wrap(): void
    {
        $version = new Version6();
        $wrapper = new SecretPW(
            new HiddenString('test password'),
            ['iterations' => 2, 'opslimit' => 1, 'memlimit' => 8192],
            $version
        );
        $key = BaseAsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version);
        $wrapped = $wrapper->encode($key);
        $unwrapped = $wrapper->decode($wrapped);
        $this->assertSame($key->raw(), $unwrapped->raw());
        $this->assertSame('v6', $unwrapped->getProtocol()::header());

        $pieces = explode('.', $wrapped);
        $payload = Base64UrlSafe::decodeNoPadding(array_pop($pieces));
        $payload[strlen($payload) - 1] = $payload[strlen($payload) - 1] ^ "\x01";
        $this->expectException(PaserkException::class);
        $wrapper->decode(implode('.', $pieces) . '.' . Base64UrlSafe::encodeUnpadded($payload));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectWrongPassword(): void
    {
        $version = new Version6();
        $encoder = new SecretPW(
            new HiddenString('test password'),
            ['iterations' => 2, 'opslimit' => 1, 'memlimit' => 8192],
            $version
        );
        $wrapped = $encoder->encode(
            BaseAsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version)
        );
        $wrapper = new SecretPW(new HiddenString('wrong'), [], new Version6());
        $this->expectException(PaserkException::class);
        $wrapper->decode($wrapped);
    }

    public function testSecretPWV4PreservesBinaryNewlines()
    {
        $version = new Version4();
        $seed = "\r\n" . str_repeat("\x80", 30);
        $secret = BaseAsymmetricSecretKey::v4($seed);
        $expected = Base64UrlSafe::decodeNoPadding($secret->encode());
        $wrapper = new SecretPW(
            new HiddenString('test password'),
            ['opslimit' => 1, 'memlimit' => 8192],
            $version
        );

        $wrapped = $wrapper->encode($secret);
        $this->assertSame($expected, $wrapper->decode($wrapped)->raw());
    }

}
