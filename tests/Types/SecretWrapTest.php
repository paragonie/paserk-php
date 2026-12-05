<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Types;

use Exception;
use PHPUnit\Framework\TestCase;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Types\{
    SecretWrap,
    Sid
};
use ParagonIE\Paseto\Keys\SymmetricKey;
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricPublicKey,
    AsymmetricSecretKey,
    SymmetricKey as BaseSymmetricKey
};
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

/**
 * Class SecretWrapTest
 * @package ParagonIE\Paserk\Tests\Types
 *
 * @covers SecretWrap
 */
class SecretWrapTest extends TestCase
{
    protected AsymmetricPublicKey $v3pk;
    protected AsymmetricPublicKey $v4pk;
    protected AsymmetricSecretKey $v3sk;
    protected AsymmetricSecretKey $v4sk;

    /**
     * @throws Exception
     */
    public function setUp(): void
    {
        $this->v3sk = AsymmetricSecretKey::generate(new Version3());
        $this->v3pk = $this->v3sk->getPublicKey();
        $this->v4sk = AsymmetricSecretKey::generate(new Version4());
        $this->v4pk = $this->v4sk->getPublicKey();
    }


    /**
     * @throws Exception
     */
    public function testWrap(): void
    {
        /** @var BaseSymmetricKey $key */
        foreach ([$this->v3sk, $this->v4sk] as $key) {
            // Generate wrapping key
            $version = $key->getProtocol();
            $wk = BaseSymmetricKey::generate($version);
            $sw = SecretWrap::initWithKey($wk);

            $id = $sw->id($key);
            $encoded = $sw->encode($key);
            $id2 = Sid::encode($version, $encoded);
            $this->assertSame($id2, $id, 'Local-wrap key IDs must be deterministic');

            /** @var AsymmetricSecretKey $decoded */
            $decoded = $sw->decode($encoded);
            $this->assertSame(
                $key->encode(),
                $decoded->encode(),
                'secret-wrap ' . $key->getProtocol()::header()
            );
        }
    }

    /**
     * @throws Exception
     */
    public function testV5Wrap()
    {
        $version = new Version5();
        $wrapper = SecretWrap::initWithKey(new SymmetricKey(str_repeat('W', 32), $version));
        $key = AsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version);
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
    public function testV5RejectOtherVersion()
    {
        $wrapper = SecretWrap::initWithKey(new SymmetricKey(str_repeat('W', 32), new Version5()));
        $key = AsymmetricSecretKey::newVersionKey(str_repeat('S', 32), new Version6());
        $this->expectException(PaserkException::class);
        $wrapper->encode($key);
    }

    /**
     * @throws Exception
     */
    public function testV6Wrap(): void
    {
        $version = new Version6();
        $wrapper = SecretWrap::initWithKey(new SymmetricKey(str_repeat('W', 32), $version));
        $key = AsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version);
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
    public function testV6RejectOtherVersion(): void
    {
        $wrapper = SecretWrap::initWithKey(new SymmetricKey(str_repeat('W', 32), new Version6()));
        $key = AsymmetricSecretKey::newVersionKey(str_repeat('S', 32), new Version5());
        $this->expectException(PaserkException::class);
        $wrapper->encode($key);
    }
}
