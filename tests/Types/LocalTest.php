<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Types;

use Exception;
use ParagonIE\Paserk\Types\Lid;
use PHPUnit\Framework\TestCase;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Types\{
    Local,
    PublicType
};
use ParagonIE\Paseto\Exception\{
    InvalidVersionException,
    PasetoException
};
use ParagonIE\Paseto\Keys\SymmetricKey;
use ParagonIE\Paseto\Keys\Base\{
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
 * Class LocalTest
 * @package ParagonIE\Paserk\Tests\Types
 *
 * @covers Local
 */
class LocalTest extends TestCase
{
    protected BaseSymmetricKey $v3key;
    protected BaseSymmetricKey $v4key;

    /**
     * @throws Exception
     */
    public function setUp(): void
    {
        $this->v3key = BaseSymmetricKey::generate(new Version3());
        $this->v4key = BaseSymmetricKey::generate(new Version4());
    }

    /**
     * @throws PaserkException
     * @throws InvalidVersionException
     * @throws Exception
     */
    public function testEncode(): void
    {
        /** @var BaseSymmetricKey $key */
        foreach ([$this->v3key, $this->v4key] as $key) {
            $local = new Local($key->getProtocol());
            $encoded = $local->encode($key);
            $decoded = $local->decode($encoded);
            $this->assertSame(
                $key->encode(),
                $decoded->encode(),
                'Key encoding failed: ' . $encoded
            );
        }
    }

    /**
     * @throws PaserkException
     * @throws PasetoException
     * @throws Exception
     */
    public function testRejectPublic(): void
    {
        $keypair = AsymmetricSecretKey::generate(new Version4());

        $local = new Local();
        $public = new PublicType();
        $v4pub = $public->encode($keypair->getPublicKey());

        $this->expectException(PaserkException::class);
        $local->decode($v4pub);
    }

    /**
     * @throws Exception
     */
    public function testV5EncodeDecodeAndId(): void
    {
        $version = new Version5();
        $type = new Local($version);
        $key = new SymmetricKey(str_repeat('L', 32), $version);
        $encoded = $type->encode($key);
        $this->assertSame(
            'k5' . '.local.' . Base64UrlSafe::encodeUnpadded($key->raw()),
            $encoded
        );
        $this->assertSame($key->raw(), $type->decode($encoded)->raw());
        $this->assertSame(Lid::encodeLocal($key), $type->id($key));
    }

    /**
     * @throws Exception
     */
    public function testV5RejectInvalidKeyLengths(): void
    {
        $type = new Local(new Version5());
        foreach ([0, 31, 33, 64] as $length) {
            try {
                $type->decode(
                    'k5.local.' . Base64UrlSafe::encodeUnpadded(str_repeat('x', $length))
                );
                $this->fail('Accepted a key with invalid length: ' . $length);
            } catch (PaserkException $ex) {
                $this->assertNotSame('', $ex->getMessage());
            }
        }
    }

    /**
     * @throws Exception
     */
    public function testV5RejectOtherVersion(): void
    {
        $type = new Local(new Version5());
        $this->expectException(PaserkException::class);
        $type->decode('k6.local.' . Base64UrlSafe::encodeUnpadded(str_repeat('L', 32)));
    }

    /**
     * @throws Exception
     */
    public function testV6EncodeDecodeAndId(): void
    {
        $version = new Version6();
        $type = new Local($version);
        $key = new SymmetricKey(str_repeat('L', 32), $version);
        $encoded = $type->encode($key);
        $this->assertSame(
            'k6' . '.local.' . Base64UrlSafe::encodeUnpadded($key->raw()),
            $encoded
        );
        $this->assertSame($key->raw(), $type->decode($encoded)->raw());
        $this->assertSame(Lid::encodeLocal($key), $type->id($key));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectInvalidKeyLengths(): void
    {
        $type = new Local(new Version6());
        foreach ([0, 31, 33, 64] as $length) {
            try {
                $type->decode('k6.local.' . Base64UrlSafe::encodeUnpadded(str_repeat('x', $length)));
                $this->fail('Accepted a key with invalid length: ' . $length);
            } catch (PaserkException $ex) {
                $this->assertNotSame('', $ex->getMessage());
            }
        }
    }

    /**
     * @throws Exception
     */
    public function testV6RejectOtherVersion(): void
    {
        $type = new Local(new Version6());
        $this->expectException(PaserkException::class);
        $type->decode('k5.local.' . Base64UrlSafe::encodeUnpadded(str_repeat('L', 32)));
    }
}
