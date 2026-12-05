<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Types;

use ParagonIE\Paserk\Types\Pid;
use Exception;
use PHPUnit\Framework\TestCase;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Types\PublicType;
use ParagonIE\Paseto\Exception\{
    InvalidVersionException,
    PasetoException
};
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricPublicKey,
    AsymmetricSecretKey
};
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

/**
 * Class PublicTest
 * @package ParagonIE\Paserk\Tests\Types
 *
 * @covers PublicType
 */
class PublicTest extends TestCase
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
     * @throws InvalidVersionException
     * @throws PaserkException
     * @throws PasetoException
     */
    public function testEncodeDecode()
    {
        /** @var AsymmetricPublicKey $key */
        foreach ([$this->v3pk, $this->v4pk] as $key) {
            $public = new PublicType($key->getProtocol());
            $encoded = $public->encode($key);
            $decoded = $public->decode($encoded);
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
     */
    public function testRejectSecret(): void
    {
        $public = new PublicType();
        $this->expectException(PaserkException::class);
        $public->encode($this->v3sk);
    }

    /**
     * @throws Exception
     */
    public function testV5EncodeDecodeAndId(): void
    {
        $version = new Version5();
        $type = new PublicType($version);
        $key = AsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version)->getPublicKey();
        $encoded = $type->encode($key);
        $this->assertSame(
            'k5' . '.public.' . Base64UrlSafe::encodeUnpadded($key->raw()),
            $encoded
        );
        $this->assertSame($key->raw(), $type->decode($encoded)->raw());
        $this->assertSame(Pid::encodePublic($key), $type->id($key));
    }

    /**
     * @throws Exception
     */
    public function testV5RejectInvalidKeyLengths(): void
    {
        $type = new PublicType(new Version5());
        foreach ([2591, 2593] as $length) {
            try {
                $type->decode('k5.public.' . Base64UrlSafe::encodeUnpadded(str_repeat('x', $length)));
                $this->fail('Accepted a key with invalid length: ' . $length);
            } catch (PasetoException $ex) {
                $this->assertNotSame('', $ex->getMessage());
            }
        }
    }

    /**
     * @throws Exception
     */
    public function testV6EncodeDecodeAndId(): void
    {
        $version = new Version6();
        $type = new PublicType($version);
        $key = AsymmetricSecretKey::newVersionKey(
            str_repeat('S', 32),
            $version
        )->getPublicKey();
        $encoded = $type->encode($key);
        $this->assertSame(
            'k6' . '.public.' . Base64UrlSafe::encodeUnpadded($key->raw()),
            $encoded
        );
        $this->assertSame($key->raw(), $type->decode($encoded)->raw());
        $this->assertSame(Pid::encodePublic($key), $type->id($key));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectInvalidKeyLengths(): void
    {
        $type = new PublicType(new Version6());
        foreach ([1311, 1313] as $length) {
            try {
                $type->decode(
                    'k6.public.' . Base64UrlSafe::encodeUnpadded(
                        str_repeat('x', $length)
                    )
                );
                $this->fail('Accepted a key with invalid length: ' . $length);
            } catch (PasetoException $ex) {
                $this->assertNotSame('', $ex->getMessage());
            }
        }
    }
}
