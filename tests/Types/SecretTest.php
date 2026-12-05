<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Types;

use ParagonIE\Paserk\Types\Sid;
use Exception;
use PHPUnit\Framework\TestCase;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Types\SecretType;
use ParagonIE\Paseto\Exception\{
    InvalidVersionException,
    PasetoException
};
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricPublicKey,
    AsymmetricSecretKey
};
use ParagonIE\Paseto\Keys\Version3\{
    AsymmetricSecretKey as V3AsymmetricSecretKey
};
use ParagonIE\Paseto\Keys\Version4\{
    AsymmetricSecretKey as V4AsymmetricSecretKey
};
use ParagonIE\Paseto\Protocol\{
    Version4,
    Version5,
    Version6
};

/**
 * Class PublicTest
 * @package ParagonIE\Paserk\Tests\Types
 *
 * @covers SecretType
 */
class SecretTest extends TestCase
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
        $this->v3sk = V3AsymmetricSecretKey::generate();
        $this->v3pk = $this->v3sk->getPublicKey();
        $this->v4sk = V4AsymmetricSecretKey::generate(new Version4());
        $this->v4pk = $this->v4sk->getPublicKey();
    }

    /**
     * @throws PaserkException
     * @throws InvalidVersionException
     * @throws PasetoException
     * @throws Exception
     */
    public function testEncodeDecode()
    {
        /** @var AsymmetricPublicKey $key */
        foreach ([$this->v3sk, $this->v4sk] as $key) {
            $secret = new SecretType($key->getProtocol());
            $encoded = $secret->encode($key);
            $decoded = $secret->decode($encoded);
            $this->assertSame(
                $key->encode(),
                $decoded->encode(),
                'Key encoding failed: ' . $encoded
            );
        }
    }

    /**
     * @throws Exception
     */
    public function testV5EncodeDecodeAndId(): void
    {
        $version = new Version5();
        $type = new SecretType($version);
        $key = AsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version);
        $encoded = $type->encode($key);
        $this->assertSame(
            'k5' . '.secret.' . Base64UrlSafe::encodeUnpadded($key->raw()),
            $encoded
        );
        $this->assertSame($key->raw(), $type->decode($encoded)->raw());
        $this->assertSame(Sid::encodeSecret($key), $type->id($key));
    }

    /**
     * @throws Exception
     */
    public function testV5RejectInvalidKeyLengths(): void
    {
        $type = new SecretType(new Version5());
        foreach ([0, 31, 33, 64] as $length) {
            try {
                $type->decode('k5.secret.' . Base64UrlSafe::encodeUnpadded(str_repeat('x', $length)));
                $this->fail('Accepted a key with invalid length: ' . $length);
            } catch (PaserkException $ex) {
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
        $type = new SecretType($version);
        $key = AsymmetricSecretKey::newVersionKey(str_repeat('S', 32), $version);
        $encoded = $type->encode($key);
        $this->assertSame(
            'k6' . '.secret.' . Base64UrlSafe::encodeUnpadded($key->raw()),
            $encoded
        );
        $this->assertSame($key->raw(), $type->decode($encoded)->raw());
        $this->assertSame(Sid::encodeSecret($key), $type->id($key));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectInvalidKeyLengths(): void
    {
        $type = new SecretType(new Version6());
        foreach ([0, 31, 33, 64] as $length) {
            try {
                $type->decode('k6.secret.' . Base64UrlSafe::encodeUnpadded(str_repeat('x', $length)));
                $this->fail('Accepted a key with invalid length: ' . $length);
            } catch (PaserkException $ex) {
                $this->assertNotSame('', $ex->getMessage());
            }
        }
    }
}
