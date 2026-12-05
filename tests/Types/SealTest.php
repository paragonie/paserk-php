<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Types;

use Exception;
use SodiumException;
use PHPUnit\Framework\TestCase;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\EasyECC\Exception\NotImplementedException;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Operations\Key\{
    SealingPublicKey,
    SealingSecretKey
};
use ParagonIE\Paserk\Types\{
    Lid,
    Seal
};
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\Paseto\Exception\InvalidVersionException;
use ParagonIE\Paseto\Keys\SymmetricKey;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

/**
 * Class SealTest
 * @package ParagonIE\Paserk\Tests\Types
 *
 * @covers Seal
 */
class SealTest extends TestCase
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
     * @throws NotImplementedException
     * @throws PaserkException
     * @throws SodiumException
     * @throws InvalidVersionException
     * @throws Exception
     */
    public function testSeal(): void
    {
        foreach ($this->versions as $v) {
            $key = SymmetricKey::generate($v);
            $sk = SealingSecretKey::generate($v);
            /** @var SealingPublicKey $pk */
            $pk = $sk->getPublicKey();

            $sealer = new Seal($pk, $sk);
            $sealed = $sealer->encode($key);
            $lid1 = $sealer->id($key);
            $lid2 = Lid::encode($v, $sealed);
            $this->assertSame($lid1, $lid2, 'Key ID must be deterministic');

            $unseal = $sealer->decode($sealed);
            $this->assertSame(
                $unseal->encode(),
                $key->encode()
            );

            $fromSK = Seal::fromSecretKey($sk);
            $unseal = $fromSK->decode($sealed);
            $this->assertSame(
                $unseal->encode(),
                $key->encode()
            );
        }
    }

    /**
     * @throws Exception
     */
    public function testV5Seal(): void
    {
        $version = new Version5();
        $sk = SealingSecretKey::generate($version);
        $pk = $sk->getPublicKey();
        $this->assertSame($sk->raw(), SealingSecretKey::fromEncodedString($sk->encode(), $version)->raw());
        $this->assertSame($pk->raw(), SealingPublicKey::fromEncodedString($pk->encode(), $version)->raw());

        $generated = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $key = new SymmetricKey(str_repeat('K', 32), $version);
        $sealed = $generated->encode($key);
        $this->assertSame($key->raw(), $generated->decode($sealed)->raw());
        $this->assertSame(
            1648,
            strlen(Base64UrlSafe::decodeNoPadding(explode('.', $sealed)[2]))
        );
    }

    /**
     * @throws Exception
     */
    public function testV5RejectInvalidTag(): void
    {
        $version = new Version5();
        $sealer = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $sealed = $sealer->encode(new SymmetricKey(str_repeat('K', 32), $version));
        $payload = Base64UrlSafe::decodeNoPadding(explode('.', $sealed)[2]);
        $payload[0] = $payload[0] ^ "\x01";
        $this->expectException(PaserkException::class);
        $sealer->decode('k5.seal.' . Base64UrlSafe::encodeUnpadded($payload));
    }

    /**
     * @throws Exception
     */
    public function testV5RejectInvalidCiphertext(): void
    {
        $version = new Version5();
        $sealer = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $sealed = $sealer->encode(new SymmetricKey(str_repeat('K', 32), $version));
        $payload = Base64UrlSafe::decodeNoPadding(explode('.', $sealed)[2]);
        $payload[strlen($payload) - 1] = $payload[strlen($payload) - 1] ^ "\x01";
        $this->expectException(PaserkException::class);
        $sealer->decode('k5.seal.' . Base64UrlSafe::encodeUnpadded($payload));
    }

    /**
     * @throws Exception
     */
    public function testV5RejectInvalidLength(): void
    {
        $version = new Version5();
        $sealer = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $sealed = $sealer->encode(new SymmetricKey(str_repeat('K', 32), $version));
        $payload = Base64UrlSafe::decodeNoPadding(explode('.', $sealed)[2]);
        $payload .= 'x';
        $this->expectException(PaserkException::class);
        $sealer->decode('k5.seal.' . Base64UrlSafe::encodeUnpadded($payload));
    }

    /**
     * @throws Exception
     */
    public function testV5RejectWrongSealingKey(): void
    {
        $version = new Version5();
        $encoder = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $sealed = $encoder->encode(new SymmetricKey(str_repeat('K', 32), $version));
        $sealer = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $this->expectException(PaserkException::class);
        $sealer->decode($sealed);
    }

    /**
     * @throws Exception
     */
    public function testV5RejectSecretKemKeyAsSigningKey(): void
    {
        $key = SealingSecretKey::generate(new Version5());
        $this->expectException(PaserkException::class);
        $key->toPasetoKey();
    }

    /**
     * @throws Exception
     */
    public function testV5RejectPublicKemKeyAsSigningKey(): void
    {
        $key = SealingSecretKey::generate(new Version5())->getPublicKey();
        $this->expectException(PaserkException::class);
        $key->toPasetoKey();
    }

    /**
     * @throws Exception
     */
    public function testV6Seal(): void
    {
        $version = new Version6();
        $sk = SealingSecretKey::generate($version);
        $pk = $sk->getPublicKey();
        $this->assertSame($sk->raw(), SealingSecretKey::fromEncodedString($sk->encode(), $version)->raw());
        $this->assertSame($pk->raw(), SealingPublicKey::fromEncodedString($pk->encode(), $version)->raw());

        $generated = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $key = new SymmetricKey(str_repeat('K', 32), $version);
        $sealed = $generated->encode($key);
        $this->assertSame($key->raw(), $generated->decode($sealed)->raw());
        $this->assertSame(1184, strlen(Base64UrlSafe::decodeNoPadding(explode('.', $sealed)[2])));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectInvalidTag(): void
    {
        $version = new Version6();
        $sealer = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $sealed = $sealer->encode(new SymmetricKey(str_repeat('K', 32), $version));
        $payload = Base64UrlSafe::decodeNoPadding(explode('.', $sealed)[2]);
        $payload[0] = $payload[0] ^ "\x01";
        $this->expectException(PaserkException::class);
        $sealer->decode('k6.seal.' . Base64UrlSafe::encodeUnpadded($payload));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectInvalidCiphertext(): void
    {
        $version = new Version6();
        $sealer = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $sealed = $sealer->encode(new SymmetricKey(str_repeat('K', 32), $version));
        $payload = Base64UrlSafe::decodeNoPadding(explode('.', $sealed)[2]);
        $payload[strlen($payload) - 1] = $payload[strlen($payload) - 1] ^ "\x01";
        $this->expectException(PaserkException::class);
        $sealer->decode('k6.seal.' . Base64UrlSafe::encodeUnpadded($payload));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectInvalidLength(): void
    {
        $version = new Version6();
        $sealer = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $sealed = $sealer->encode(new SymmetricKey(str_repeat('K', 32), $version));
        $payload = Base64UrlSafe::decodeNoPadding(explode('.', $sealed)[2]);
        $payload .= 'x';
        $this->expectException(PaserkException::class);
        $sealer->decode('k6.seal.' . Base64UrlSafe::encodeUnpadded($payload));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectWrongSealingKey(): void
    {
        $version = new Version6();
        $encoder = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $sealed = $encoder->encode(new SymmetricKey(str_repeat('K', 32), $version));
        $sealer = Seal::fromSecretKey(SealingSecretKey::generate($version));
        $this->expectException(PaserkException::class);
        $sealer->decode($sealed);
    }

    /**
     * @throws Exception
     */
    public function testV6RejectSecretKemKeyAsSigningKey(): void
    {
        $key = SealingSecretKey::generate(new Version6());
        $this->expectException(PaserkException::class);
        $key->toPasetoKey();
    }

    /**
     * @throws Exception
     */
    public function testV6RejectPublicKemKeyAsSigningKey(): void
    {
        $key = SealingSecretKey::generate(new Version6())->getPublicKey();
        $this->expectException(PaserkException::class);
        $key->toPasetoKey();
    }
}
