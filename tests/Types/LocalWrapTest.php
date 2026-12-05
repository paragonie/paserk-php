<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Types;

use Exception;
use SodiumException;
use PHPUnit\Framework\TestCase;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Types\{
    Lid,
    LocalWrap
};
use ParagonIE\Paseto\Exception\InvalidVersionException;
use ParagonIE\Paseto\Keys\SymmetricKey;
use ParagonIE\Paseto\Keys\Base\SymmetricKey as BaseSymmetricKey;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

/**
 * Class LocalWrapTest
 * @package ParagonIE\Paserk\Tests\Types
 *
 * @covers LocalWrap
 */
class LocalWrapTest extends TestCase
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
     * @throws SodiumException
     */
    public function testWrap()
    {
        /** @var BaseSymmetricKey $key */
        foreach ([$this->v3key, $this->v4key] as $key) {
            // Generate wrapping key
            $version = $key->getProtocol();
            $wk = BaseSymmetricKey::generate($version);
            $lw = LocalWrap::initWithKey($wk);

            $id = $lw->id($key);
            $encoded = $lw->encode($key);
            $id2 = Lid::encode($version, $encoded);
            $this->assertSame($id2, $id, 'Local-wrap key IDs must be deterministic');

            /** @var BaseSymmetricKey $decoded */
            $decoded = $lw->decode($encoded);
            $this->assertSame(
                $key->encode(),
                $decoded->encode(),
                'local-wrap ' . $key->getProtocol()::header()
            );
        }
    }

    /**
     * @throws Exception
     */
    public function testV5Wrap(): void
    {
        $version = new Version5();
        $wrapper = LocalWrap::initWithKey(new SymmetricKey(str_repeat('W', 32), $version));
        $key = new SymmetricKey(str_repeat('L', 32), $version);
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
    public function testV5RejectOtherVersion(): void
    {
        $wrapper = LocalWrap::initWithKey(new SymmetricKey(str_repeat('W', 32), new Version5()));
        $key = new SymmetricKey(str_repeat('L', 32), new Version6());
        $this->expectException(PaserkException::class);
        $wrapper->encode($key);
    }

    /**
     * @throws Exception
     */
    public function testV6Wrap(): void
    {
        $version = new Version6();
        $wrapper = LocalWrap::initWithKey(new SymmetricKey(str_repeat('W', 32), $version));
        $key = new SymmetricKey(str_repeat('L', 32), $version);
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
        $wrapper = LocalWrap::initWithKey(new SymmetricKey(str_repeat('W', 32), new Version6()));
        $key = new SymmetricKey(str_repeat('L', 32), new Version5());
        $this->expectException(PaserkException::class);
        $wrapper->encode($key);
    }
}
