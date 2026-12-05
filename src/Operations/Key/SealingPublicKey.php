<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Operations\Key;

use Exception;
use TypeError;
use ParagonIE\ConstantTime\{
    Base64UrlSafe,
    Binary,
    Hex
};
use ParagonIE\EasyECC\Exception\InvalidPublicKeyException;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\Paseto\Keys\AsymmetricPublicKey;
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};
use function
    hash_equals,
    in_array,
    strlen;

/**
 * Class SealingPublicKey
 * @package ParagonIE\Paserk\Operations\Key
 */
class SealingPublicKey extends AsymmetricPublicKey
{
    public function __construct(string $keyData, ?ProtocolInterface $protocol = null)
    {
        $protocol ??= new Version4();
        $length = match ($protocol::header()) {
            'v5' => 1568,
            'v6' => 1216,
            default => null,
        };
        if ($length !== null && strlen($keyData) !== $length) {
            throw new PaserkException('Invalid sealing key length');
        }
        parent::__construct($keyData, $protocol);
    }

    public function encode(): string
    {
        if (in_array($this->protocol::header(), ['v5', 'v6'], true)) {
            return Base64UrlSafe::encodeUnpadded($this->key);
        }
        return parent::encode();
    }

    /**
     * @return AsymmetricPublicKey
     *
     * @throws PaserkException
     * @throws Exception
     */
    public function toPasetoKey(): AsymmetricPublicKey
    {
        if (in_array($this->protocol::header(), ['v5', 'v6'], true)) {
            throw new PaserkException('KEM keys cannot be used as PASETO signing keys');
        }
        return new AsymmetricPublicKey(
            $this->key,
            $this->protocol
        );
    }

    /**
     * Initialize a public key from a base64url-encoded string.
     *
     * @param string $encoded
     * @param ProtocolInterface|null $version
     * @return self
     *
     * @throws Exception
     * @throws TypeError
     */
    public static function fromEncodedString(string $encoded, ?ProtocolInterface $version = null): self
    {
        if (!$version) {
            $version = new Version4();
        }
        if (hash_equals($version::header(), Version3::HEADER)) {
            return static::fromEncodedStringV3($encoded, $version);
        }
        if (in_array($version::header(), ['v5', 'v6'], true)) {
            return new static(Base64UrlSafe::decodeNoPadding($encoded), $version);
        }
        return static::fromEncodedStringV4($encoded, $version);
    }

    /**
     * @param string $encoded
     * @param Version3 $version
     * @return self
     * @throws InvalidPublicKeyException
     */
    public static function fromEncodedStringV3(string $encoded, Version3 $version): self
    {
        $decodeString = Base64UrlSafe::decode($encoded);
        $length = Binary::safeStrlen($encoded);
        if ($length === 98) {
            $decoded = Version3::getPublicKeyPem($decodeString);
        } elseif ($length === 49) {
            $decoded = Version3::getPublicKeyPem(Hex::encode($decodeString));
        } else {
            $decoded = $decodeString;
        }

        return new static($decoded, $version);
    }

    /**
     * @param string $encoded
     * @param Version4 $version
     * @return self
     * @throws Exception
     */
    public static function fromEncodedStringV4(string $encoded, Version4 $version): self
    {
        $decoded = Base64UrlSafe::decode($encoded);
        return new static($decoded, $version);
    }
}
