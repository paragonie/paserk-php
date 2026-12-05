<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Operations\Key;

use Exception;
use SodiumException;
use TypeError;
use Mdanter\Ecc\EccFactory;
use ParagonIE\ConstantTime\{
    Base64UrlSafe,
    Binary,
    Hex
};
use ParagonIE\EasyECC\ECDSA\{
    ConstantTimeMath,
    PublicKey,
    SecretKey
};
use ParagonIE\EasyECC\Exception\NotImplementedException;
use ParagonIE\PQCrypto\{
    MLKem1024,
    XWing
};
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paseto\{
    ProtocolInterface,
    Util
};
use ParagonIE\Paseto\Keys\{
    AsymmetricPublicKey,
    AsymmetricSecretKey
};
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};
use function
    hash_equals,
    in_array,
    sodium_crypto_sign_keypair,
    sodium_crypto_sign_publickey_from_secretkey,
    sodium_crypto_sign_secretkey,
    strlen,
    substr;

/**
 * Class SealingSecretKey
 * @package ParagonIE\Paserk\Operations\Key
 */
class SealingSecretKey extends AsymmetricSecretKey
{
    public function __construct(string $keyData, ?ProtocolInterface $protocol = null)
    {
        $protocol ??= new Version4();
        $length = match ($protocol::header()) {
            'v5' => 64,
            'v6' => 32,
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
     * @param ProtocolInterface|null $protocol
     * @return self
     *
     * @throws Exception
     * @throws NotImplementedException
     * @throws SodiumException
     */
    public static function generate(?ProtocolInterface $protocol = null): AsymmetricSecretKey
    {
        $protocol = $protocol ?? new Version4;
        if ($protocol instanceof Version5 || $protocol instanceof Version6) {
            $kem = $protocol instanceof Version5 ? MLKem1024::class : XWing::class;
            [$sk] = $kem::generateKeypair();
            return new self($sk->bytes(), $protocol);
        }
        if (hash_equals($protocol::header(), Version3::HEADER)) {
            return new self(
                Util::dos2unix(SecretKey::generate(Version3::CURVE)->exportPem()),
                $protocol
            );
        }
        return new self(
            sodium_crypto_sign_secretkey(
                sodium_crypto_sign_keypair()
            ),
            $protocol
        );
    }

    /**
     * @param string $encoded
     * @param ProtocolInterface|null $version
     * @return self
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
     */
    public static function fromEncodedStringV3(string $encoded, Version3 $version): self
    {
        $decoded = Base64UrlSafe::decodeNoPadding($encoded);

        if (Binary::safeStrlen($decoded) === 48) {
            return new self(
                (new SecretKey(
                    new ConstantTimeMath(),
                    EccFactory::getNistCurves()->generator384(null, true),
                    gmp_init(Hex::encode($decoded), 16)
                ))->exportPem()
            );
        }

        return new static($decoded, $version);
    }

    public static function fromEncodedStringV4(string $encoded, Version4 $version): self
    {
        $decoded = Base64UrlSafe::decodeNoPadding($encoded);
        return new static($decoded, $version);
    }

    /**
     * @return AsymmetricSecretKey
     *
     * @throws Exception
     */
    public function toPasetoKey(): AsymmetricSecretKey
    {
        if (in_array($this->protocol::header(), ['v5', 'v6'], true)) {
            throw new PaserkException('KEM keys cannot be used as PASETO signing keys');
        }
        return new AsymmetricSecretKey(
            $this->key,
            $this->protocol
        );
    }

    /**
     * @return SealingPublicKey
     *
     * @throws Exception
     * @throws TypeError
     */
    public function getPublicKey(): SealingPublicKey
    {
        switch ($this->protocol::header()) {
            case Version5::HEADER:
                $keys = MLKem1024::keyGenInternal(substr($this->key, 0, 32), substr($this->key, 32, 32));
                return new SealingPublicKey($keys['encapsulationKey'], $this->protocol);
            case Version6::HEADER:
                [, $pk] = XWing::generateKeypairFromSeed($this->key);
                return new SealingPublicKey($pk->bytes(), $this->protocol);
            case Version3::HEADER:
                /** @var PublicKey $pk */
                $pk = SecretKey::importPem($this->key)->getPublicKey();
                return new SealingPublicKey(
                    $pk->exportPem(),
                    $this->protocol
                );
            default:
                return new SealingPublicKey(
                    sodium_crypto_sign_publickey_from_secretkey($this->key),
                    $this->protocol
                );
        }
    }
}
