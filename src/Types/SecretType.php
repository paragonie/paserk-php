<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Types;

use Exception;
use SodiumException;
use ParagonIE\ConstantTime\{
    Base64,
    Base64UrlSafe,
    Binary
};
use ParagonIE\Paserk\{
    ConstraintTrait,
    PaserkException,
    PaserkTypeInterface,
    Util
};
use ParagonIE\Paserk\Operations\Key\SealingSecretKey;
use ParagonIE\Paseto\{
    KeyInterface,
    ProtocolCollection,
    ProtocolInterface
};
use ParagonIE\Paseto\Exception\InvalidVersionException;
use ParagonIE\Paseto\Keys\Base\AsymmetricSecretKey;
use function
    count,
    explode,
    hash_equals,
    implode,
    in_array;

/**
 * Class SecretType
 * @package ParagonIE\Paserk\Types
 */
class SecretType implements PaserkTypeInterface
{
    use ConstraintTrait;

    /**
     * @throws InvalidVersionException
     */
    public function __construct(ProtocolInterface ...$versions) {
        if (count($versions) > 0) {
            $this->collection = new ProtocolCollection(...$versions);
        } else {
            $this->collection = ProtocolCollection::v4();
        }
    }

    /**
     * Decode a PASERK string into a PASETO secret key
     *
     * @param string $paserk
     * @return KeyInterface
     *
     * @throws Exception
     * @throws PaserkException
     */
    public function decode(string $paserk): KeyInterface
    {
        $pieces = explode('.', $paserk);
        if (count($pieces) !== 3) {
            throw new PaserkException('Invalid PASERK');
        }
        if (!hash_equals(self::getTypeLabel(), $pieces[1])) {
            throw new PaserkException('Invalid PASERK');
        }
        $version = Util::getPasetoVersion($pieces[0]);
        $this->throwIfInvalidProtocol($version);
        /// @SPEC DETAIL: Algorithm Lucidity

        $rawKey = in_array($pieces[0], ['k5', 'k6'], true)
            ? Base64UrlSafe::decodeNoPadding($pieces[2])
            : Base64UrlSafe::decode($pieces[2]);
        $this->throwIfWrongKeyLength($version, Binary::safeStrlen($rawKey));
        return AsymmetricSecretKey::newVersionKey($rawKey, $version);
    }

    /**
     * Encode a PASETO secret key into a PASERK string
     *
     * @param KeyInterface $key
     * @return string
     *
     * @throws PaserkException
     */
    public function encode(KeyInterface $key): string
    {
        if (!($key instanceof AsymmetricSecretKey)) {
            throw new PaserkException('Only asymmetric secret keys can be serialized as kx.secret.');
        }
        $this->throwIfInvalidProtocol($key->getProtocol());
        /// @SPEC DETAIL: Algorithm Lucidity

        $version = Util::getPaserkHeader($key->getProtocol());
        if (
            in_array($version, ['k5', 'k6'], true)
            && ($key instanceof SealingSecretKey)
        ) {
            throw new PaserkException('KEM keys cannot be serialized as signing keys');
        }
        switch ($version) {
            case 'k3':
            case 'k4':
            case 'k5':
            case 'k6':
                $this->throwIfWrongKeyLength(
                    $key->getProtocol(),
                    Binary::safeStrlen($key->raw())
                );
                return implode('.', [
                    $version,
                    self::getTypeLabel(),
                    $key->encode()
                ]);
            default:
                throw new PaserkException('Unknown version');
        }
    }

    /**
     * @return string
     */
    public static function getTypeLabel(): string
    {
        return 'secret';
    }

    /**
     * Get the lid PASERK for the PASERK representation of this secret key.
     *
     * @param KeyInterface $key
     * @return string
     *
     * @throws PaserkException
     * @throws SodiumException
     */
    public function id(KeyInterface $key): string
    {
        return Sid::encode(
            $key->getProtocol(),
            $this->encode($key)
        );
    }

    /**
     * @throws PaserkException
     */
    private function throwIfWrongKeyLength(ProtocolInterface $protocol, int $length): void
    {
        switch ($protocol::header()) {
            case 'v3':
                if ($length >= 47) {
                    return;
                }
                break;
            case 'v4':
                if ($length === 64) {
                    return;
                }
                break;
            case 'v5':
            case 'v6':
                if ($length === 32) {
                    return;
                }
                break;
        }
        throw new PaserkException("Invalid secret key length: $length");
    }
}
