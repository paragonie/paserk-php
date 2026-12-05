<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Types;

use Exception;
use SodiumException;
use ParagonIE\Paserk\{
    ConstraintTrait,
    PaserkException,
    PaserkTypeInterface,
    Util
};
use ParagonIE\Paserk\Operations\Key\SealingPublicKey;
use ParagonIE\Paseto\{
    KeyInterface,
    ProtocolCollection,
    ProtocolInterface
};
use ParagonIE\Paseto\Exception\{
    InvalidVersionException,
    PasetoException
};
use ParagonIE\Paseto\Keys\Base\AsymmetricPublicKey;
use function
    count,
    explode,
    hash_equals,
    implode,
    strlen;

/**
 * Class PublicType
 * @package ParagonIE\Paserk\Types
 */
class PublicType implements PaserkTypeInterface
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
     * @param string $paserk
     * @return KeyInterface
     *
     * @throws PaserkException
     * @throws Exception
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

        return AsymmetricPublicKey::fromEncodedString(
            $pieces[2],
            $version
        );
    }

    /**
     * @param KeyInterface $key
     * @return string
     *
     * @throws PaserkException
     * @throws PasetoException
     */
    public function encode(KeyInterface $key): string
    {
        if (!($key instanceof AsymmetricPublicKey)) {
            throw new PaserkException('Only asymmetric public keys can be serialized as kx.public.');
        }
        $this->throwIfInvalidProtocol($key->getProtocol());
        /// @SPEC DETAIL: Algorithm Lucidity

        $version = Util::getPaserkHeader($key->getProtocol());
        $length = match ($version) {
            'k5' => 2592,
            'k6' => 1312,
            default => null,
        };
        if (
            $length !== null
            && (
                strlen($key->raw()) !== $length
                || $key instanceof SealingPublicKey
            )
        ) {
            throw new PaserkException('Invalid public key');
        }
        return match ($version) {
            'k3', 'k4', 'k5', 'k6' => implode('.', [
                $version,
                self::getTypeLabel(),
                $key->encode()
            ]),
            default => throw new PaserkException('Unknown version'),
        };
    }

    /**
     * @return string
     */
    public static function getTypeLabel(): string
    {
        return 'public';
    }

    /**
     * Get the lid PASERK for the PASERK representation of this local key.
     *
     * @param KeyInterface $key
     * @return string
     *
     * @throws PaserkException
     * @throws PasetoException
     * @throws SodiumException
     */
    public function id(KeyInterface $key): string
    {
        return Pid::encode(
            $key->getProtocol(),
            $this->encode($key)
        );
    }
}
