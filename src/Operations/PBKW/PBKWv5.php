<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Operations\PBKW;

use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Operations\Key\SealingSecretKey;
use ParagonIE\Paseto\{
    KeyInterface,
    ProtocolInterface
};
use ParagonIE\Paseto\Keys\Base\AsymmetricSecretKey;
use ParagonIE\Paseto\Protocol\Version5;
use function
    in_array,
    is_int,
    strlen,
    substr,
    unpack;

/**
 * Class PBKWv5
 * @package ParagonIE\Paserk\Operations\PBKW
 */
class PBKWv5 extends PBKWv3
{
    /**
     * @return string
     */
    public static function localHeader(): string
    {
        return 'k5.local-pw.';
    }

    /**
     * @return string
     */
    public static function secretHeader(): string
    {
        return 'k5.secret-pw.';
    }

    /**
     * @return ProtocolInterface
     */
    public static function getProtocol(): ProtocolInterface
    {
        return new Version5();
    }

    /**
     * @param KeyInterface $key
     * @param HiddenString $password
     * @param array $options
     * @return string
     *
     * @throws PaserkException
     */
    public function wrapWithPassword(
        KeyInterface $key,
        HiddenString $password,
        array $options = []
    ): string {
        if (
            $key->getProtocol()::header() !== static::getProtocol()::header() ||
            strlen($key->raw()) !== 32 ||
            $key instanceof SealingSecretKey
        ) {
            throw new PaserkException('Invalid key version or length');
        }
        $iterations = $options['iterations'] ?? 100000;
        if (!is_int($iterations) || $iterations < 1 || $iterations > 0xffffffff) {
            throw new PaserkException('Invalid iteration count');
        }
        return parent::wrapWithPassword($key, $password, $options);
    }

    /**
     * @param string $header
     * @param string $wrapped
     * @param HiddenString $password
     * @return KeyInterface
     *
     * @throws PaserkException
     */
    public function unwrapWithPassword(
        string $header,
        string $wrapped,
        HiddenString $password
    ): KeyInterface {
        if (!in_array($header, [static::localHeader(), static::secretHeader()], true)) {
            throw new PaserkException('Invalid password wrapping header');
        }
        $decoded = Base64UrlSafe::decodeNoPadding($wrapped);
        if (strlen($decoded) !== 132) {
            throw new PaserkException('Invalid password wrapped key length');
        }
        if (unpack('N', substr($decoded, 32, 4))[1] < 1) {
            throw new PaserkException('Invalid iteration count');
        }
        $key = parent::unwrapWithPassword($header, $wrapped, $password);
        if ($key instanceof AsymmetricSecretKey) {
            return AsymmetricSecretKey::newVersionKey($key->raw(), static::getProtocol());
        }
        return $key;
    }
}
