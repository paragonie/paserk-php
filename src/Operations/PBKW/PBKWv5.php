<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Operations\PBKW;

use Exception;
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
    is_int,
    str_contains,
    strlen;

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
        $iterations = $options['iterations'] ?? self::DEFAULT_ITERATIONS;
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
     * @throws Exception
     */
    public function unwrapWithPassword(
        string $header,
        string $wrapped,
        HiddenString $password
    ): KeyInterface {
        // Both key types encode exactly 132 bytes without padding.
        if (strlen($wrapped) !== 176 || str_contains($wrapped, '=')) {
            throw new PaserkException('Invalid password wrapped key length');
        }
        $key = parent::unwrapWithPassword($header, $wrapped, $password);
        if ($key instanceof AsymmetricSecretKey) {
            return AsymmetricSecretKey::newVersionKey($key->raw(), static::getProtocol());
        }
        return $key;
    }
}
