<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Operations\PBKW;

use ParagonIE\ConstantTime\{
    Base64UrlSafe,
    Binary
};
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\Util;
use ParagonIE\Paserk\Operations\{
    PBKW,
    PBKWInterface
};
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paseto\KeyInterface;
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricSecretKey as BaseAsymmetricSecretKey,
    SymmetricKey as BaseSymmetricKey
};
use ParagonIE\Paseto\Keys\{
    AsymmetricSecretKey,
    SymmetricKey
};
use ParagonIE\Paseto\Protocol\Version3;
use ParagonIE\Paseto\ProtocolInterface;
use Exception;
use TypeError;
use function
    hash,
    hash_equals,
    hash_hmac,
    hash_pbkdf2,
    is_int,
    openssl_decrypt,
    openssl_encrypt,
    pack,
    random_bytes,
    strlen,
    unpack;

/**
 * Class PBKWv3
 * @package ParagonIE\Paserk\Operations\PBKW
 */
class PBKWv3 implements PBKWInterface
{
    protected const int DEFAULT_ITERATIONS = 100_000;

    private readonly int $maxIterations;

    /**
     * @param array{max_iterations?: int, ...} $options Limits for unwrapping.
     * @throws PaserkException
     */
    public function __construct(array $options = [])
    {
        $maxIterations = $options['max_iterations'] ?? self::DEFAULT_ITERATIONS;
        if (!is_int($maxIterations) || $maxIterations < 1 || $maxIterations > 0xffffffff) {
            throw new PaserkException('Invalid PBKDF2 iteration limit');
        }
        $this->maxIterations = $maxIterations;
    }

    /**
     * @return string
     */
    public static function localHeader(): string
    {
        return 'k3.local-pw.';
    }

    /**
     * @return string
     */
    public static function secretHeader(): string
    {
        return 'k3.secret-pw.';
    }

    /**
     * @return ProtocolInterface
     */
    public static function getProtocol(): ProtocolInterface
    {
        return new Version3();
    }

    /**
     * @param KeyInterface $key
     * @param HiddenString $password
     * @param array $options
     * @return string
     *
     * @throws Exception
     * @throws PaserkException
     */
    public function wrapWithPassword(
        KeyInterface $key,
        HiddenString $password,
        array $options = []
    ): string {
        if ($key instanceof BaseSymmetricKey) {
            $header = static::localHeader();
        } elseif ($key instanceof BaseAsymmetricSecretKey) {
            $header = static::secretHeader();
        } else {
            throw new PaserkException('Invalid key type');
        }

        // Step 1:
        $salt = random_bytes(32);
        $iterations = $options['iterations'] ?? self::DEFAULT_ITERATIONS;
        $iterPack = pack('N', $iterations);

        // Step 2:
        $preKey = hash_pbkdf2('sha384', $password->getString(), $salt, $iterations, 32, true);

        // Step 3:
        $Ek = Binary::safeSubstr(
            hash(
                'sha384',
                PBKW::DOMAIN_SEPARATION_ENCRYPT . $preKey,
                true
            ),
            0,
            32
        );
        /// @SPEC DETAIL: Must be prefixed with 0xFF

        // Step 4:
        $Ak = hash('sha384', PBKW::DOMAIN_SEPARATION_AUTH . $preKey, true);
        /// @SPEC DETAIL:              ^ Must be prefixed with 0xFE

        // Step 5:
        $nonce = random_bytes(16);

        // Step 6:
        $rawKeyBytes = $key->raw();
        if ($key instanceof BaseAsymmetricSecretKey && $key->getProtocol() instanceof Version3) {
            // Get the raw scalar, not a PEM-encoded key.
            $rawKeyBytes = Base64UrlSafe::decode($key->encode());
        }
        $edk = openssl_encrypt(
            $rawKeyBytes,
            'aes-256-ctr',
            $Ek,
            OPENSSL_RAW_DATA | OPENSSL_NO_PADDING,
            $nonce
        );
        Util::wipe($rawKeyBytes);

        // Step 7:
        $tag = hash_hmac(
            'sha384',
            $header . $salt . $iterPack . $nonce . $edk,
            $Ak,
            true
        );

        // Step 8:
        return Base64UrlSafe::encodeUnpadded(
            $salt .
            $iterPack .
            $nonce .
            $edk .
            $tag
        );
    }

    /**
     * @param string $header
     * @param string $wrapped
     * @param HiddenString $password
     * @return KeyInterface
     *
     * @throws Exception
     */
    public function unwrapWithPassword(
        string $header,
        string $wrapped,
        HiddenString $password
    ): KeyInterface {
        if ($header !== static::localHeader() && $header !== static::secretHeader()) {
            throw new PaserkException('Invalid password wrapping header');
        }
        if (strlen($wrapped) > PBKW::MAX_PAYLOAD_LENGTH) {
            throw new PaserkException('Invalid password wrapped key length');
        }
        $decoded = Base64UrlSafe::decode($wrapped);
        $decodedLen = Binary::safeStrlen($decoded);
        if ($decodedLen < 132) {
            throw new PaserkException('Invalid password wrapped key length');
        }

        // Split into components
        $salt = Binary::safeSubstr($decoded, 0, 32);
        $iterPack = Binary::safeSubstr($decoded, 32, 4);
        $nonce = Binary::safeSubstr($decoded, 36, 16);
        $edk = Binary::safeSubstr($decoded, 52, $decodedLen - 100);
        $tag = Binary::safeSubstr($decoded, $decodedLen - 48, 48);

        $iterations = unpack('N', $iterPack)[1];
        if ($iterations < 1 || $iterations > $this->maxIterations) {
            throw new PaserkException('Invalid iteration count');
        }

        // Step 2:
        $preKey = hash_pbkdf2('sha384', $password->getString(), $salt, $iterations, 32, true);

        // Step 3:
        $Ak = hash('sha384', PBKW::DOMAIN_SEPARATION_AUTH . $preKey, true);
        /// @SPEC DETAIL:              ^ Must be prefixed with 0xFE

        // Step 4:
        $t2 = hash_hmac(
            'sha384',
            $header . $salt . $iterPack . $nonce . $edk,
            $Ak,
            true
        );

        // Step 5:
        if (!hash_equals($t2, $tag)) {
            Util::wipe($t2);
            Util::wipe($Ak);
            throw new PaserkException('Invalid password or wrapped key');
        }
        /// @SPEC DETAIL: This check must be constant-time.

        // Step 6:
        $Ek = Binary::safeSubstr(
            hash('sha384', PBKW::DOMAIN_SEPARATION_ENCRYPT . $preKey, true),
            0,
            32
        );
        /// @SPEC DETAIL: Must be prefixed with 0xFF

        // Step 7:
        $ptk = openssl_decrypt(
            $edk,
            'aes-256-ctr',
            $Ek,
            OPENSSL_RAW_DATA | OPENSSL_NO_PADDING,
            $nonce
        );

        // Step 8:
        if (hash_equals($header, static::localHeader())) {
            return new SymmetricKey($ptk, static::getProtocol());
        }
        if (hash_equals($header, static::secretHeader())) {
            return new AsymmetricSecretKey($ptk, static::getProtocol());
        }
        throw new TypeError();
    }
}
