<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Operations\PKE;

use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\PQCrypto\MLKem1024;
use ParagonIE\PQCrypto\Exception\MLKemInternalException;
use ParagonIE\PQCrypto\MLKem1024\{
    DecapsulationKey,
    EncapsulationKey
};
use ParagonIE\Paserk\{
    PaserkException,
    Util
};
use ParagonIE\Paserk\Operations\PKEInterface;
use ParagonIE\Paserk\Operations\Key\{
    SealingPublicKey,
    SealingSecretKey
};
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\Paseto\Exception\PasetoException;
use ParagonIE\Paseto\Keys\SymmetricKey;
use ParagonIE\Paseto\Keys\Base\SymmetricKey as BaseSymmetricKey;
use ParagonIE\Paseto\Protocol\Version5;
use Random\RandomException;
use function
    hash,
    hash_equals,
    hash_hmac,
    openssl_decrypt,
    openssl_encrypt,
    strlen,
    substr;

/**
 * Class PKEv5
 * @package ParagonIE\Paserk\Operations\PKE
 */
class PKEv5 implements PKEInterface
{
    use PKETrait;

    /**
     * @return string
     */
    public static function header(): string
    {
        return 'k5.seal.';
    }

    /**
     * @return ProtocolInterface
     */
    public static function getProtocol(): ProtocolInterface
    {
        return new Version5();
    }

    /**
     * @param SymmetricKey $ptk
     * @param SealingPublicKey $pk
     * @return string
     *
     * @throws MLKemInternalException
     * @throws PaserkException
     * @throws RandomException
     */
    public function seal(BaseSymmetricKey $ptk, SealingPublicKey $pk): string
    {
        $this->assertKeyVersion($ptk);
        $this->assertKeyVersion($pk);
        if (strlen($ptk->raw()) !== 32) {
            throw new PaserkException('Invalid plaintext key length');
        }
        $kem = MLKem1024::encapsulate(new EncapsulationKey($pk->raw()));
        $xk = $kem['sharedKey'];
        try {
            $context = static::header() . $xk . $kem['ciphertext'] . $pk->raw();
            $x = hash('sha384', "\x01" . $context, true);
            $Ak = hash('sha384', "\x02" . $context, true);
            $edk = openssl_encrypt(
                $ptk->raw(),
                'aes-256-ctr',
                substr($x, 0, 32),
                OPENSSL_RAW_DATA,
                substr($x, 32)
            );
            if ($edk === false) {
                throw new PaserkException('Encryption failed');
            }
            $tag = hash_hmac(
                'sha384',
                static::header() . $kem['ciphertext'] . $edk,
                $Ak,
                true
            );
            return Base64UrlSafe::encodeUnpadded($tag . $kem['ciphertext'] . $edk);
        } finally {
            Util::wipe($xk);
            if (isset($context)) {
                Util::wipe($context);
            }
            if (isset($x)) {
                Util::wipe($x);
            }
            if (isset($Ak)) {
                Util::wipe($Ak);
            }
        }
    }

    /**
     * @param string $header
     * @param string $encoded
     * @param SealingSecretKey $sk
     * @return SymmetricKey
     *
     * @throws PaserkException
     * @throws PasetoException
     */
    public function unseal(string $header, string $encoded, SealingSecretKey $sk): BaseSymmetricKey
    {
        $this->assertKeyVersion($sk);
        if (!hash_equals(static::header(), $header)) {
            throw new PaserkException('Invalid sealing header');
        }
        $payload = Base64UrlSafe::decodeNoPadding($encoded);
        if (strlen($payload) !== 1648) {
            throw new PaserkException('Invalid sealed key length');
        }
        $tag = substr($payload, 0, 48);
        $xc = substr($payload, 48, 1568);
        $edk = substr($payload, 1616);
        $xk = MLKem1024::decapsulate(new DecapsulationKey($sk->raw()), $xc);
        try {
            $context = $header . $xk . $xc . $sk->getPublicKey()->raw();
            $Ak = hash('sha384', "\x02" . $context, true);
            $expected = hash_hmac(
                'sha384',
                $header . $xc . $edk,
                $Ak,
                true
            );
            if (!hash_equals($expected, $tag)) {
                throw new PaserkException('Invalid authentication tag');
            }
            $x = hash('sha384', "\x01" . $context, true);
            $ptk = openssl_decrypt(
                $edk,
                'aes-256-ctr',
                substr($x, 0, 32),
                OPENSSL_RAW_DATA,
                substr($x, 32)
            );
            if ($ptk === false) {
                throw new PaserkException('Decryption failed');
            }
            return new SymmetricKey($ptk, static::getProtocol());
        } finally {
            Util::wipe($xk);
            if (isset($context)) {
                Util::wipe($context);
            }
            if (isset($x)) {
                Util::wipe($x);
            }
            if (isset($Ak)) {
                Util::wipe($Ak);
            }
        }
    }
}
