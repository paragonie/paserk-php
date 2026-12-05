<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Operations\PKE;

use SodiumException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\PQCrypto\XWing;
use ParagonIE\PQCrypto\Exception\{
    MLKemInternalException,
    PQCryptoCompatException
};
use ParagonIE\PQCrypto\XWing\{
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
use ParagonIE\Paseto\Protocol\Version6;
use Random\RandomException;
use function
    hash_equals,
    sodium_crypto_generichash,
    sodium_crypto_stream_xchacha20_xor,
    strlen,
    substr;

/**
 * Class PKEv6
 * @package ParagonIE\Paserk\Operations\PKE
 */
class PKEv6 implements PKEInterface
{
    use PKETrait;

    /**
     * @return string
     */
    public static function header(): string
    {
        return 'k6.seal.';
    }

    /**
     * @return ProtocolInterface
     */
    public static function getProtocol(): ProtocolInterface
    {
        return new Version6();
    }

    /**
     * @param SymmetricKey $ptk
     * @param SealingPublicKey $pk
     * @return string
     *
     * @throws MLKemInternalException
     * @throws PQCryptoCompatException
     * @throws PaserkException
     * @throws RandomException
     * @throws SodiumException
     */
    public function seal(BaseSymmetricKey $ptk, SealingPublicKey $pk): string
    {
        $this->assertKeyVersion($ptk);
        $this->assertKeyVersion($pk);
        if (strlen($ptk->raw()) !== 32) {
            throw new PaserkException('Invalid plaintext key length');
        }
        $kem = XWing::encapsulate(new EncapsulationKey($pk->raw()));
        $xk = $kem['sharedKey'];
        try {
            $context = static::header() . $xk . $kem['ciphertext'] . $pk->raw();
            $Ek = sodium_crypto_generichash("\x03" . $context);
            $Ak = sodium_crypto_generichash("\x04" . $context);
            $nonce = sodium_crypto_generichash("\xff" . $kem['ciphertext'] . $pk->raw(), '', 24);
            $edk = sodium_crypto_stream_xchacha20_xor($ptk->raw(), $nonce, $Ek);
            $tag = sodium_crypto_generichash(static::header() . $kem['ciphertext'] . $edk, $Ak);
            return Base64UrlSafe::encodeUnpadded($tag . $kem['ciphertext'] . $edk);
        } finally {
            Util::wipe($xk);
            if (isset($context)) {
                Util::wipe($context);
            }
            if (isset($Ek)) {
                Util::wipe($Ek);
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
        if (strlen($payload) !== 1184) {
            throw new PaserkException('Invalid sealed key length');
        }
        $tag = substr($payload, 0, 32);
        $xc = substr($payload, 32, 1120);
        $edk = substr($payload, 1152);
        $xk = XWing::decapsulate(new DecapsulationKey($sk->raw()), $xc);
        try {
            $pk = $sk->getPublicKey()->raw();
            $context = $header . $xk . $xc . $pk;
            $Ak = sodium_crypto_generichash("\x04" . $context);
            if (!hash_equals(sodium_crypto_generichash($header . $xc . $edk, $Ak), $tag)) {
                throw new PaserkException('Invalid authentication tag');
            }
            $Ek = sodium_crypto_generichash("\x03" . $context);
            $nonce = sodium_crypto_generichash("\xff" . $xc . $pk, '', 24);
            $ptk = sodium_crypto_stream_xchacha20_xor($edk, $nonce, $Ek);
            return new SymmetricKey($ptk, static::getProtocol());
        } finally {
            Util::wipe($xk);
            if (isset($context)) {
                Util::wipe($context);
            }
            if (isset($Ek)) {
                Util::wipe($Ek);
            }
            if (isset($Ak)) {
                Util::wipe($Ak);
            }
        }
    }
}
