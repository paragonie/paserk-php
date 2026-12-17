<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Operations;

use TypeError;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Operations\PBKW\{
    PBKWv3,
    PBKWv4,
    PBKWv5,
    PBKWv6
};
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\Paseto\Keys\{
    AsymmetricSecretKey,
    SymmetricKey
};
use ParagonIE\Paseto\Keys\Base\{
    AsymmetricSecretKey as BaseAsymmetricSecretKey,
    SymmetricKey as BaseSymmetricKey
};
use function
    str_contains,
    str_starts_with,
    strlen,
    substr;

/**
 * Class PBKW
 * @package ParagonIE\Paserk\Operations
 */
class PBKW
{
    const DOMAIN_SEPARATION_ENCRYPT = "\xff";
    const DOMAIN_SEPARATION_AUTH = "\xfe";
    public const int MAX_PAYLOAD_LENGTH = 1024;

    protected PBKWInterface $wrapper;

    /**
     * PBKW constructor.
     * @param PBKWInterface $wrapper
     */
    public function __construct(PBKWInterface $wrapper)
    {
        $this->wrapper = $wrapper;
    }

    /**
     * @param ProtocolInterface $version
     * @param array $options Resource limits for unwrapping.
     * @return self
     * @throws PaserkException
     */
    public static function forVersion(ProtocolInterface $version, array $options = []): self
    {
        switch ($version::header()) {
            case 'v3':
                return new PBKW(new PBKWv3($options));
            case 'v5':
                return new PBKW(new PBKWv5($options));
            case 'v6':
                return new PBKW(new PBKWv6($options));
            case 'v4':
                return new PBKW(new PBKWv4($options));
        }
        throw new PaserkException('Unknown version');
    }

    /**
     * @throws PaserkException
     */
    private static function extractPayload(string $paserk, string $header): string
    {
        if (strlen($paserk) > strlen($header) + self::MAX_PAYLOAD_LENGTH || !str_starts_with($paserk, $header)) {
            throw new PaserkException('Invalid wrapped key');
        }
        $payload = substr($paserk, strlen($header));
        if (str_contains($payload, '.')) {
            throw new PaserkException('Invalid wrapped key');
        }
        return $payload;
    }

    /**
     * @param SymmetricKey $key
     * @param HiddenString $password
     * @param array $options
     * @return string
     */
    public function localPwWrap(
        BaseSymmetricKey $key,
        HiddenString $password,
        array $options = []
    ): string {
        return $this->wrapper::localHeader() .
            $this->wrapper->wrapWithPassword($key, $password, $options);
    }

    /**
     * @param string $paserk
     * @param HiddenString $password
     * @return SymmetricKey
     * @throws PaserkException
     */
    public function localPwUnwrap(
        string $paserk,
        HiddenString $password
    ): BaseSymmetricKey {
        $header = $this->wrapper::localHeader();
        $payload = self::extractPayload($paserk, $header);

        $unwrapped = $this->wrapper->unwrapWithPassword(
            $header,
            $payload,
            $password
        );
        if (!($unwrapped instanceof BaseSymmetricKey)) {
            throw new TypeError();
        }
        return $unwrapped;
    }

    /**
     * @param AsymmetricSecretKey $sk
     * @param HiddenString $password
     * @param array $options
     * @return string
     */
    public function secretPwWrap(
        BaseAsymmetricSecretKey $sk,
        HiddenString $password,
        array $options
    ): string {
        return $this->wrapper::secretHeader() .
            $this->wrapper->wrapWithPassword($sk, $password, $options);
    }

    /**
     * @param string $paserk
     * @param HiddenString $password
     * @return AsymmetricSecretKey
     * @throws PaserkException
     */
    public function secretPwUnwrap(
        string $paserk,
        HiddenString $password
    ): BaseAsymmetricSecretKey {
        $header = $this->wrapper::secretHeader();
        $payload = self::extractPayload($paserk, $header);

        $unwrapped = $this->wrapper->unwrapWithPassword(
            $header,
            $payload,
            $password
        );
        if (!($unwrapped instanceof BaseAsymmetricSecretKey)) {
            throw new TypeError();
        }
        return $unwrapped;
    }
}
