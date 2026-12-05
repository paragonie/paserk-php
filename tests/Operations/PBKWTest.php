<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Operations;

use Exception;
use PHPUnit\Framework\TestCase;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Operations\PBKW;
use ParagonIE\Paserk\Operations\PBKW\{
    PBKWv5,
    PBKWv6
};
use ParagonIE\Paseto\ProtocolInterface;
use ParagonIE\Paseto\Keys\{
    AsymmetricSecretKey,
    SymmetricKey
};
use ParagonIE\Paseto\Protocol\{
    Version3,
    Version4,
    Version5,
    Version6
};

/**
 * Class PBKWTest
 * @package ParagonIE\Paserk\Tests\Operations
 *
 * @covers PBKW
 */
class PBKWTest extends TestCase
{
    /** @var ProtocolInterface[] */
    protected array $versions = [];

    public function setUp(): void
    {
        $this->versions = [
            new Version3(),
            new Version4(),
        ];
    }

    /**
     * @throws PaserkException
     * @throws Exception
     */
    public function testWrap()
    {
        $password = new HiddenString('correct horse battery staple');
        $testConfig = [
            'iterations' => 1000,
            'memlimit' => SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
            'opslimit' => SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            'parallelism' => 1,
        ];

        foreach ($this->versions as $v) {
            $pbkw = PBKW::forVersion($v);

            $localKey = SymmetricKey::generate($v);
            $secretKey = AsymmetricSecretKey::generate($v);

            $lw = $pbkw->localPwWrap($localKey, $password, $testConfig);
            $lu = $pbkw->localPwUnwrap($lw, $password);
            $this->assertSame($lu->encode(), $localKey->encode());

            $sw = $pbkw->secretPwWrap($secretKey, $password, $testConfig);
            $su = $pbkw->secretPwUnwrap($sw, $password);
            $this->assertSame($su->encode(), $secretKey->encode());
        }
    }

    public function testV5RejectInvalidPayload(): void
    {
        $wrapper = new PBKWv5();
        $this->expectException(PaserkException::class);
        $wrapper->unwrapWithPassword('k5.secret-pw.', '', new HiddenString('test'));
    }

    public function testV5RejectInvalidHeader(): void
    {
        $wrapper = new PBKWv5();
        $this->expectException(PaserkException::class);
        $wrapper->unwrapWithPassword('k4.local-pw.', '', new HiddenString('test'));
    }

    /**
     * @throws Exception
     */
    public function testV5RejectOtherVersion(): void
    {
        $this->expectException(PaserkException::class);
        PBKW::forVersion(new Version5())->localPwWrap(
            new SymmetricKey(str_repeat('K', 32), new Version6()),
            new HiddenString('test')
        );
    }

    public function testV6RejectInvalidPayload(): void
    {
        $wrapper = new PBKWv6();
        $this->expectException(PaserkException::class);
        $wrapper->unwrapWithPassword('k6.secret-pw.', '', new HiddenString('test'));
    }

    public function testV6RejectInvalidHeader(): void
    {
        $wrapper = new PBKWv6();
        $this->expectException(PaserkException::class);
        $wrapper->unwrapWithPassword('k4.local-pw.', '', new HiddenString('test'));
    }

    /**
     * @throws Exception
     */
    public function testV6RejectOtherVersion(): void
    {
        $wrapper = new PBKWv6();
        $this->expectException(PaserkException::class);
        PBKW::forVersion(new Version6())->localPwWrap(
            new SymmetricKey(str_repeat('K', 32), new Version5()),
            new HiddenString('test')
        );
    }
}
