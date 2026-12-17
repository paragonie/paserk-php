<?php
declare(strict_types=1);
namespace ParagonIE\Paserk\Tests\Operations;

use Exception;
use PHPUnit\Framework\TestCase;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\Types\{LocalPW, SecretPW};
use ParagonIE\Paserk\PaserkException;
use ParagonIE\Paserk\Operations\PBKW;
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

    public function testUnwrapLimits(): void
    {
        $password = new HiddenString('test');
        $options = ['iterations' => 2, 'opslimit' => 2, 'memlimit' => 16384];
        $limits = ['max_iterations' => 2, 'max_opslimit' => 2, 'max_memlimit' => 16384];

        foreach ([new Version3(), new Version4(), new Version5(), new Version6()] as $version) {
            $parameters = $version instanceof Version3 || $version instanceof Version5
                ? ['max_iterations']
                : ['max_opslimit', 'max_memlimit'];
            foreach ([LocalPW::class, SecretPW::class] as $type) {
                $key = $type === LocalPW::class
                    ? SymmetricKey::generate($version)
                    : AsymmetricSecretKey::generate($version);
                $wrapper = new $type($password, $options + $limits, $version);
                $wrapped = $wrapper->encode($key);
                $this->assertSame($key->encode(), $wrapper->decode($wrapped)->encode());

                foreach ($parameters as $parameter) {
                    $lower = [$parameter => $limits[$parameter] - 1];
                    $restricted = new $type($password, $lower, $version);
                    try {
                        $restricted->decode($wrapped);
                        $this->fail("Accepted key exceeding $parameter");
                    } catch (PaserkException $ex) {
                        $this->assertSame(
                            $parameter === 'max_iterations' ? 'Invalid iteration count' : 'Invalid Argon2id parameters',
                            $ex->getMessage()
                        );
                    }
                }
            }
        }
    }

    public function testDefaultIterationLimit(): void
    {
        foreach ([new PBKWv3(), new PBKWv5()] as $wrapper) {
            foreach ([0, 100_001] as $iterations) {
                $payload = str_repeat("\0", 32) . pack('N', $iterations) . str_repeat("\0", 96);
                $this->assertRejectedPayload($wrapper, $payload, 'Invalid iteration count');
            }
        }
    }

    public function testDefaultArgonLimits(): void
    {
        foreach ([new PBKWv4(), new PBKWv6()] as $wrapper) {
            foreach ([
                [0, 8192],
                [1, 8191],
                [1, -1], // Unsigned memory field with the high bit set.
                [SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE + 1, 8192],
                [1, SODIUM_CRYPTO_PWHASH_MEMLIMIT_MODERATE + 1],
            ] as [$ops, $mem]) {
                $payload = str_repeat("\0", 16) . pack('JNN', $mem, $ops, 1) . str_repeat("\0", 88);
                $this->assertRejectedPayload($wrapper, $payload, 'Invalid Argon2id parameters');
            }
        }
    }

    public function testInvalidPayloadLengths(): void
    {
        foreach ([new PBKWv3(), new PBKWv4(), new PBKWv5(), new PBKWv6()] as $wrapper) {
            foreach (['', str_repeat("\0", 1024)] as $payload) {
                $this->assertRejectedPayload($wrapper, $payload, 'Invalid password wrapped key length');
            }
        }
    }

    private function assertRejectedPayload(PBKWv3|PBKWv4 $wrapper, string $payload, string $message): void
    {
        try {
            $wrapper->unwrapWithPassword(
                $wrapper::localHeader(),
                Base64UrlSafe::encodeUnpadded($payload),
                new HiddenString('test')
            );
            $this->fail('Accepted invalid payload');
        } catch (PaserkException $ex) {
            $this->assertSame($message, $ex->getMessage());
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
