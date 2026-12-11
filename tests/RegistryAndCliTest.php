<?php

declare(strict_types=1);

/**
 * This file is part of the MultiFlexi package
 *
 * https://github.com/VitexSoftware/rb-webhook-acceptor
 *
 * (c) Vítězslav Dvořák <http://vitexsoftware.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace VitexSoftware\Raiffeisenbank\Acceptor\Test;

use VitexSoftware\Raiffeisenbank\Acceptor\Cli;
use VitexSoftware\Raiffeisenbank\Acceptor\Crypto;
use VitexSoftware\Raiffeisenbank\Acceptor\HookReceiver;

final class RegistryAndCliTest extends DatabaseTestCase
{
    public function testCertificateShowsPortalValuesAndIsStoredEncrypted(): void
    {
        $certificate = self::testCertificate();

        $this->assertSame('1A2B3C4D', $certificate->serialHex);
        $this->assertSame((string) 0x1A2B3C4D, $certificate->serialDec);
        $this->assertStringContainsString('CN=RB Webhook Test', $certificate->subject);
        $this->assertStringStartsWith('-----BEGIN CERTIFICATE-----', $certificate->publicPem);
        $this->assertStringNotContainsString('PRIVATE KEY', $certificate->publicPem);

        $this->registry->addApp('main', 'client-id-1');
        $row = $this->registry->addCertificate('main', $certificate);
        $stored = $this->pdo->query('SELECT p12, pass FROM rb_certificate')->fetch();

        $this->assertStringNotContainsString('secret', (string) $stored['pass']);
        $this->assertNotSame(base64_encode($certificate->p12), $stored['p12']);
        $this->assertSame($certificate->fingerprint, $this->registry->openCertificate($this->registry->certificateById((int) $row['id']))->fingerprint);
    }

    public function testWrongCertificatePasswordIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        \VitexSoftware\Raiffeisenbank\Acceptor\Certificate::fromFile(__DIR__.'/fixtures/test.p12', 'wrong');
    }

    public function testCryptoRejectsBadKeyAndForeignCiphertext(): void
    {
        $this->expectException(\RuntimeException::class);
        (new Crypto(Crypto::generateKey()))->decrypt((new Crypto(Crypto::generateKey()))->encrypt('x'));
    }

    public function testTemporaryCertificateFileIsPrivateAndRemoved(): void
    {
        $seen = self::testCertificate()->withTemporaryFile(static function (string $path): array {
            return [$path, fileperms($path) & 0o777, file_get_contents($path)];
        });

        $this->assertSame(0o600, $seen[1]);
        $this->assertSame(self::testCertificate()->p12, $seen[2]);
        $this->assertFileDoesNotExist($seen[0]);
    }

    public function testRotatedTokenReplacesTheOldOne(): void
    {
        $old = $this->registry->addApp('main', 'client-id-1');
        $new = $this->registry->rotateToken('main');

        $this->assertNull($this->registry->appByToken($old));
        $this->assertSame('main', $this->registry->appByToken($new)['name']);
    }

    public function testCliWorkflowFromAppToSyncedAccount(): void
    {
        $source = new FakeTransactionSource([], [['accountNumber' => '1234567890', 'currency' => 'CZK'], ['accountNumber' => '1234567890', 'currency' => 'EUR']]);
        $pemFile = sys_get_temp_dir().'/rbwa-test-'.uniqid().'.pem';

        [$code, $output] = $this->cli($source, ['app:add', 'main', 'client-id-1']);
        $this->assertSame(0, $code);
        $token = trim(explode("\n", trim($output))[2]);
        $this->assertSame('main', $this->registry->appByToken($token)['name']);

        // a webhook for an account nobody synced yet waits
        (new HookReceiver($this->pdo, $this->registry))->handle('POST', $token, '{"accountNumber":"1234567890","currencyId":"EUR"}');

        [$code, $output] = $this->cli($source, ['cert:add', 'main', __DIR__.'/fixtures/test.p12', $pemFile]);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('Certificate Serial Number: 1A2B3C4D', $output);
        $this->assertStringStartsWith('-----BEGIN CERTIFICATE-----', (string) file_get_contents($pemFile));
        unlink($pemFile);

        [$code, $output] = $this->cli($source, ['account:sync', 'main']);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('rb://1234567890/EUR', $output);
        $this->assertStringContainsString('1 waiting notifications resolved', $output);
        $this->assertSame(1, $this->rows('rb_notification', "state = 'pending' AND account_id IS NOT NULL"));
        $this->assertSame(2, $this->rows('rb_account'));

        [$code, $output] = $this->cli($source, ['account:list']);
        $this->assertStringContainsString('rb://1234567890/CZK', $output);

        [$code, $output] = $this->cli($source, ['cert:list']);
        $this->assertStringNotContainsString('secret', $output);
    }

    public function testSyncResolvesOnlyNotificationsOfTheCertificatesApp(): void
    {
        $source = new FakeTransactionSource([], [['accountNumber' => '1234567890', 'currency' => 'CZK']]);
        $this->registry->addApp('main', 'client-id-1');
        $this->registry->addCertificate('main', self::testCertificate());
        $foreignToken = $this->registry->addApp('foreign', 'client-id-2');
        (new HookReceiver($this->pdo, $this->registry))->handle('POST', $foreignToken, '{"accountNumber":"1234567890","currencyId":"CZK"}');

        [$code] = $this->cli($source, ['account:sync', 'main']);

        $this->assertSame(0, $code);
        $this->assertSame(1, $this->rows('rb_notification', "state = 'unknown_account' AND account_id IS NULL"));
    }

    public function testWebhookSecretsAreEncryptedAndManagedByCli(): void
    {
        $this->registry->addApp('main', 'client-id-1');
        $source = new FakeTransactionSource();

        [$code, $output] = $this->cli($source, ['secret:add', 'consumer-1', 'main', 'topsecret', '2026-12-31']);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('consumer-1', $output);
        $this->assertStringNotContainsString('topsecret', $output);

        $stored = (string) $this->pdo->query('SELECT secret FROM rb_webhook_secret')->fetchColumn();
        $this->assertStringNotContainsString('topsecret', $stored);
        $this->assertSame('topsecret', $this->registry->webhookSecretsForConsumer('consumer-1')[0]['secret']);

        [$code, $output] = $this->cli($source, ['secret:list']);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('consumer-1', $output);
        $this->assertStringNotContainsString('topsecret', $output);

        [$code] = $this->cli($source, ['secret:remove', '1']);
        $this->assertSame(0, $code);
        $this->assertSame(0, $this->rows('rb_webhook_secret'));
    }

    public function testExpiredSecretIsListedButNotUsed(): void
    {
        $this->registry->addApp('main', 'client-id-1');
        $this->registry->addWebhookSecret('consumer-1', 'main', 'topsecret', '2020-01-01 00:00:00');

        [$code, $output] = $this->cli(new FakeTransactionSource(), ['secret:list']);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('EXPIRED', $output);
        $this->assertSame([], $this->registry->webhookSecretsForConsumer('consumer-1'));
    }

    public function testCliUsageErrors(): void
    {
        [$code] = $this->cli(new FakeTransactionSource(), ['app:add', 'only-name']);
        $this->assertSame(2, $code);

        [$code, $output] = $this->cli(new FakeTransactionSource(), ['help']);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('account:sync', $output);
    }

    /**
     * @param list<string> $argv
     *
     * @return array{0: int, 1: string}
     */
    private function cli(FakeTransactionSource $source, array $argv): array
    {
        $out = fopen('php://memory', 'w+b');
        $stderr = static fn (): string => 'secret';
        $code = (new Cli($this->pdo, $this->registry, $source, $out, $stderr))->run($argv);
        rewind($out);

        return [$code, (string) stream_get_contents($out)];
    }
}
