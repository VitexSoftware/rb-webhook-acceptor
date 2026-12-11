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

use PHPUnit\Framework\TestCase;
use VitexSoftware\Raiffeisenbank\Acceptor\Signature;

final class SignatureTest extends TestCase
{
    public function testCanonicalizationSortsKeysAndKeepsUtf8AndSlashes(): void
    {
        $this->assertSame(
            '{"a":{"c":"ž/","d":2},"b":1}',
            Signature::canonicalize('{"b":1,"a":{"d":2,"c":"ž/"}}'),
        );
    }

    public function testCanonicalizationKeepsDecimalAndEmptyObject(): void
    {
        $this->assertSame('{"amount":1.0,"empty":{},"list":[2,1]}', Signature::canonicalize('{"list":[2,1],"empty":{},"amount":1.0}'));
    }

    public function testSha256AndSha512SignaturesMatch(): void
    {
        $payload = Signature::canonicalize('{"a":1}');

        foreach (['sha256', 'sha512'] as $algorithm) {
            $signature = $algorithm.'='.hash_hmac($algorithm, $payload, 'secret');

            $this->assertSame('secret', Signature::verify($payload, $signature, ['other', 'secret']), $algorithm);
        }
    }

    public function testInvalidSignaturesAreRejected(): void
    {
        $payload = Signature::canonicalize('{"a":1}');
        $valid = 'sha256='.hash_hmac('sha256', $payload, 'secret');

        $this->assertNull(Signature::verify($payload, $valid, ['other']));
        $this->assertNull(Signature::verify($payload.' ', $valid, ['secret']));
        $this->assertNull(Signature::verify($payload, 'md5='.md5($payload), ['secret']));
        $this->assertNull(Signature::verify($payload, 'sha256=xyz', ['secret']));
        $this->assertNull(Signature::verify($payload, '', ['secret']));
    }

    public function testTimestampMustBeFreshAndMillisecondPrecision(): void
    {
        $now = 1_800_000_000_000;

        $this->assertTrue(Signature::fresh((string) $now, $now));
        $this->assertTrue(Signature::fresh((string) ($now - Signature::MAX_AGE_SECONDS * 1000), $now));
        $this->assertFalse(Signature::fresh((string) ($now - Signature::MAX_AGE_SECONDS * 1000 - 1), $now));
        $this->assertFalse(Signature::fresh('123', $now));
        $this->assertFalse(Signature::fresh(null, $now));
    }
}
