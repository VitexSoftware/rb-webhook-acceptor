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

use Phinx\Migration\AbstractMigration;

/**
 * Webhook 2.0: HMAC secrets and the rich ACCOUNT_MOVEMENT notifications.
 *
 * `rb_webhook_secret` keeps the shared secrets the bank signs with (encrypted, because
 * HMAC needs the plaintext). Several secrets per consumer may be valid at once: the
 * bank rotates them every four months and delivers each event once per active secret.
 */
final class Webhook2 extends AbstractMigration
{
    public function change(): void
    {
        $this->table('rb_webhook_secret')
            ->addColumn('consumer_id', 'string', ['limit' => 64, 'comment' => 'X-Webhook-Consumer-Id'])
            ->addColumn('app_id', 'integer', ['signed' => false])
            ->addColumn('secret', 'text', ['comment' => 'Encrypted HMAC secret (sodium secretbox, base64)'])
            ->addColumn('expires_at', 'datetime', ['null' => true])
            ->addColumn('created', 'timestamp', ['default' => 'CURRENT_TIMESTAMP'])
            ->addIndex(['consumer_id'])
            ->addForeignKey('app_id', 'rb_app', 'id', ['delete' => 'CASCADE'])
            ->create();

        $this->table('rb_notification')
            ->addColumn('event_id', 'string', ['limit' => 64, 'null' => true, 'comment' => 'meta.eventId, stable across retries'])
            ->addColumn('attempt_id', 'string', ['limit' => 64, 'null' => true, 'comment' => 'meta.attemptId, new for every retry'])
            ->addColumn('movement_id', 'string', ['limit' => 64, 'null' => true, 'comment' => 'payload.movementId = entryReference'])
            ->addColumn('payload', 'text', ['null' => true, 'comment' => 'Raw Webhook 2.0 body'])
            ->addColumn('source', 'string', ['limit' => 10, 'null' => true, 'default' => 'v1'])
            ->addIndex(['event_id'], ['unique' => true])
            ->update();
    }
}
