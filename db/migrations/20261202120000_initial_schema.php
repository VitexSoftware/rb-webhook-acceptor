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
 * Schema of the RB webhook acceptor.
 *
 * `changesapi` and `changes_cache` keep the layout of abraflexi-webhook-acceptor, so that
 * multiflexi-eventor reads this database as an ordinary event source. The only difference
 * is `operation`, a plain string here (the AbraFlexi acceptor uses an enum on MySQL/PgSQL).
 */
final class InitialSchema extends AbstractMigration
{
    public function change(): void
    {
        $this->table('changesapi')
            ->addColumn('serverurl', 'string', ['limit' => 128, 'comment' => 'rb://<accountNumber>/<currency>'])
            ->addColumn('changeid', 'integer', ['null' => true, 'signed' => false])
            ->addIndex(['serverurl'], ['unique' => true])
            ->create();

        $this->table('changes_cache', ['id' => false, 'primary_key' => ['inversion']])
            ->addColumn('inversion', 'integer', ['signed' => false, 'comment' => 'Monotonic: id of rb_seen_transaction'])
            ->addColumn('recordid', 'integer', ['signed' => false, 'default' => 0])
            ->addColumn('evidence', 'string', ['limit' => 60])
            ->addColumn('operation', 'string', ['limit' => 30])
            ->addColumn('externalids', 'string', ['limit' => 300])
            ->addColumn('created', 'timestamp', ['default' => 'CURRENT_TIMESTAMP'])
            ->addColumn('source', 'integer', ['signed' => false, 'comment' => 'changesapi.id'])
            ->addColumn('target', 'string', ['limit' => 30])
            ->addColumn('document_uri', 'string', ['limit' => 500, 'null' => true, 'default' => null])
            ->addColumn('context', 'text', ['null' => true, 'default' => null, 'comment' => 'JSON merged into env_mapping selectors by the eventor'])
            ->addColumn('items', 'text', ['null' => true, 'default' => null])
            ->addIndex(['document_uri'], ['name' => 'idx_changes_cache_document_uri'])
            ->create();

        $this->table('rb_app')
            ->addColumn('name', 'string', ['limit' => 64])
            ->addColumn('xibmclientid', 'string', ['limit' => 64])
            ->addColumn('token_hash', 'string', ['limit' => 64, 'comment' => 'sha256 of the Security token'])
            ->addColumn('enabled', 'boolean', ['default' => true])
            ->addColumn('created', 'timestamp', ['default' => 'CURRENT_TIMESTAMP'])
            ->addIndex(['name'], ['unique' => true])
            ->create();

        $this->table('rb_certificate')
            ->addColumn('app_id', 'integer', ['signed' => false])
            ->addColumn('fingerprint', 'string', ['limit' => 40, 'comment' => 'SHA1 of the certificate'])
            ->addColumn('serial_hex', 'string', ['limit' => 64])
            ->addColumn('serial_dec', 'string', ['limit' => 64])
            ->addColumn('subject', 'string', ['limit' => 255])
            ->addColumn('not_after', 'datetime', ['null' => true])
            ->addColumn('p12', 'text', ['comment' => 'Encrypted PKCS#12 (sodium secretbox, base64)'])
            ->addColumn('pass', 'text', ['comment' => 'Encrypted PKCS#12 password'])
            ->addColumn('last_error', 'text', ['null' => true])
            ->addColumn('last_error_at', 'datetime', ['null' => true])
            ->addColumn('created', 'timestamp', ['default' => 'CURRENT_TIMESTAMP'])
            ->addIndex(['fingerprint'], ['unique' => true])
            ->addForeignKey('app_id', 'rb_app', 'id', ['delete' => 'CASCADE'])
            ->create();

        $this->table('rb_account')
            ->addColumn('certificate_id', 'integer', ['signed' => false])
            ->addColumn('account_number', 'string', ['limit' => 34])
            ->addColumn('currency', 'string', ['limit' => 3])
            ->addColumn('changesapi_id', 'integer', ['signed' => false])
            ->addColumn('last_fetched_at', 'datetime', ['null' => true])
            ->addIndex(['account_number', 'currency'], ['unique' => true])
            ->addForeignKey('certificate_id', 'rb_certificate', 'id', ['delete' => 'CASCADE'])
            ->create();

        $this->table('rb_notification')
            ->addColumn('app_id', 'integer', ['signed' => false])
            ->addColumn('account_id', 'integer', ['signed' => false, 'null' => true])
            ->addColumn('account_number', 'string', ['limit' => 34])
            ->addColumn('currency', 'string', ['limit' => 3])
            ->addColumn('received_at', 'datetime')
            ->addColumn('state', 'string', ['limit' => 20, 'comment' => 'pending|done|unknown_account'])
            ->addColumn('attempts', 'integer', ['signed' => false, 'default' => 0])
            ->addColumn('last_error', 'text', ['null' => true])
            ->addColumn('processed_at', 'datetime', ['null' => true])
            ->addIndex(['state'])
            ->create();

        $this->table('rb_seen_transaction')
            ->addColumn('account_id', 'integer', ['signed' => false])
            ->addColumn('entry_reference', 'string', ['limit' => 64])
            ->addColumn('created', 'timestamp', ['default' => 'CURRENT_TIMESTAMP'])
            ->addIndex(['account_id', 'entry_reference'], ['unique' => true])
            ->create();
    }
}
