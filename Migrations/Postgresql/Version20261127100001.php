<?php

declare(strict_types=1);

namespace Neos\Flow\Persistence\Doctrine\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * The second factor of each backend account, and the two-factor policy chosen in the backend.
 */
final class Version20261127100001 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Carbon.SecureBackendLogin: second factors and the two-factor policy';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !(
                $this->connection->getDatabasePlatform() instanceof
                \Doctrine\DBAL\Platforms\PostgreSQLPlatform
            ),
            'Migration can only be executed safely on PostgreSQL.',
        );

        $this->addSql(
            'CREATE TABLE carbon_securebackendlogin_secondfactor (persistence_object_identifier VARCHAR(40) NOT NULL, account VARCHAR(40) NOT NULL, totpsecret TEXT DEFAULT NULL, lasttotpstep INT DEFAULT NULL, passkeys TEXT NOT NULL, setuprequired BOOLEAN NOT NULL, PRIMARY KEY(persistence_object_identifier))',
        );
        $this->addSql(
            'CREATE UNIQUE INDEX UNIQ_6BB7F07E7D3656A4 ON carbon_securebackendlogin_secondfactor (account)',
        );
        $this->addSql(
            'CREATE TABLE carbon_securebackendlogin_policy (persistence_object_identifier VARCHAR(40) NOT NULL, policy VARCHAR(16) NOT NULL, PRIMARY KEY(persistence_object_identifier))',
        );
        $this->addSql(
            'ALTER TABLE carbon_securebackendlogin_secondfactor ADD CONSTRAINT FK_6BB7F07E7D3656A4 FOREIGN KEY (account) REFERENCES neos_flow_security_account (persistence_object_identifier) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE',
        );
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !(
                $this->connection->getDatabasePlatform() instanceof
                \Doctrine\DBAL\Platforms\PostgreSQLPlatform
            ),
            'Migration can only be executed safely on PostgreSQL.',
        );

        $this->addSql('DROP TABLE carbon_securebackendlogin_secondfactor');
        $this->addSql('DROP TABLE carbon_securebackendlogin_policy');
    }
}
