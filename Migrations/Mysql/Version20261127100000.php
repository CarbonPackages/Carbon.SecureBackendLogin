<?php

declare(strict_types=1);

namespace Neos\Flow\Persistence\Doctrine\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * The second factor of each backend account, and the two-factor policy chosen in the backend.
 *
 * The platform check names MySQLPlatform, which both MySQL and MariaDB extend in DBAL 3 and
 * which is the same class as DBAL 2's MySqlPlatform: PHP compares class names without regard
 * to case.
 */
final class Version20261127100000 extends AbstractMigration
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
                \Doctrine\DBAL\Platforms\MySQLPlatform
            ),
            'Migration can only be executed safely on MySQL or MariaDB.',
        );

        $this->addSql(
            'CREATE TABLE carbon_securebackendlogin_secondfactor (persistence_object_identifier VARCHAR(40) NOT NULL, account VARCHAR(40) NOT NULL, totpsecret LONGTEXT DEFAULT NULL, lasttotpstep INT DEFAULT NULL, passkeys LONGTEXT NOT NULL, setuprequired TINYINT(1) NOT NULL, UNIQUE INDEX UNIQ_6BB7F07E7D3656A4 (account), PRIMARY KEY(persistence_object_identifier)) DEFAULT CHARACTER SET utf8mb4 COLLATE `utf8mb4_unicode_ci` ENGINE = InnoDB',
        );
        $this->addSql(
            'CREATE TABLE carbon_securebackendlogin_policy (persistence_object_identifier VARCHAR(40) NOT NULL, policy VARCHAR(16) NOT NULL, PRIMARY KEY(persistence_object_identifier)) DEFAULT CHARACTER SET utf8mb4 COLLATE `utf8mb4_unicode_ci` ENGINE = InnoDB',
        );
        $this->addSql(
            'ALTER TABLE carbon_securebackendlogin_secondfactor ADD CONSTRAINT FK_6BB7F07E7D3656A4 FOREIGN KEY (account) REFERENCES neos_flow_security_account (persistence_object_identifier) ON DELETE CASCADE',
        );
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !(
                $this->connection->getDatabasePlatform() instanceof
                \Doctrine\DBAL\Platforms\MySQLPlatform
            ),
            'Migration can only be executed safely on MySQL or MariaDB.',
        );

        $this->addSql('DROP TABLE carbon_securebackendlogin_secondfactor');
        $this->addSql('DROP TABLE carbon_securebackendlogin_policy');
    }
}
