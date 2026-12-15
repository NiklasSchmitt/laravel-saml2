<?php

namespace NiklasSchmitt\Saml2\Tests\Feature\Commands;

use NiklasSchmitt\Saml2\Tests\TestCase;

class UpdateTenantTest extends TestCase
{
    public function test_it_updates_only_the_given_values(): void
    {
        $tenant = $this->createTenant(['key' => 'old', 'name_id_format' => 'emailAddress']);

        $this->artisan('saml2:update-tenant', [
            'id' => $tenant->id,
            '--key' => 'new',
            '--entityId' => 'https://new.example.org/idp',
            '--loginUrl' => 'https://new.example.org/sso',
            '--logoutUrl' => 'https://new.example.org/slo',
            '--x509cert' => 'NewCertificate',
            '--relayStateUrl' => 'https://app.example.org/start',
            '--metadata' => 'a:1',
        ])
            ->expectsOutputToContain('The tenant #' . $tenant->id . ' (' . $tenant->uuid . ') was successfully updated.')
            ->expectsOutputToContain('Credentials for the tenant')
            ->expectsOutputToContain('Sign on URL: http://localhost/saml2/' . $tenant->uuid . '/login')
            ->assertExitCode(0);

        $tenant->refresh();
        $this->assertSame('new', $tenant->key);
        $this->assertSame('https://new.example.org/idp', $tenant->idp_entity_id);
        $this->assertSame('https://new.example.org/sso', $tenant->idp_login_url);
        $this->assertSame('https://new.example.org/slo', $tenant->idp_logout_url);
        $this->assertSame('NewCertificate', $tenant->idp_x509_cert);
        $this->assertSame('https://app.example.org/start', $tenant->relay_state_url);
        $this->assertSame(['a' => '1'], $tenant->metadata);
        $this->assertSame('emailAddress', $tenant->name_id_format, 'untouched: no --nameIdFormat given');
    }

    public function test_the_name_id_format_stays_when_it_is_not_given(): void
    {
        // regression: it used to be reset to the default on every update
        $tenant = $this->createTenant(['name_id_format' => 'transient']);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--key' => 'k'])->assertExitCode(0);

        $this->assertSame('transient', $tenant->refresh()->name_id_format);
    }

    public function test_it_changes_the_name_id_format(): void
    {
        $tenant = $this->createTenant();

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--nameIdFormat' => 'unspecified'])->assertExitCode(0);

        $this->assertSame('unspecified', $tenant->refresh()->name_id_format);
    }

    public function test_it_refuses_an_unsupported_name_id_format_and_changes_nothing(): void
    {
        $tenant = $this->createTenant(['key' => 'old']);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--nameIdFormat' => 'bogus', '--key' => 'new'])
            ->expectsOutputToContain('Name ID format is invalid. Supported values: persistent, transient, emailAddress, unspecified, X509SubjectName, WindowsDomainQualifiedName, kerberos, entity');

        $tenant->refresh();
        $this->assertSame('persistent', $tenant->name_id_format);
        $this->assertSame('old', $tenant->key);
    }

    public function test_it_reports_an_unknown_tenant(): void
    {
        $this->artisan('saml2:update-tenant', ['id' => 999, '--key' => 'x'])
            ->expectsOutputToContain('Cannot find a tenant #999');
    }

    public function test_it_updates_a_deleted_tenant_too(): void
    {
        $tenant = $this->createTenant();
        $tenant->delete();

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--key' => 'again'])->assertExitCode(0);

        $this->assertSame('again', $tenant->refresh()->key);
        $this->assertTrue($tenant->trashed(), 'still deleted');
    }

    // --- removing values

    public function test_the_clear_options_remove_the_values(): void
    {
        $tenant = $this->createTenant([
            'key' => 'university',
            'relay_state_url' => 'https://app.example.org/start',
            'metadata' => ['a' => '1'],
            'idp_x509_cert_next' => 'NextCertificate',
        ]);

        $this->artisan('saml2:update-tenant', [
            'id' => $tenant->id,
            '--clear-key' => true,
            '--clear-relayStateUrl' => true,
            '--clear-metadata' => true,
            '--clear-x509certNext' => true,
        ])->expectsOutputToContain('was successfully updated')->assertExitCode(0);

        $tenant->refresh();
        $this->assertNull($tenant->key);
        $this->assertNull($tenant->relay_state_url);
        $this->assertSame([], $tenant->metadata);
        $this->assertNull($tenant->idp_x509_cert_next);
        $this->assertSame(self::IDP_ENTITY_ID, $tenant->idp_entity_id, 'the other values stay');
    }

    public function test_a_clear_option_removes_only_its_value(): void
    {
        $tenant = $this->createTenant(['key' => 'university', 'relay_state_url' => 'https://app.example.org/start', 'metadata' => ['a' => '1']]);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--clear-key' => true])->assertExitCode(0);

        $tenant->refresh();
        $this->assertNull($tenant->key);
        $this->assertSame('https://app.example.org/start', $tenant->relay_state_url);
        $this->assertSame(['a' => '1'], $tenant->metadata);
    }

    /** @return array<string, array{string, string}> */
    public static function conflictingOptions(): array
    {
        return [
            'key' => ['--key', '--clear-key'],
            'relay state url' => ['--relayStateUrl', '--clear-relayStateUrl'],
            'metadata' => ['--metadata', '--clear-metadata'],
            'next certificate' => ['--x509certNext', '--clear-x509certNext'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('conflictingOptions')]
    public function test_an_option_and_its_clear_option_exclude_each_other(string $set, string $clear): void
    {
        $tenant = $this->createTenant(['key' => 'old', 'relay_state_url' => 'https://app.example.org/', 'metadata' => ['a' => '1'], 'idp_x509_cert_next' => 'Next']);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, $set => 'x:y', $clear => true])
            ->expectsOutputToContain("{$set} and {$clear} cannot be used together.")
            ->doesntExpectOutputToContain('successfully updated')
            ->assertExitCode(0);

        $tenant->refresh();
        $this->assertSame('old', $tenant->key);
        $this->assertSame(['a' => '1'], $tenant->metadata);
        $this->assertSame('Next', $tenant->idp_x509_cert_next);
    }

    // --- second certificate (rollover)

    public function test_the_second_certificate_is_set_and_the_first_one_stays(): void
    {
        $tenant = $this->createTenant(['idp_x509_cert' => 'FirstCertificate']);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--x509certNext' => 'SecondCertificate'])->assertExitCode(0);

        $tenant->refresh();
        $this->assertSame('FirstCertificate', $tenant->idp_x509_cert);
        $this->assertSame('SecondCertificate', $tenant->idp_x509_cert_next);
    }

    public function test_promote_makes_the_second_certificate_the_only_one(): void
    {
        $tenant = $this->createTenant(['idp_x509_cert' => 'FirstCertificate', 'idp_x509_cert_next' => 'SecondCertificate', 'key' => 'university']);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--promote-x509certNext' => true])
            ->expectsOutputToContain('was successfully updated')
            ->assertExitCode(0);

        $tenant->refresh();
        $this->assertSame('SecondCertificate', $tenant->idp_x509_cert);
        $this->assertNull($tenant->idp_x509_cert_next);
        $this->assertSame('university', $tenant->key);
    }

    public function test_promote_without_a_second_certificate_changes_nothing(): void
    {
        $tenant = $this->createTenant(['idp_x509_cert' => 'FirstCertificate']);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--promote-x509certNext' => true, '--key' => 'k'])
            ->expectsOutputToContain('The tenant #' . $tenant->id . ' has no second certificate to promote.')
            ->doesntExpectOutputToContain('successfully updated')
            ->assertExitCode(0);

        $tenant->refresh();
        $this->assertSame('FirstCertificate', $tenant->idp_x509_cert);
        $this->assertNull($tenant->key);
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function optionsThatConflictWithPromote(): array
    {
        return [
            'x509cert' => [['--x509cert' => 'Other']],
            'x509certNext' => [['--x509certNext' => 'Other']],
            'clear-x509certNext' => [['--clear-x509certNext' => true]],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('optionsThatConflictWithPromote')]
    public function test_promote_can_not_be_combined_with_the_other_certificate_options(array $options): void
    {
        $tenant = $this->createTenant(['idp_x509_cert' => 'FirstCertificate', 'idp_x509_cert_next' => 'SecondCertificate']);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--promote-x509certNext' => true] + $options)
            ->expectsOutputToContain('--promote-x509certNext cannot be combined with --x509cert, --x509certNext or --clear-x509certNext.')
            ->assertExitCode(0);

        $tenant->refresh();
        $this->assertSame('FirstCertificate', $tenant->idp_x509_cert);
        $this->assertSame('SecondCertificate', $tenant->idp_x509_cert_next);
    }

    /** @return array<string, array{string}> */
    public static function commandsWithAnId(): array
    {
        return ['update' => ['saml2:update-tenant'], 'restore' => ['saml2:restore-tenant'], 'credentials' => ['saml2:tenant-credentials']];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('commandsWithAnId')]
    public function test_an_id_that_is_not_a_number_is_reported_not_a_crash(string $command): void
    {
        $this->createTenant();

        $this->artisan($command, ['id' => 'abc'])
            ->expectsOutputToContain('Cannot find a tenant #abc')
            ->assertExitCode(0);
    }
}
