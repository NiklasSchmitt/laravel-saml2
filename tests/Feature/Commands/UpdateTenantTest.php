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
}
