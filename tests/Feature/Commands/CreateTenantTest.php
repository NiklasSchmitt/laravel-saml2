<?php

namespace NiklasSchmitt\Saml2\Tests\Feature\Commands;

use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\Support\CustomTenant;
use NiklasSchmitt\Saml2\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class CreateTenantTest extends TestCase
{
    private function tenantOptions(array $override = []): array
    {
        return array_merge([
            '--entityId' => 'https://idp.example.org/idp',
            '--loginUrl' => 'https://idp.example.org/sso',
            '--logoutUrl' => 'https://idp.example.org/slo',
            '--x509cert' => 'MIICertificate',
        ], $override);
    }

    public function test_it_creates_a_tenant_with_a_uuid_and_the_defaults(): void
    {
        $this->artisan('saml2:create-tenant', $this->tenantOptions())
            ->expectsOutputToContain('successfully created')
            ->expectsOutputToContain('Credentials for the tenant')
            ->assertExitCode(0);

        $tenant = Tenant::sole();
        $this->assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $tenant->uuid);
        $this->assertSame('https://idp.example.org/idp', $tenant->idp_entity_id);
        $this->assertSame('https://idp.example.org/sso', $tenant->idp_login_url);
        $this->assertSame('https://idp.example.org/slo', $tenant->idp_logout_url);
        $this->assertSame('MIICertificate', $tenant->idp_x509_cert);
        $this->assertSame('persistent', $tenant->name_id_format);
        $this->assertNull($tenant->key);
        $this->assertNull($tenant->relay_state_url);
        $this->assertSame([], $tenant->metadata);
    }

    public function test_it_stores_the_optional_values(): void
    {
        $this->artisan('saml2:create-tenant', $this->tenantOptions([
            '--key' => 'university',
            '--relayStateUrl' => 'https://app.example.org/start',
            '--nameIdFormat' => 'emailAddress',
            '--metadata' => 'department:it,campus:main',
        ]))->assertExitCode(0);

        $tenant = Tenant::sole();
        $this->assertSame('university', $tenant->key);
        $this->assertSame('https://app.example.org/start', $tenant->relay_state_url);
        $this->assertSame('emailAddress', $tenant->name_id_format);
        $this->assertSame(['department' => 'it', 'campus' => 'main'], $tenant->metadata);
    }

    public function test_it_prints_the_urls_for_the_identity_provider(): void
    {
        $this->artisan('saml2:create-tenant', $this->tenantOptions())->assertExitCode(0);
        $uuid = Tenant::sole()->uuid;

        $this->artisan('saml2:tenant-credentials', ['id' => Tenant::sole()->id])
            ->expectsOutputToContain('/saml2/' . $uuid . '/metadata')
            ->expectsOutputToContain('/saml2/' . $uuid . '/acs')
            ->expectsOutputToContain('/saml2/' . $uuid . '/login')
            ->expectsOutputToContain('/saml2/' . $uuid . '/logout');
    }

    #[DataProvider('missingOptions')]
    public function test_it_refuses_a_missing_required_option(string $option, string $message): void
    {
        $options = $this->tenantOptions();
        unset($options[$option]);

        $this->artisan('saml2:create-tenant', $options)->expectsOutputToContain($message);

        $this->assertSame(0, Tenant::count());
    }

    public static function missingOptions(): array
    {
        return [
            'entity id' => ['--entityId', 'Entity ID must be passed'],
            'login url' => ['--loginUrl', 'Login URL must be passed'],
            'logout url' => ['--logoutUrl', 'Logout URL must be passed'],
            'certificate' => ['--x509cert', 'x509 certificate (base64) must be passed'],
        ];
    }

    public function test_it_refuses_a_key_that_is_already_used(): void
    {
        $this->createTenant(['key' => 'university']);

        $this->artisan('saml2:create-tenant', $this->tenantOptions(['--key' => 'university']))
            ->expectsOutputToContain('Already found tenant(s) using this key')
            ->expectsOutputToContain('Cannot create a tenant because the key is already being associated with other tenants.' . PHP_EOL . 'Firstly, delete tenant(s)');

        $this->assertSame(1, Tenant::count());
    }

    public function test_it_refuses_an_unsupported_name_id_format(): void
    {
        $this->artisan('saml2:create-tenant', $this->tenantOptions(['--nameIdFormat' => 'bogus']))
            ->expectsOutputToContain('Name ID format is invalid');

        $this->assertSame(0, Tenant::count(), 'nothing is created with an invalid format');
    }

    public function test_it_uses_the_configured_tenant_model(): void
    {
        config(['saml2.tenantModel' => CustomTenant::class]);

        $this->artisan('saml2:create-tenant', $this->tenantOptions())->assertExitCode(0);

        $this->assertInstanceOf(CustomTenant::class, CustomTenant::query()->sole());
    }

    public function test_it_stores_a_second_certificate(): void
    {
        $this->artisan('saml2:create-tenant', [
            '--entityId' => 'https://idp.example.org/idp',
            '--loginUrl' => 'https://idp.example.org/sso',
            '--logoutUrl' => 'https://idp.example.org/slo',
            '--x509cert' => 'FirstCertificate',
            '--x509certNext' => 'SecondCertificate',
        ])->assertExitCode(0);

        $tenant = Tenant::sole();
        $this->assertSame('FirstCertificate', $tenant->idp_x509_cert);
        $this->assertSame('SecondCertificate', $tenant->idp_x509_cert_next);
    }

    public function test_the_second_certificate_is_optional(): void
    {
        $this->artisan('saml2:create-tenant', [
            '--entityId' => 'https://idp.example.org/idp',
            '--loginUrl' => 'https://idp.example.org/sso',
            '--logoutUrl' => 'https://idp.example.org/slo',
            '--x509cert' => 'FirstCertificate',
        ])->assertExitCode(0);

        $this->assertNull(Tenant::sole()->idp_x509_cert_next);
    }

    public function test_an_empty_option_counts_as_missing(): void
    {
        $this->artisan('saml2:create-tenant', [
            '--entityId' => '',
            '--loginUrl' => 'https://idp.example.org/sso',
            '--logoutUrl' => 'https://idp.example.org/slo',
            '--x509cert' => 'MIICertificate',
        ])->expectsOutputToContain('Entity ID must be passed')->assertExitCode(0);

        $this->assertSame(0, Tenant::count());
    }

    public function test_an_empty_key_is_stored_as_no_key(): void
    {
        $this->artisan('saml2:create-tenant', [
            '--entityId' => 'https://idp.example.org/idp',
            '--loginUrl' => 'https://idp.example.org/sso',
            '--logoutUrl' => 'https://idp.example.org/slo',
            '--x509cert' => 'MIICertificate',
            '--key' => '',
        ])->assertExitCode(0);

        $this->assertNull(Tenant::sole()->key);
    }
}
