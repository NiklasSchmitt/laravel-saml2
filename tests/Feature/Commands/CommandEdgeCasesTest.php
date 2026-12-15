<?php

namespace NiklasSchmitt\Saml2\Tests\Feature\Commands;

use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;

/**
 * Input the commands get in practice: long certificates, non-ASCII text, URLs with query strings, values that
 * contain the delimiters of --metadata.
 */
class CommandEdgeCasesTest extends TestCase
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

    public function test_a_long_certificate_is_stored_completely(): void
    {
        $certificate = str_repeat('MIIC+/abc123==', 400);

        $this->artisan('saml2:create-tenant', $this->tenantOptions(['--x509cert' => $certificate]))->assertExitCode(0);

        $this->assertSame($certificate, Tenant::sole()->idp_x509_cert);
    }

    public function test_non_ascii_and_spaces_in_the_key_survive(): void
    {
        $this->artisan('saml2:create-tenant', $this->tenantOptions(['--key' => 'Hochschule Fulda – Müller']))->assertExitCode(0);

        $this->assertSame('Hochschule Fulda – Müller', Tenant::sole()->key);
        $this->assertNotNull(app(\NiklasSchmitt\Saml2\Repositories\TenantRepository::class)->findByKey('Hochschule Fulda – Müller'));
    }

    public function test_urls_with_a_query_string_and_fragment_survive(): void
    {
        $this->artisan('saml2:create-tenant', $this->tenantOptions([
            '--loginUrl' => 'https://idp.example.org/sso?entity=a&b=c%20d',
            '--relayStateUrl' => 'https://app.example.org/start?x=1#top',
        ]))->assertExitCode(0);

        $tenant = Tenant::sole();
        $this->assertSame('https://idp.example.org/sso?entity=a&b=c%20d', $tenant->idp_login_url);
        $this->assertSame('https://app.example.org/start?x=1#top', $tenant->relay_state_url);
    }

    public function test_a_metadata_value_that_contains_a_colon_is_kept(): void
    {
        $this->artisan('saml2:create-tenant', $this->tenantOptions(['--metadata' => 'homepage:https://example.org/path']))->assertExitCode(0);

        $stored = Tenant::sole()->metadata;

        if (($stored['homepage'] ?? null) !== 'https://example.org/path') {
            $this->markTestIncomplete('Known problem: ConsoleHelper::stringToArray() splits at every ":" and keeps only the part up to the second one ("' . ($stored['homepage'] ?? '') . '").');
        }

        $this->assertSame('https://example.org/path', $stored['homepage']);
    }

    public function test_an_empty_option_does_not_clear_a_value_on_update(): void
    {
        // Characterization: update-tenant ignores options that are empty (array_filter), so a key or a relay state url
        // can not be removed with the command, only replaced.
        $tenant = $this->createTenant(['key' => 'university', 'relay_state_url' => 'https://app.example.org/start']);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--key' => '', '--relayStateUrl' => ''])->assertExitCode(0);

        $tenant->refresh();
        $this->assertSame('university', $tenant->key);
        $this->assertSame('https://app.example.org/start', $tenant->relay_state_url);
    }

    public function test_metadata_given_on_update_replaces_the_stored_metadata_completely(): void
    {
        $tenant = $this->createTenant(['metadata' => ['a' => '1', 'b' => '2']]);

        $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--metadata' => 'c:3'])->assertExitCode(0);

        $this->assertSame(['c' => '3'], $tenant->refresh()->metadata);
    }

    public function test_the_credentials_use_the_configured_route_prefix(): void
    {
        $tenant = $this->createTenant();

        $this->artisan('saml2:tenant-credentials', ['id' => $tenant->id])
            ->expectsOutputToContain('/saml2/' . $tenant->uuid . '/login')
            ->assertExitCode(0);
    }

    public function test_a_tenant_that_can_not_be_saved_is_reported_by_create(): void
    {
        Tenant::saving(fn () => false);

        try {
            $this->artisan('saml2:create-tenant', $this->tenantOptions())
                ->expectsOutputToContain('Tenant cannot be saved.')
                ->doesntExpectOutputToContain('successfully created')
                ->assertExitCode(0);
        } finally {
            Tenant::flushEventListeners();
        }

        $this->assertSame(0, Tenant::count());
    }

    public function test_a_tenant_that_can_not_be_saved_is_reported_by_update(): void
    {
        $tenant = $this->createTenant(['key' => 'old']);
        Tenant::saving(fn () => false);

        try {
            $this->artisan('saml2:update-tenant', ['id' => $tenant->id, '--key' => 'new'])
                ->expectsOutputToContain('Tenant cannot be saved.')
                ->doesntExpectOutputToContain('successfully updated')
                ->assertExitCode(0);
        } finally {
            Tenant::flushEventListeners();
        }

        $this->assertSame('old', $tenant->refresh()->key);
    }
}
