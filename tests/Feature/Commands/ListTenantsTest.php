<?php

namespace NiklasSchmitt\Saml2\Tests\Feature\Commands;

use NiklasSchmitt\Saml2\Tests\TestCase;

class ListTenantsTest extends TestCase
{
    public function test_it_says_so_without_tenants(): void
    {
        $this->artisan('saml2:list-tenants')
            ->expectsOutputToContain('No tenants found')
            ->doesntExpectOutputToContain('Column')
            ->assertExitCode(0);
    }

    public function test_it_lists_all_tenants_including_deleted_ones(): void
    {
        $this->createTenant(['key' => 'first']);
        $second = $this->createTenant(['key' => 'second', 'uuid' => '0197a8d0-0000-7000-8000-000000000002', 'metadata' => ['a' => '1', 'b' => '2']]);
        $second->delete();

        $this->artisan('saml2:list-tenants')
            ->expectsOutputToContain('first')
            ->expectsOutputToContain('second')
            ->expectsOutputToContain('0197a8d0-0000-7000-8000-000000000002')
            ->expectsOutputToContain('a: 1')
            ->expectsOutputToContain('(empty)')
            ->assertExitCode(0);
    }

    public function test_the_certificate_is_shortened(): void
    {
        $this->createTenant(['idp_x509_cert' => str_repeat('A', 200)]);

        $this->artisan('saml2:list-tenants')
            ->expectsOutputToContain(str_repeat('A', 50) . '...')
            ->doesntExpectOutputToContain(str_repeat('A', 80));
    }

    public function test_the_credentials_of_a_tenant(): void
    {
        $tenant = $this->createTenant(['relay_state_url' => 'https://app.example.org/start']);

        $this->artisan('saml2:tenant-credentials', ['id' => $tenant->id])
            ->expectsOutputToContain('The tenant model')
            ->expectsOutputToContain('Identifier (Entity ID)')
            ->expectsOutputToContain('Reply URL (Assertion Consumer Service URL)')
            ->expectsOutputToContain('https://app.example.org/start (optional)')
            ->assertExitCode(0);
    }

    public function test_the_credentials_fall_back_to_the_login_route_for_the_relay_state(): void
    {
        $tenant = $this->createTenant();
        config(['saml2.loginRoute' => 'https://app.example.org/home']);

        $this->artisan('saml2:tenant-credentials', ['id' => $tenant->id])
            ->expectsOutputToContain('https://app.example.org/home (optional)');
    }

    public function test_the_credentials_of_an_unknown_tenant_are_reported(): void
    {
        $this->artisan('saml2:tenant-credentials', ['id' => 999])->expectsOutputToContain('Cannot find a tenant #999');
    }

    public function test_a_tenant_is_shown_as_a_table_of_all_its_values(): void
    {
        \Illuminate\Support\Carbon::setTestNow('2026-01-02 03:04:05');
        $tenant = $this->createTenant([
            'key' => 'university',
            'relay_state_url' => null,
            'idp_x509_cert' => str_repeat('A', 60),
            'metadata' => ['department' => 'it', 'campus' => 'main'],
        ]);
        \Illuminate\Support\Carbon::setTestNow();

        $this->artisan('saml2:tenant-credentials', ['id' => $tenant->id])
            ->expectsTable(['Column', 'Value'], [
                ['ID', (string) $tenant->id],
                ['UUID', $tenant->uuid],
                ['Key', 'university'],
                ['Entity ID', self::IDP_ENTITY_ID],
                ['Login URL', self::IDP_LOGIN_URL],
                ['Logout URL', self::IDP_LOGOUT_URL],
                ['Relay State URL', '(empty)'],
                ['Name ID format', 'persistent'],
                ['x509 cert', str_repeat('A', 50) . '...'],
                ['x509 cert (next)', '(empty)'],
                ['Metadata', 'department: it' . PHP_EOL . 'campus: main'],
                ['Created', '2026-01-02 03:04:05'],
                ['Updated', '2026-01-02 03:04:05'],
                ['Deleted', '(empty)'],
            ])
            ->assertExitCode(0);
    }

    public function test_the_urls_for_the_identity_provider_are_printed_in_full(): void
    {
        $tenant = $this->createTenant(['relay_state_url' => 'https://app.example.org/start']);
        $base = 'http://localhost/saml2/' . $tenant->uuid;

        $this->artisan('saml2:tenant-credentials', ['id' => $tenant->id])
            ->expectsOutputToContain('Identifier (Entity ID): ' . $base . '/metadata')
            ->expectsOutputToContain('Reply URL (Assertion Consumer Service URL): ' . $base . '/acs')
            ->expectsOutputToContain('Sign on URL: ' . $base . '/login')
            ->expectsOutputToContain('Logout URL: ' . $base . '/logout')
            ->expectsOutputToContain('Relay State: https://app.example.org/start (optional)');
    }

    public function test_several_tenants_are_separated_in_the_table(): void
    {
        $this->createTenant(['key' => 'first']);
        $this->createTenant(['key' => 'second', 'uuid' => '0197a8d0-0000-7000-8000-000000000002']);

        $output = $this->artisan('saml2:list-tenants');

        // a separator line between the tenants, none after the last one
        $output->expectsOutputToContain('first')->expectsOutputToContain('second')->assertExitCode(0);
    }

    public function test_a_deleted_tenant_shows_when_it_was_deleted(): void
    {
        \Illuminate\Support\Carbon::setTestNow('2026-02-03 04:05:06');
        $tenant = $this->createTenant();
        $tenant->delete();
        \Illuminate\Support\Carbon::setTestNow();

        $this->artisan('saml2:tenant-credentials', ['id' => $tenant->id])
            ->expectsOutputToContain('2026-02-03 04:05:06');
    }

    public function test_the_second_certificate_is_shown(): void
    {
        $tenant = $this->createTenant(['idp_x509_cert_next' => str_repeat('B', 60)]);

        $this->artisan('saml2:tenant-credentials', ['id' => $tenant->id])
            ->expectsOutputToContain(str_repeat('B', 50) . '...')
            ->assertExitCode(0);
    }
}
