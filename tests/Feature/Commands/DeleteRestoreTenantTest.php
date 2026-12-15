<?php

namespace NiklasSchmitt\Saml2\Tests\Feature\Commands;

use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;

class DeleteRestoreTenantTest extends TestCase
{
    public function test_a_safe_delete_keeps_the_row_and_says_how_to_restore_it(): void
    {
        $tenant = $this->createTenant(['key' => 'university']);

        $this->artisan('saml2:delete-tenant', ['tenant' => 'university', '--safe' => true])
            ->expectsOutputToContain('Found tenant(s)')
            ->expectsOutputToContain('The tenant #' . $tenant->id . ' safely deleted. To restore it, run:')
            ->expectsOutputToContain('php artisan saml2:restore-tenant ' . $tenant->id)
            ->assertExitCode(0);

        $this->assertTrue(Tenant::withTrashed()->find($tenant->id)->trashed());
    }

    public function test_a_tenant_can_be_found_by_its_uuid(): void
    {
        $tenant = $this->createTenant();

        $this->artisan('saml2:delete-tenant', ['tenant' => $tenant->uuid, '--safe' => true])->assertExitCode(0);

        $this->assertTrue(Tenant::withTrashed()->find($tenant->id)->trashed());
    }

    public function test_a_forced_delete_needs_a_confirmation(): void
    {
        $tenant = $this->createTenant(['key' => 'university']);

        $this->artisan('saml2:delete-tenant', ['tenant' => 'university'])
            ->expectsConfirmation('Would you like to forcely delete the tenant #' . $tenant->id . '? It cannot be reverted.', 'no')
            ->assertExitCode(0);

        $this->assertNotNull(Tenant::find($tenant->id), 'declined: still there');

        $this->artisan('saml2:delete-tenant', ['tenant' => 'university'])
            ->expectsConfirmation('Would you like to forcely delete the tenant #' . $tenant->id . '? It cannot be reverted.', 'yes')
            ->expectsOutputToContain('The tenant #' . $tenant->id . ' permanently deleted.')
            ->assertExitCode(0);

        $this->assertNull(Tenant::withTrashed()->find($tenant->id), 'gone for good');
    }

    public function test_it_asks_which_tenant_when_several_match(): void
    {
        $first = $this->createTenant(['key' => 'shared', 'uuid' => '0197a8d0-0000-7000-8000-000000000001']);
        $second = $this->createTenant(['key' => 'shared', 'uuid' => '0197a8d0-0000-7000-8000-000000000002']);

        $this->artisan('saml2:delete-tenant', ['tenant' => 'shared', '--safe' => true])
            ->expectsQuestion('We have found several tenants, which one would you like to delete? (enter its ID)', (string) $second->id)
            ->assertExitCode(0);

        $this->assertFalse(Tenant::withTrashed()->find($first->id)->trashed());
        $this->assertTrue(Tenant::withTrashed()->find($second->id)->trashed());
    }

    public function test_it_deletes_nothing_when_the_answer_is_not_one_of_the_found_tenants(): void
    {
        $first = $this->createTenant(['key' => 'shared', 'uuid' => '0197a8d0-0000-7000-8000-000000000001']);
        $second = $this->createTenant(['key' => 'shared', 'uuid' => '0197a8d0-0000-7000-8000-000000000002']);

        $this->artisan('saml2:delete-tenant', ['tenant' => 'shared', '--safe' => true])
            ->expectsQuestion('We have found several tenants, which one would you like to delete? (enter its ID)', '999')
            ->expectsOutputToContain('None of the found tenants has the ID "999".')
            ->doesntExpectOutputToContain('safely deleted')
            ->assertExitCode(0);

        $this->assertFalse(Tenant::withTrashed()->find($first->id)->trashed());
        $this->assertFalse(Tenant::withTrashed()->find($second->id)->trashed());
    }

    public function test_it_reports_an_unknown_tenant(): void
    {
        $this->artisan('saml2:delete-tenant', ['tenant' => 'nobody'])
            ->expectsOutputToContain('Cannot find a matching tenant by "nobody" identifier');
    }

    public function test_an_already_deleted_tenant_is_not_found(): void
    {
        $tenant = $this->createTenant(['key' => 'university']);
        $tenant->delete();

        $this->artisan('saml2:delete-tenant', ['tenant' => 'university'])
            ->expectsOutputToContain('Cannot find a matching tenant');
    }

    public function test_a_tenant_can_be_deleted_by_its_id(): void
    {
        // the help text says "by ID, key or UUID"; a console argument is always a string
        $tenant = $this->createTenant();

        $this->artisan('saml2:delete-tenant', ['tenant' => (string) $tenant->id, '--safe' => true]);

        $this->assertTrue(Tenant::withTrashed()->find($tenant->id)->trashed());
    }

    public function test_a_key_that_consists_of_digits_is_found_too(): void
    {
        $other = $this->createTenant();
        $tenant = $this->createTenant(['key' => '4711', 'uuid' => '0195f3a0-0000-7000-8000-000000000001']);
        $this->assertNotSame(4711, $other->id);

        $this->artisan('saml2:delete-tenant', ['tenant' => '4711', '--safe' => true]);

        $this->assertTrue(Tenant::withTrashed()->find($tenant->id)->trashed());
        $this->assertFalse(Tenant::withTrashed()->find($other->id)->trashed());
    }

    // --- restore

    public function test_a_deleted_tenant_is_restored_after_a_confirmation(): void
    {
        $tenant = $this->createTenant();
        $tenant->delete();

        $this->artisan('saml2:restore-tenant', ['id' => $tenant->id])
            ->expectsOutputToContain('Found a deleted tenant')
            ->expectsConfirmation('Would you like to restore it?', 'yes')
            ->expectsOutputToContain('The tenant #' . $tenant->id . ' successfully restored.')
            ->assertExitCode(0);

        $this->assertFalse(Tenant::find($tenant->id)->trashed());
    }

    public function test_declining_leaves_the_tenant_deleted(): void
    {
        $tenant = $this->createTenant();
        $tenant->delete();

        $this->artisan('saml2:restore-tenant', ['id' => $tenant->id])
            ->expectsConfirmation('Would you like to restore it?', 'no')
            ->assertExitCode(0);

        $this->assertTrue(Tenant::withTrashed()->find($tenant->id)->trashed());
    }

    public function test_restoring_an_unknown_tenant_is_reported(): void
    {
        $this->artisan('saml2:restore-tenant', ['id' => 999])->expectsOutputToContain('Cannot find a tenant #999');
    }
}
