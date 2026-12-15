<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Repositories\TenantRepository;
use NiklasSchmitt\Saml2\Tests\Support\CustomTenant;
use NiklasSchmitt\Saml2\Tests\TestCase;

class TenantRepositoryTest extends TestCase
{
    private TenantRepository $repository;

    private Tenant $active;

    private Tenant $deleted;

    protected function setUp(): void
    {
        parent::setUp();

        $this->repository = new TenantRepository();
        $this->active = $this->createTenant(['key' => 'active']);
        $this->deleted = $this->createTenant(['key' => 'deleted', 'uuid' => '0197a8d0-0000-7000-8000-000000000002']);
        $this->deleted->delete();
    }

    public function test_all_includes_deleted_tenants_unless_told_otherwise(): void
    {
        $this->assertCount(2, $this->repository->all());
        $this->assertCount(1, $this->repository->all(false));
    }

    public function test_find_by_uuid(): void
    {
        $this->assertTrue($this->repository->findByUUID($this->active->uuid)->is($this->active));
        $this->assertNull($this->repository->findByUUID('00000000-0000-4000-8000-000000000000'));
    }

    public function test_find_by_uuid_can_skip_deleted_tenants(): void
    {
        $this->assertTrue($this->repository->findByUUID($this->deleted->uuid)->is($this->deleted));
        $this->assertNull($this->repository->findByUUID($this->deleted->uuid, false));
    }

    public function test_find_by_key(): void
    {
        $this->assertTrue($this->repository->findByKey('active')->is($this->active));
        $this->assertNull($this->repository->findByKey('unknown'));
        $this->assertNull($this->repository->findByKey('deleted', false));
        $this->assertTrue($this->repository->findByKey('deleted')->is($this->deleted));
    }

    public function test_find_by_id(): void
    {
        $this->assertTrue($this->repository->findById($this->active->id)->is($this->active));
        $this->assertNull($this->repository->findById(999));
        $this->assertNull($this->repository->findById($this->deleted->id, false));
    }

    public function test_find_by_any_identifier_with_an_int_looks_at_the_id(): void
    {
        $found = $this->repository->findByAnyIdentifier($this->active->id);

        $this->assertCount(1, $found);
        $this->assertTrue($found->first()->is($this->active));
    }

    public function test_find_by_any_identifier_with_a_string_looks_at_key_and_uuid(): void
    {
        $this->assertTrue($this->repository->findByAnyIdentifier('active')->first()->is($this->active));
        $this->assertTrue($this->repository->findByAnyIdentifier($this->active->uuid)->first()->is($this->active));
        $this->assertCount(0, $this->repository->findByAnyIdentifier('unknown'));
    }

    public function test_find_by_any_identifier_can_skip_deleted_tenants(): void
    {
        $this->assertCount(1, $this->repository->findByAnyIdentifier('deleted'));
        $this->assertCount(0, $this->repository->findByAnyIdentifier('deleted', false));
    }

    public function test_the_query_uses_the_configured_tenant_model(): void
    {
        config(['saml2.tenantModel' => CustomTenant::class]);

        $this->assertInstanceOf(CustomTenant::class, $this->repository->query()->getModel());
    }

    public function test_the_query_hides_deleted_tenants_by_default(): void
    {
        $this->assertCount(1, $this->repository->query()->get());
        $this->assertCount(2, $this->repository->query(true)->get());
    }
}
