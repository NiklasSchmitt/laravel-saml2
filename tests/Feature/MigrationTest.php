<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use NiklasSchmitt\Saml2\Tests\TestCase;

/**
 * The tables of the package: what the migrations create, that they can be rolled back, and what happens on a database
 * that already has the table of an older version (24slides/laravel-saml2 or the first releases of this package).
 */
class MigrationTest extends TestCase
{
    private const NEXT_CERT_MIGRATION = '2026_12_15_add_idp_x509_cert_next_to_saml2_tenants_table.php';

    private function migration(string $file): Migration
    {
        return require __DIR__ . '/../../database/migrations/' . $file;
    }

    /** @return array<string, array{type: string, nullable: bool, default: ?string}> */
    private function columns(): array
    {
        $columns = [];

        foreach (Schema::getColumns('saml2_tenants') as $column) {
            $columns[$column['name']] = ['type' => $column['type_name'], 'nullable' => $column['nullable'], 'default' => $column['default']];
        }

        return $columns;
    }

    public function test_the_table_has_the_columns_of_a_tenant(): void
    {
        $columns = $this->columns();

        $this->assertSame(
            ['id', 'uuid', 'key', 'idp_entity_id', 'idp_login_url', 'idp_logout_url', 'idp_x509_cert', 'metadata', 'name_id_format', 'relay_state_url', 'created_at', 'updated_at', 'deleted_at', 'idp_x509_cert_next'],
            array_keys($columns)
        );
    }

    public function test_which_columns_may_be_empty(): void
    {
        $nullable = array_keys(array_filter($this->columns(), fn (array $column) => $column['nullable']));
        sort($nullable);

        $this->assertSame(['created_at', 'deleted_at', 'idp_x509_cert_next', 'key', 'relay_state_url', 'updated_at'], $nullable);
    }

    public function test_the_name_id_format_defaults_to_persistent(): void
    {
        DB::table('saml2_tenants')->insert([
            'uuid' => '0197a8d0-0000-7000-8000-000000000001',
            'idp_entity_id' => 'e', 'idp_login_url' => 'l', 'idp_logout_url' => 'o', 'idp_x509_cert' => 'c', 'metadata' => '[]',
        ]);

        $this->assertSame('persistent', DB::table('saml2_tenants')->value('name_id_format'));
    }

    public function test_the_uuid_is_unique_and_the_key_is_indexed(): void
    {
        $indexes = collect(Schema::getIndexes('saml2_tenants'))->keyBy('name');

        $this->assertTrue($indexes['saml2_tenants_uuid_unique']['unique']);
        $this->assertSame(['uuid'], $indexes['saml2_tenants_uuid_unique']['columns']);
        $this->assertFalse($indexes['saml2_tenants_key_index']['unique'], 'a key may be shared');
        $this->assertSame(['key'], $indexes['saml2_tenants_key_index']['columns']);
    }

    public function test_the_migrations_can_be_rolled_back_and_run_again(): void
    {
        $this->migration(self::NEXT_CERT_MIGRATION)->down();
        $this->assertFalse(Schema::hasColumn('saml2_tenants', 'idp_x509_cert_next'));

        $this->migration('2026_03_18_add_index_to_saml2_tenants_table.php')->down();
        $this->assertFalse(collect(Schema::getIndexes('saml2_tenants'))->pluck('name')->contains('saml2_tenants_uuid_unique'));

        $this->migration('2026_03_17_create_saml2_tenants_table.php')->down();
        $this->assertFalse(Schema::hasTable('saml2_tenants'));

        $this->migration('2026_03_17_create_saml2_tenants_table.php')->up();
        $this->migration('2026_03_18_add_index_to_saml2_tenants_table.php')->up();
        $this->migration(self::NEXT_CERT_MIGRATION)->up();
        $this->assertTrue(Schema::hasTable('saml2_tenants'));
        $this->assertTrue(Schema::hasColumn('saml2_tenants', 'idp_x509_cert_next'));
        $this->assertTrue(collect(Schema::getIndexes('saml2_tenants'))->pluck('name')->contains('saml2_tenants_uuid_unique'));
    }

    // --- a database that has the table of an older version

    /** The table the migrations of 24slides/laravel-saml2 (2019 create, 2020 relay state and name id format) leave behind. */
    private function createLegacyTable(): void
    {
        Schema::drop('saml2_tenants');
        Schema::create('saml2_tenants', function (Blueprint $table) {
            $table->increments('id');
            $table->uuid('uuid');
            $table->string('key')->nullable();
            $table->string('idp_entity_id');
            $table->string('idp_login_url');
            $table->string('idp_logout_url');
            $table->text('idp_x509_cert');
            $table->json('metadata');
            $table->timestamps();
            $table->softDeletes();
            $table->string('relay_state_url')->nullable();
            $table->string('name_id_format')->default('persistent');
        });
        DB::table('saml2_tenants')->insert([
            'uuid' => '0197a8d0-0000-7000-8000-0000000000aa', 'key' => 'old', 'idp_entity_id' => 'e', 'idp_login_url' => 'l',
            'idp_logout_url' => 'o', 'idp_x509_cert' => 'c', 'metadata' => '{"a":"1"}', 'relay_state_url' => 'https://app.example.org/',
        ]);
    }

    public function test_the_create_migration_does_not_run_on_a_table_of_an_older_version(): void
    {
        // upgrade note of the changelog: mark the create migration as run instead of running it
        $this->createLegacyTable();

        $this->expectException(QueryException::class);

        $this->migration('2026_03_17_create_saml2_tenants_table.php')->up();
    }

    public function test_the_index_migration_upgrades_a_table_of_an_older_version_and_keeps_the_data(): void
    {
        $this->createLegacyTable();

        $this->migration('2026_03_18_add_index_to_saml2_tenants_table.php')->up();

        $this->assertTrue(collect(Schema::getIndexes('saml2_tenants'))->pluck('name')->contains('saml2_tenants_uuid_unique'));
        $row = DB::table('saml2_tenants')->first();
        $this->assertSame('old', $row->key);
        $this->assertSame('https://app.example.org/', $row->relay_state_url);
        $this->assertSame('persistent', $row->name_id_format);
    }

    public function test_the_index_migration_stops_on_duplicate_uuids_of_an_older_version(): void
    {
        $this->createLegacyTable();
        DB::table('saml2_tenants')->insert([
            'uuid' => '0197a8d0-0000-7000-8000-0000000000aa', 'idp_entity_id' => 'e2', 'idp_login_url' => 'l', 'idp_logout_url' => 'o',
            'idp_x509_cert' => 'c', 'metadata' => '[]',
        ]);

        $this->expectException(QueryException::class);

        $this->migration('2026_03_18_add_index_to_saml2_tenants_table.php')->up();
    }

    public function test_the_next_certificate_migration_adds_an_empty_column_and_keeps_the_data(): void
    {
        $this->createLegacyTable();

        $this->migration(self::NEXT_CERT_MIGRATION)->up();

        $row = DB::table('saml2_tenants')->first();
        $this->assertNull($row->idp_x509_cert_next);
        $this->assertSame('c', $row->idp_x509_cert);
        $this->assertSame('old', $row->key);
    }

    public function test_the_columns_of_the_new_create_migration_are_those_of_the_older_versions(): void
    {
        $current = $this->columns();
        $this->createLegacyTable();
        $this->migration(self::NEXT_CERT_MIGRATION)->up();
        $legacy = $this->columns();

        ksort($current);
        ksort($legacy);
        $this->assertSame($legacy, $current, 'an installation that upgrades keeps a table that is the same as a fresh one');
    }
}
