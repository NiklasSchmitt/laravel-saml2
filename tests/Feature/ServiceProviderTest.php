<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use NiklasSchmitt\Saml2\Http\Middleware\ResolveTenant;
use NiklasSchmitt\Saml2\ServiceProvider;
use NiklasSchmitt\Saml2\Tests\TestCase;
use Orchestra\Testbench\Attributes\DefineEnvironment;

class ServiceProviderTest extends TestCase
{
    protected function disableRoutes($app): void
    {
        $app['config']->set('saml2.useRoutes', false);
    }

    protected function disableMigrations($app): void
    {
        $app['config']->set('saml2.load_migrations', false);
    }

    protected function otherPrefix($app): void
    {
        $app['config']->set('saml2.routesPrefix', '/auth');
    }

    public function test_the_config_is_merged_with_the_defaults(): void
    {
        $this->assertSame(\NiklasSchmitt\Saml2\Models\Tenant::class, config('saml2.tenantModel'));
        $this->assertTrue(config('saml2.useRoutes'));
        $this->assertSame('/saml2', config('saml2.routesPrefix'));
        $this->assertNull(config('saml2.metadata.validUntil'));
        $this->assertFalse(config('saml2.security.wantAssertionsEncrypted'));
    }

    public function test_the_routes_are_registered(): void
    {
        foreach (['saml.login', 'saml.logout', 'saml.metadata', 'saml.acs', 'saml.sls'] as $name) {
            $this->assertTrue(Route::has($name), $name);
        }
    }

    #[DefineEnvironment('disableRoutes')]
    public function test_the_routes_can_be_switched_off(): void
    {
        $this->assertFalse(Route::has('saml.acs'));
        $this->assertFalse(Route::has('saml.login'));
    }

    #[DefineEnvironment('otherPrefix')]
    public function test_the_prefix_of_the_routes_can_be_changed(): void
    {
        $this->assertSame('http://localhost/auth/abc/login', route('saml.login', ['uuid' => 'abc']));
    }

    public function test_the_middleware_alias_is_registered(): void
    {
        $this->assertSame(ResolveTenant::class, $this->app['router']->getMiddleware()['saml2.resolveTenant']);
    }

    public function test_the_commands_are_registered(): void
    {
        $commands = array_keys(Artisan::all());

        foreach (['create-tenant', 'update-tenant', 'delete-tenant', 'restore-tenant', 'list-tenants', 'tenant-credentials'] as $command) {
            $this->assertContains('saml2:' . $command, $commands);
        }
    }

    public function test_the_config_can_be_published(): void
    {
        $paths = ServiceProvider::pathsToPublish(ServiceProvider::class);

        $this->assertCount(1, $paths);
        $this->assertSame(realpath(__DIR__ . '/../../config/saml2.php'), realpath(array_key_first($paths)));
        $this->assertFileExists(array_key_first($paths));
        $this->assertTrue(is_file(array_key_first($paths)), 'a file, not a directory');
        $this->assertSame(config_path('saml2.php'), array_values($paths)[0]);
    }

    public function test_the_migrations_are_loaded(): void
    {
        $this->assertTrue(Schema::hasTable('saml2_tenants'));
        $this->assertTrue(Schema::hasColumns('saml2_tenants', [
            'id', 'uuid', 'key', 'idp_entity_id', 'idp_login_url', 'idp_logout_url', 'idp_x509_cert',
            'metadata', 'name_id_format', 'relay_state_url', 'created_at', 'updated_at', 'deleted_at',
        ]));
    }

    #[DefineEnvironment('disableMigrations')]
    public function test_the_migrations_can_be_skipped(): void
    {
        $this->assertFalse(Schema::hasTable('saml2_tenants'));
    }

    public function test_the_uuid_of_a_tenant_is_unique(): void
    {
        $this->createTenant();

        $this->expectException(\Illuminate\Database\UniqueConstraintViolationException::class);

        $this->createTenant();
    }

    private function commandsRegisteredBy(bool $runningInConsole): array
    {
        $provider = new class($this->app) extends ServiceProvider {
            public array $registered = [];

            public function commands($commands): void
            {
                $this->registered = (array) $commands;
            }
        };
        $property = new \ReflectionProperty($this->app, 'isRunningInConsole');
        $before = $property->getValue($this->app);
        $property->setValue($this->app, $runningInConsole);

        try {
            (new \ReflectionMethod($provider, 'bootCommands'))->invoke($provider);
        } finally {
            $property->setValue($this->app, $before);
        }

        return $provider->registered;
    }

    public function test_the_commands_are_registered_in_the_console_only(): void
    {
        $this->assertCount(6, $this->commandsRegisteredBy(true));
        $this->assertSame([], $this->commandsRegisteredBy(false));
    }
}
