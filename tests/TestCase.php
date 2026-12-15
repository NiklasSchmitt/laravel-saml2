<?php

namespace NiklasSchmitt\Saml2\Tests;

use Illuminate\Foundation\Testing\RefreshDatabase;
use NiklasSchmitt\Saml2\ServiceProvider;
use NiklasSchmitt\Saml2\Tests\Concerns\BuildsSamlResponses;
use Orchestra\Testbench\TestCase as Orchestra;

/**
 * Base class of the tests: the package inside a Laravel application (Testbench) with an in-memory database, the
 * routes in the "web" group (the session is needed for the flashed errors) and one tenant (the identity provider is
 * the one the test builds its responses for).
 */
abstract class TestCase extends Orchestra
{
    use BuildsSamlResponses;
    use RefreshDatabase;

    protected function getPackageProviders($app): array
    {
        return [ServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.url', 'http://localhost');
        $app['config']->set('app.key', 'base64:' . base64_encode(str_repeat('k', 32)));
        $app['config']->set('saml2.routesMiddleware', ['web']);
    }

    protected function tearDown(): void
    {
        $this->tearDownBuildsSamlResponses();

        parent::tearDown();
    }
}
