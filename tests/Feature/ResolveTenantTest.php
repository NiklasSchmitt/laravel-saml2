<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Monolog\Handler\TestHandler;
use NiklasSchmitt\Saml2\Auth;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;

/**
 * The middleware that turns {uuid} into a tenant and sets up php-saml for it. The debug log goes to a real
 * Monolog TestHandler (no mock of the logger).
 */
class ResolveTenantTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();

        config([
            'logging.default' => 'saml2test',
            'logging.channels.saml2test' => ['driver' => 'monolog', 'handler' => TestHandler::class, 'level' => 'debug'],
        ]);

        // a route with the middleware that shows what it set up
        Route::middleware(['web', 'saml2.resolveTenant'])->get('/probe/{uuid}', fn (Auth $auth) => response()->json([
            'tenant' => $auth->getTenant()->uuid,
            'idp' => $auth->getBase()->getSettings()->getIdPData()['entityId'],
            'session' => session('saml2.tenant.uuid'),
        ]));
        Route::middleware(['web', 'saml2.resolveTenant'])->get('/probe-without-uuid', fn () => 'reached');
    }

    /** The context of the log record with this message. */
    private function context(string $message): array
    {
        $handler = Log::channel('saml2test')->getLogger()->getHandlers()[0];

        foreach ($handler->getRecords() as $record) {
            if ($record->message === $message) {
                return $record->context;
            }
        }

        $this->fail('not logged: ' . $message);
    }

    /** @return list<string> */
    private function logged(): array
    {
        /** @var TestHandler $handler */
        $handler = Log::channel('saml2test')->getLogger()->getHandlers()[0];

        return array_map(fn ($record) => $record->message, $handler->getRecords());
    }

    public function test_the_tenant_of_the_url_is_resolved_and_php_saml_is_set_up_for_it(): void
    {
        $response = $this->get('/probe/' . $this->tenant->uuid);

        $response->assertOk()->assertJson(['tenant' => $this->tenant->uuid, 'idp' => self::IDP_ENTITY_ID]);
    }

    public function test_the_uuid_is_flashed_for_the_helpers(): void
    {
        $this->get('/probe/' . $this->tenant->uuid)->assertSessionHas('saml2.tenant.uuid', $this->tenant->uuid);
    }

    public function test_an_unknown_tenant_is_not_found(): void
    {
        $this->get('/probe/00000000-0000-4000-8000-000000000000')->assertNotFound();
    }

    public function test_a_deleted_tenant_is_not_found(): void
    {
        $this->tenant->delete();

        $this->get('/probe/' . $this->tenant->uuid)->assertNotFound();
    }

    public function test_a_route_without_uuid_is_not_found(): void
    {
        $this->get('/probe-without-uuid')->assertNotFound();
    }

    public function test_nothing_is_logged_without_the_debug_option(): void
    {
        config(['saml2.debug' => false]);

        $this->get('/probe/' . $this->tenant->uuid);
        $this->get('/probe/00000000-0000-4000-8000-000000000000');

        $this->assertSame([], $this->logged());
    }

    public function test_the_debug_option_logs_a_resolved_tenant(): void
    {
        config(['saml2.debug' => true]);

        $this->get('/probe/' . $this->tenant->uuid);

        $this->assertContains('[Saml2] Tenant resolved', $this->logged());
    }

    public function test_the_debug_option_logs_why_a_tenant_was_not_resolved(): void
    {
        config(['saml2.debug' => true]);

        $this->get('/probe/00000000-0000-4000-8000-000000000000');
        $this->get('/probe-without-uuid');
        $this->tenant->delete();
        $this->get('/probe/' . $this->tenant->uuid);

        $logged = $this->logged();
        $this->assertContains("[Saml2] Tenant doesn't exist", $logged);
        $this->assertContains('[Saml2] Tenant UUID is not present in the URL so cannot be resolved', $logged);
        $this->assertContains('[Saml2] Tenant #' . $this->tenant->id . ' resolved but marked as deleted', $logged);
    }

    public function test_the_debug_log_names_the_tenant(): void
    {
        config(['saml2.debug' => true]);
        $this->tenant->forceFill(['key' => 'university'])->save();

        $this->get('/probe/' . $this->tenant->uuid);

        $this->assertSame(
            ['uuid' => $this->tenant->uuid, 'id' => $this->tenant->id, 'key' => 'university'],
            $this->context('[Saml2] Tenant resolved')
        );
    }

    public function test_the_debug_log_names_what_could_not_be_resolved(): void
    {
        config(['saml2.debug' => true]);

        $this->get('/probe/00000000-0000-4000-8000-000000000000');
        $this->get('/probe-without-uuid');
        $this->tenant->delete();
        $this->get('/probe/' . $this->tenant->uuid);

        $this->assertSame(['uuid' => '00000000-0000-4000-8000-000000000000'], $this->context("[Saml2] Tenant doesn't exist"));
        $this->assertSame(['url' => 'http://localhost/probe-without-uuid'], $this->context('[Saml2] Tenant UUID is not present in the URL so cannot be resolved'));

        $deleted = $this->context('[Saml2] Tenant #' . $this->tenant->id . ' resolved but marked as deleted');
        $this->assertSame($this->tenant->id, $deleted['id']);
        $this->assertSame($this->tenant->uuid, $deleted['uuid']);
        $this->assertNotEmpty($deleted['deleted_at']);
    }

    public function test_a_missing_uuid_is_not_looked_up_as_an_unknown_tenant(): void
    {
        config(['saml2.debug' => true]);

        $this->get('/probe-without-uuid')->assertNotFound();

        $this->assertNotContains("[Saml2] Tenant doesn't exist", $this->logged());
    }
}
