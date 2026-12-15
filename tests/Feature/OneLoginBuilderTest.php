<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use NiklasSchmitt\Saml2\Auth;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\OneLoginBuilder;
use NiklasSchmitt\Saml2\Tests\TestCase;
use OneLogin\Saml2\Auth as OneLoginAuth;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * How the settings of php-saml are built from config/saml2.php and the tenant.
 */
class OneLoginBuilderTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
    }

    protected function tearDown(): void
    {
        // php-saml keeps these in static properties
        Utils::setProxyVars(false);
        Utils::setSelfPort(null);

        parent::tearDown();
    }

    private function settings(array $tenantAttributes = []): array
    {
        $tenant = Tenant::first() ?? $this->createTenant($tenantAttributes);
        $this->app->make(OneLoginBuilder::class)->bootstrap($tenant);

        return $this->app->make('OneLogin_Saml2_Auth')->getSettings()->getIdPData() + [
            'sp' => $this->app->make('OneLogin_Saml2_Auth')->getSettings()->getSPData(),
            'tenant' => $tenant,
        ];
    }

    public function test_the_identity_provider_is_the_tenant(): void
    {
        $settings = $this->settings();

        $this->assertSame(self::IDP_ENTITY_ID, $settings['entityId']);
        $this->assertSame(self::IDP_LOGIN_URL, $settings['singleSignOnService']['url']);
        $this->assertSame(self::IDP_LOGOUT_URL, $settings['singleLogoutService']['url']);
        $this->assertNotEmpty($settings['x509cert']);
    }

    public function test_without_a_second_certificate_only_the_first_one_is_configured(): void
    {
        $settings = $this->settings();

        $this->assertArrayNotHasKey('x509certMulti', $settings);
    }

    public function test_a_second_certificate_is_configured_next_to_the_first_one_for_the_signature_check(): void
    {
        $next = Utils::formatCert(self::samlKeyPair('idp-new')['cert'], false);
        $settings = $this->settings(['idp_x509_cert_next' => $next]);

        $this->assertSame([Utils::formatCert($settings['tenant']->idp_x509_cert), Utils::formatCert($next)], $settings['x509certMulti']['signing']);
        $this->assertNotEmpty($settings['x509cert'], 'the first certificate stays the certificate of the tenant');
    }

    public function test_the_urls_of_the_service_provider_default_to_the_routes_of_the_tenant(): void
    {
        $settings = $this->settings();
        $uuid = $settings['tenant']->uuid;

        $this->assertSame('http://localhost/saml2/' . $uuid . '/acs', $settings['sp']['assertionConsumerService']['url']);
        $this->assertSame('http://localhost/saml2/' . $uuid . '/sls', $settings['sp']['singleLogoutService']['url']);
    }

    public function test_configured_urls_win_over_the_defaults(): void
    {
        config([
            'saml2.sp.assertionConsumerService.url' => 'https://public.example.org/acs',
            'saml2.sp.singleLogoutService.url' => 'https://public.example.org/sls',
            'saml2.sp.entityId' => 'https://public.example.org/entity',
        ]);

        $sp = $this->settings()['sp'];

        $this->assertSame('https://public.example.org/acs', $sp['assertionConsumerService']['url']);
        $this->assertSame('https://public.example.org/sls', $sp['singleLogoutService']['url']);
        $this->assertSame('https://public.example.org/entity', $sp['entityId']);
    }

    #[DataProvider('nameIdFormats')]
    public function test_the_name_id_format_of_the_tenant_gets_its_urn_prefix(string $format, string $urn): void
    {
        $this->assertSame($urn, $this->settings(['name_id_format' => $format])['sp']['NameIDFormat']);
    }

    public static function nameIdFormats(): array
    {
        $v1 = 'urn:oasis:names:tc:SAML:1.1:nameid-format:';
        $v2 = 'urn:oasis:names:tc:SAML:2.0:nameid-format:';

        return [
            'persistent' => ['persistent', $v2 . 'persistent'],
            'transient' => ['transient', $v2 . 'transient'],
            'emailAddress' => ['emailAddress', $v1 . 'emailAddress'],
            'unspecified' => ['unspecified', $v1 . 'unspecified'],
            'X509SubjectName' => ['X509SubjectName', $v1 . 'X509SubjectName'],
            'WindowsDomainQualifiedName' => ['WindowsDomainQualifiedName', $v1 . 'WindowsDomainQualifiedName'],
        ];
    }

    public function test_the_security_options_of_the_config_reach_php_saml(): void
    {
        config(['saml2.security.wantAssertionsEncrypted' => true, 'saml2.security.allowRepeatAttributeName' => true]);
        $this->createTenant();
        $this->app->make(OneLoginBuilder::class)->bootstrap(Tenant::first());

        $security = $this->app->make('OneLogin_Saml2_Auth')->getSettings()->getSecurityData();

        $this->assertTrue($security['wantAssertionsEncrypted']);
        $this->assertTrue($security['allowRepeatAttributeName']);
        $this->assertTrue($security['authnRequestsSigned']);
    }

    public function test_the_server_port_is_given_to_php_saml(): void
    {
        config(['saml2.serverPort' => 8443]);

        $this->settings();

        $this->assertSame(8443, Utils::getSelfPort());
    }

    public function test_the_proxy_headers_are_trusted_only_when_asked_for(): void
    {
        $this->settings();
        $this->assertFalse(Utils::getProxyVars());

        config(['saml2.proxyVars' => true]);
        $this->settings();
        $this->assertTrue(Utils::getProxyVars());
    }

    public function test_bootstrapping_another_tenant_replaces_the_bound_instances(): void
    {
        $builder = $this->app->make(OneLoginBuilder::class);
        $first = $this->createTenant();
        $second = $this->createTenant(['uuid' => '0197a8d0-0000-7000-8000-000000000002', 'idp_entity_id' => 'https://second.example.org/idp']);

        $builder->bootstrap($first);
        $this->assertSame(self::IDP_ENTITY_ID, $this->app->make(Auth::class)->getBase()->getSettings()->getIdPData()['entityId']);
        $this->assertSame($first->uuid, $this->app->make(Auth::class)->getTenant()->uuid);

        $builder->bootstrap($second);
        $this->assertSame('https://second.example.org/idp', $this->app->make(Auth::class)->getBase()->getSettings()->getIdPData()['entityId']);
        $this->assertSame($second->uuid, $this->app->make(Auth::class)->getTenant()->uuid);
        $this->assertInstanceOf(OneLoginAuth::class, $this->app->make('OneLogin_Saml2_Auth'));
    }

    public function test_the_tenant_is_available_in_the_container(): void
    {
        $tenant = $this->createTenant();

        $this->app->make(OneLoginBuilder::class)->bootstrap($tenant);

        $this->assertTrue($this->app->make(Tenant::class)->is($tenant));
        $this->assertTrue($this->app->make('saml2.tenant')->is($tenant));
    }

    public function test_stale_instances_in_the_container_do_not_survive_a_new_tenant(): void
    {
        // an application (or an earlier request in a long-running worker) may have left instances behind: the builder must
        // not hand them out for the next tenant
        $stale = new \stdClass();
        $this->app->instance('OneLogin_Saml2_Auth', $stale);
        $this->app->instance(Auth::class, $stale);
        $tenant = $this->createTenant();

        $this->app->make(OneLoginBuilder::class)->bootstrap($tenant);

        $this->assertNotSame($stale, $this->app->make('OneLogin_Saml2_Auth'));
        $this->assertInstanceOf(OneLoginAuth::class, $this->app->make('OneLogin_Saml2_Auth'));
        $this->assertNotSame($stale, $this->app->make(Auth::class));
        $this->assertInstanceOf(Auth::class, $this->app->make(Auth::class));
    }

    public function test_the_proxy_headers_are_not_trusted_when_the_option_is_missing_from_the_config(): void
    {
        $settings = config('saml2');
        unset($settings['proxyVars'], $settings['serverPort']);
        config(['saml2' => $settings]);
        config()->offsetUnset('saml2.proxyVars');

        $this->settings();

        $this->assertFalse(Utils::getProxyVars());
    }
}
