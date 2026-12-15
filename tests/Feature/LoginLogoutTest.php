<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;

/**
 * The redirects to the identity provider. php-saml ends its own redirects with exit(); the package asks for the URL
 * and answers with a Laravel redirect, so these routes can run inside a test at all and the session is saved.
 */
class LoginLogoutTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();
    }

    /** The query parameters of the redirect to the identity provider. */
    private function redirectQuery(TestResponse $response, string $base): array
    {
        $location = $response->headers->get('Location');
        $this->assertStringStartsWith($base . '?', $location);
        parse_str(parse_url($location, PHP_URL_QUERY), $query);

        return $query;
    }

    private function inflate(string $message): string
    {
        return gzinflate(base64_decode($message));
    }

    // --- login

    public function test_login_redirects_to_the_identity_provider_with_an_authn_request(): void
    {
        $response = $this->get('/saml2/' . $this->tenant->uuid . '/login');

        $query = $this->redirectQuery($response, self::IDP_LOGIN_URL);
        $this->assertSame('http://localhost/dashboard', $query['RelayState']);

        $request = $this->inflate($query['SAMLRequest']);
        $this->assertStringContainsString('<samlp:AuthnRequest', $request);
        $this->assertStringContainsString(self::SP_ENTITY_ID, $request);
        $this->assertStringContainsString('/saml2/' . $this->tenant->uuid . '/acs', $request, 'the ACS URL of the tenant');
    }

    public function test_the_login_request_is_signed_with_the_key_of_the_service_provider(): void
    {
        $query = $this->redirectQuery($this->get('/saml2/' . $this->tenant->uuid . '/login'), self::IDP_LOGIN_URL);

        $this->assertSame('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', $query['SigAlg']);

        // what the identity provider verifies: the encoded parameters in this order
        $signed = 'SAMLRequest=' . urlencode($query['SAMLRequest'])
            . '&RelayState=' . urlencode($query['RelayState'])
            . '&SigAlg=' . urlencode($query['SigAlg']);
        $publicKey = openssl_pkey_get_public(self::samlKeyPair('sp')['cert']);

        $this->assertSame(1, openssl_verify($signed, base64_decode($query['Signature']), $publicKey, OPENSSL_ALGO_SHA256));
        $this->assertSame(0, openssl_verify($signed . 'x', base64_decode($query['Signature']), $publicKey, OPENSSL_ALGO_SHA256));
    }

    public function test_the_login_request_is_not_signed_when_the_option_is_off(): void
    {
        config(['saml2.security.authnRequestsSigned' => false]);

        $query = $this->redirectQuery($this->get('/saml2/' . $this->tenant->uuid . '/login'), self::IDP_LOGIN_URL);

        $this->assertArrayNotHasKey('Signature', $query);
    }

    public function test_login_returns_the_user_to_the_given_page(): void
    {
        $response = $this->get('/saml2/' . $this->tenant->uuid . '/login?returnTo=' . urlencode('http://localhost/profile'));

        $this->assertSame('http://localhost/profile', $this->redirectQuery($response, self::IDP_LOGIN_URL)['RelayState']);
    }

    public function test_a_return_to_that_is_not_a_string_is_ignored(): void
    {
        // "?returnTo[]=x" is an array: php-saml can not use it (it used to be a TypeError, an error page)
        $login = $this->get('/saml2/' . $this->tenant->uuid . '/login?returnTo[]=x');
        $this->assertStringStartsWith(self::IDP_LOGIN_URL . '?', $login->headers->get('Location'));

        $logout = $this->get('/saml2/' . $this->tenant->uuid . '/logout?returnTo[]=x&nameId[]=y&sessionIndex[]=z');
        $this->assertStringStartsWith(self::IDP_LOGOUT_URL . '?', $logout->headers->get('Location'));
    }

    public function test_login_uses_the_relay_state_url_of_the_tenant(): void
    {
        $this->tenant->forceFill(['relay_state_url' => 'http://localhost/start'])->save();

        $response = $this->get('/saml2/' . $this->tenant->uuid . '/login');

        $this->assertSame('http://localhost/start', $this->redirectQuery($response, self::IDP_LOGIN_URL)['RelayState']);
    }

    public function test_the_name_id_format_of_the_tenant_is_requested(): void
    {
        $this->tenant->forceFill(['name_id_format' => 'emailAddress'])->save();

        $query = $this->redirectQuery($this->get('/saml2/' . $this->tenant->uuid . '/login'), self::IDP_LOGIN_URL);

        $this->assertStringContainsString('urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', $this->inflate($query['SAMLRequest']));
    }

    public function test_the_redirect_is_not_cached(): void
    {
        $response = $this->get('/saml2/' . $this->tenant->uuid . '/login');

        // the headers php-saml sends with its own redirect
        $this->assertSame('no-cache', $response->headers->get('Pragma'));
        $this->assertStringContainsString('must-revalidate', $response->headers->get('Cache-Control'));
    }

    public function test_login_of_an_unknown_or_deleted_tenant_is_not_found(): void
    {
        $this->get('/saml2/00000000-0000-4000-8000-000000000000/login')->assertNotFound();

        $this->tenant->delete();

        $this->get('/saml2/' . $this->tenant->uuid . '/login')->assertNotFound();
    }

    // --- logout

    public function test_logout_redirects_to_the_identity_provider_with_a_logout_request(): void
    {
        $response = $this->get('/saml2/' . $this->tenant->uuid . '/logout?nameId=jdoe&sessionIndex=abc');

        $query = $this->redirectQuery($response, self::IDP_LOGOUT_URL);
        $request = $this->inflate($query['SAMLRequest']);
        $this->assertStringContainsString('<samlp:LogoutRequest', $request);
        $this->assertStringContainsString('jdoe', $request);
        $this->assertStringContainsString('abc', $request);
    }

    public function test_logout_returns_to_the_given_page(): void
    {
        $response = $this->get('/saml2/' . $this->tenant->uuid . '/logout?returnTo=' . urlencode('http://localhost/bye'));

        $this->assertSame('http://localhost/bye', $this->redirectQuery($response, self::IDP_LOGOUT_URL)['RelayState']);
    }

    // --- routes

    public function test_the_routes_run_in_the_configured_group_and_resolve_the_tenant(): void
    {
        foreach (['saml.login', 'saml.acs', 'saml.sls', 'saml.logout', 'saml.metadata'] as $name) {
            $middleware = Route::getRoutes()->getByName($name)->gatherMiddleware();

            $this->assertContains('web', $middleware, $name);
            $this->assertContains('saml2.resolveTenant', $middleware, $name);
        }
    }

    public function test_saml_url_builds_a_login_url_that_returns_to_the_target(): void
    {
        $url = saml_url('/profile', $this->tenant->uuid);

        $this->assertSame('http://localhost/saml2/' . $this->tenant->uuid . '/login?returnTo=' . urlencode('http://localhost/profile'), $url);
    }

    public function test_saml_route_builds_a_login_url_that_returns_to_the_route(): void
    {
        $url = saml_route('saml.metadata', $this->tenant->uuid, ['uuid' => $this->tenant->uuid]);

        $this->assertSame(
            'http://localhost/saml2/' . $this->tenant->uuid . '/login?returnTo=' . urlencode('http://localhost/saml2/' . $this->tenant->uuid . '/metadata'),
            $url
        );
    }

    public function test_the_helpers_use_the_tenant_of_the_session_and_fall_back_to_the_target(): void
    {
        $this->assertSame('http://localhost/profile', saml_url('/profile'), 'no tenant known: the plain target');

        session()->put('saml2.tenant.uuid', $this->tenant->uuid);

        $this->assertSame($this->tenant->uuid, saml_tenant_uuid());
        $this->assertStringStartsWith('http://localhost/saml2/' . $this->tenant->uuid . '/login?returnTo=', saml_url('/profile'));
    }

    public function test_saml_route_without_a_known_tenant_is_the_plain_route(): void
    {
        $this->assertSame('http://localhost/saml2/' . $this->tenant->uuid . '/metadata', saml_route('saml.metadata', null, ['uuid' => $this->tenant->uuid]));
        $this->assertNull(saml_tenant_uuid());
    }
}
