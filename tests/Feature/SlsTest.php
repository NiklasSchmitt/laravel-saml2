<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use NiklasSchmitt\Saml2\Events\SignedOut;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;

/**
 * The single logout service: the identity provider asks to log the user out (a LogoutRequest, answered with a
 * LogoutResponse) or answers the logout request of the application (a LogoutResponse).
 */
class SlsTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();
    }

    private function sls(string $xml, string $relayState = 'http://localhost/', string $parameter = 'SAMLRequest'): TestResponse
    {
        return $this->getSls($this->tenant->uuid, $xml, $relayState, $parameter);
    }

    public function test_a_logout_request_of_the_identity_provider_is_answered_with_a_logout_response(): void
    {
        $response = $this->sls($this->logoutRequestXml('jdoe'));

        $location = $response->headers->get('Location');
        $this->assertStringStartsWith(self::IDP_LOGOUT_URL . '?', $location);
        parse_str(parse_url($location, PHP_URL_QUERY), $query);
        $this->assertStringContainsString('<samlp:LogoutResponse', gzinflate(base64_decode($query['SAMLResponse'])));
        $this->assertSame('http://localhost/', $query['RelayState']);
        $this->assertSame('no-cache', $response->headers->get('Pragma'));
    }

    public function test_the_answer_to_a_logout_request_is_signed_when_the_option_is_on(): void
    {
        config(['saml2.security.logoutResponseSigned' => true]);

        $location = $this->sls($this->logoutRequestXml('jdoe'))->headers->get('Location');

        parse_str(parse_url($location, PHP_URL_QUERY), $query);
        $this->assertArrayHasKey('Signature', $query);
    }

    public function test_a_logout_request_fires_signed_out(): void
    {
        Event::fake([SignedOut::class]);

        $this->sls($this->logoutRequestXml('jdoe'))->assertRedirect();

        Event::assertDispatched(SignedOut::class);
    }

    public function test_the_session_is_saved_after_a_logout_request(): void
    {
        // what the application needs: a listener of SignedOut ends the login, and the answer must not skip the session
        Event::listen(SignedOut::class, fn () => session()->forget('user'));
        $this->withSession(['user' => 'jdoe']);

        $this->sls($this->logoutRequestXml('jdoe'))->assertRedirect();

        $this->assertNull(session('user'), 'the session no longer holds the login');
    }

    public function test_a_request_without_logout_message_is_an_error_not_a_crash(): void
    {
        $response = $this->get('/saml2/' . $this->tenant->uuid . '/sls');

        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error');
    }

    public function test_a_broken_logout_request_is_refused(): void
    {
        Event::fake([SignedOut::class]);

        $response = $this->sls('<not-a-logout-request/>');

        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error');
        Event::assertNotDispatched(SignedOut::class);
    }

    public function test_a_logout_request_of_another_identity_provider_is_refused(): void
    {
        Event::fake([SignedOut::class]);

        $xml = str_replace(self::IDP_ENTITY_ID, 'https://evil.example/idp', $this->logoutRequestXml('jdoe'));

        $this->sls($xml)->assertRedirect('http://localhost/error');

        Event::assertNotDispatched(SignedOut::class);
    }

    public function test_the_route_accepts_post_but_php_saml_reads_the_message_from_the_query(): void
    {
        // HTTP-POST binding (the message in the body) is not supported by processSLO(): it only looks at $_GET
        $encoded = base64_encode($this->logoutRequestXml('jdoe'));
        $_POST['SAMLRequest'] = $encoded;

        $response = $this->post('/saml2/' . $this->tenant->uuid . '/sls', ['SAMLRequest' => $encoded, 'RelayState' => 'http://localhost/']);

        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error');
        unset($_POST['SAMLRequest']);
    }

    public function test_a_post_with_the_message_in_the_query_is_handled(): void
    {
        $encoded = base64_encode(gzdeflate($this->logoutRequestXml('jdoe')));
        $_GET['SAMLRequest'] = $encoded;
        $_GET['RelayState'] = 'http://localhost/';

        $response = $this->post('/saml2/' . $this->tenant->uuid . '/sls?' . http_build_query(['SAMLRequest' => $encoded, 'RelayState' => 'http://localhost/']));

        $this->assertStringStartsWith(self::IDP_LOGOUT_URL . '?', $response->headers->get('Location'));
    }

    public function test_the_sls_of_an_unknown_tenant_is_not_found(): void
    {
        $this->getSls('00000000-0000-4000-8000-000000000000', $this->logoutRequestXml('jdoe'))->assertNotFound();
    }
}
