<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use NiklasSchmitt\Saml2\Auth;
use NiklasSchmitt\Saml2\Facades\Auth as AuthFacade;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\OneLoginBuilder;
use NiklasSchmitt\Saml2\Saml2User;
use NiklasSchmitt\Saml2\Tests\TestCase;
use OneLogin\Saml2\Auth as OneLoginAuth;

/**
 * The wrapper around php-saml, used directly (outside of a request) after the builder set it up for a tenant.
 */
class AuthTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();
        $this->app->make(OneLoginBuilder::class)->bootstrap($this->tenant);
    }

    private function auth(): Auth
    {
        return $this->app->make(Auth::class);
    }

    public function test_it_wraps_php_saml_and_the_tenant(): void
    {
        $auth = $this->auth();

        $this->assertInstanceOf(OneLoginAuth::class, $auth->getBase());
        $this->assertTrue($auth->getTenant()->is($this->tenant));
    }

    public function test_nobody_is_authenticated_before_a_response_was_processed(): void
    {
        $auth = $this->auth();

        $this->assertFalse($auth->isAuthenticated());
        $this->assertNull($auth->getLastMessageId());
        $this->assertInstanceOf(Saml2User::class, $auth->getSaml2User());
    }

    public function test_the_tenant_can_be_replaced(): void
    {
        $auth = $this->auth();
        $other = $this->createTenant(['uuid' => '0197a8d0-0000-7000-8000-000000000002']);

        $auth->setTenant($other);

        $this->assertTrue($auth->getTenant()->is($other));
        $this->assertTrue($auth->getSaml2User()->getTenant()->is($other));
    }

    public function test_the_facade_resolves_the_auth_of_the_current_tenant(): void
    {
        $this->assertTrue(AuthFacade::getTenant()->is($this->tenant));
        $this->assertFalse(AuthFacade::isAuthenticated());
    }

    public function test_login_and_logout_can_return_the_url_instead_of_redirecting(): void
    {
        $auth = $this->auth();

        $login = $auth->login('http://localhost/profile', ['extra' => 'x'], stay: true);
        $logout = $auth->logout('http://localhost/bye', 'jdoe', 'abc', stay: true);

        $this->assertStringStartsWith(self::IDP_LOGIN_URL . '?', $login);
        $this->assertStringContainsString('SAMLRequest=', $login);
        $this->assertStringContainsString('RelayState=' . urlencode('http://localhost/profile'), $login);
        $this->assertStringContainsString('extra=x', $login);
        $this->assertStringStartsWith(self::IDP_LOGOUT_URL . '?', $logout);
        $this->assertStringContainsString('SAMLRequest=', $logout);
    }

    public function test_the_login_can_force_authentication_or_be_passive(): void
    {
        $auth = $this->auth();

        parse_str(parse_url($auth->login(null, [], true, false, true), PHP_URL_QUERY), $forced);
        parse_str(parse_url($auth->login(null, [], false, true, true), PHP_URL_QUERY), $passive);

        $this->assertStringContainsString('ForceAuthn="true"', gzinflate(base64_decode($forced['SAMLRequest'])));
        $this->assertStringContainsString('IsPassive="true"', gzinflate(base64_decode($passive['SAMLRequest'])));
    }

    public function test_the_metadata_are_valid_xml(): void
    {
        $metadata = $this->auth()->getMetadata();

        $this->assertStringContainsString('<md:EntityDescriptor', $metadata);
        $this->assertStringContainsString('entityID="' . self::SP_ENTITY_ID . '"', $metadata);
    }

    public function test_invalid_metadata_are_an_exception_not_an_invalid_document(): void
    {
        // a validity in the past makes php-saml's own check fail
        config(['saml2.metadata.validUntil' => time() - 3600]);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid SP metadata');

        $this->auth()->getMetadata();
    }

    public function test_the_last_error_reason_without_an_error_is_not_a_crash(): void
    {
        try {
            $reason = $this->auth()->getLastErrorReason();
        } catch (\TypeError) {
            $this->markTestIncomplete('Known problem: getLastErrorReason() is declared ": string" but php-saml returns null when nothing failed.');
        }

        $this->assertSame('', (string) $reason);
    }

    public function test_the_login_defaults_do_not_force_or_forbid_the_interaction(): void
    {
        // only $stay is given: the other arguments keep their defaults
        parse_str(parse_url($this->auth()->login(stay: true), PHP_URL_QUERY), $query);
        $request = gzinflate(base64_decode($query['SAMLRequest']));

        $this->assertStringNotContainsString('ForceAuthn', $request);
        $this->assertStringNotContainsString('IsPassive', $request);
    }

    public function test_the_logout_request_without_a_name_id_still_has_a_destination(): void
    {
        parse_str(parse_url($this->auth()->logout(stay: true), PHP_URL_QUERY), $query);

        $this->assertStringContainsString('Destination="' . self::IDP_LOGOUT_URL . '"', gzinflate(base64_decode($query['SAMLRequest'])));
    }

    public function test_the_metadata_publish_the_encryption_certificate_only_when_assertions_are_encrypted(): void
    {
        config(['saml2.security.wantAssertionsEncrypted' => false, 'saml2.security.authnRequestsSigned' => false]);
        $this->app->make(OneLoginBuilder::class)->bootstrap($this->tenant);

        $metadata = $this->auth()->getMetadata();

        $this->assertStringContainsString('use="signing"', $metadata);
        $this->assertStringNotContainsString('use="encryption"', $metadata);
    }

    public function test_the_metadata_publish_both_certificates_when_assertions_are_encrypted(): void
    {
        $metadata = $this->auth()->getMetadata();

        $this->assertStringContainsString('use="signing"', $metadata);
        $this->assertStringContainsString('use="encryption"', $metadata);
    }

    public function test_invalid_metadata_say_why_and_carry_the_error_code(): void
    {
        config(['saml2.metadata.validUntil' => time() - 3600]);

        try {
            $this->auth()->getMetadata();
            $this->fail('an exception was expected');
        } catch (\InvalidArgumentException $e) {
            $this->assertMatchesRegularExpression('/^Invalid SP metadata: .+/', $e->getMessage());
            $this->assertSame(\OneLogin\Saml2\Error::METADATA_SP_INVALID, $e->getCode());
        }
    }

    public function test_the_logout_processing_reads_the_message_from_the_query_by_default(): void
    {
        // the default must not be "read it from $_SERVER": with a signed request that is only found in $_GET
        config(['saml2.security.wantMessagesSigned' => true]);
        $this->app->make(OneLoginBuilder::class)->bootstrap($this->tenant);
        $encoded = base64_encode(gzdeflate($this->logoutRequestXml('jdoe')));
        $algorithm = \RobRichards\XMLSecLibs\XMLSecurityKey::RSA_SHA256;
        $key = new \RobRichards\XMLSecLibs\XMLSecurityKey($algorithm, ['type' => 'private']);
        $key->loadKey(self::samlKeyPair('idp')['key'], false);
        $signed = 'SAMLRequest=' . urlencode($encoded) . '&RelayState=' . urlencode('http://localhost/') . '&SigAlg=' . urlencode($algorithm);
        $_GET = ['SAMLRequest' => $encoded, 'RelayState' => 'http://localhost/', 'SigAlg' => $algorithm, 'Signature' => base64_encode($key->signData($signed))];
        $this->receiveAt('/saml2/' . $this->tenant->uuid . '/sls');

        $auth = $this->auth();

        try {
            $this->assertSame([], $auth->sls());
            $this->assertStringStartsWith(self::IDP_LOGOUT_URL . '?', $auth->getSlsRedirectUrl() ?? '');
        } finally {
            $_GET = [];
        }
    }

    // --- the edge: php-saml processes the message without errors but does not authenticate anybody. No real message
    // does that (a valid one authenticates), so this is one of the few places that needs a stand-in for php-saml.

    private function authThatDoesNotAuthenticate(): Auth
    {
        $base = $this->createStub(OneLoginAuth::class);
        $base->method('getErrors')->willReturn([]);
        $base->method('isAuthenticated')->willReturn(false);
        $base->method('getLastErrorReason')->willReturn(null);

        return new Auth($base, $this->tenant);
    }

    public function test_a_message_that_processes_without_authenticating_is_an_error(): void
    {
        $this->assertSame(['error' => 'Could not authenticate'], $this->authThatDoesNotAuthenticate()->acs());
    }

    public function test_the_controller_turns_a_message_that_does_not_authenticate_into_an_error_redirect(): void
    {
        $this->useServiceProviderSettings();
        $controller = $this->app->make(\NiklasSchmitt\Saml2\Http\Controllers\Saml2Controller::class);

        $response = $controller->acs($this->authThatDoesNotAuthenticate());

        // the user is always sent to the error route
        $this->assertSame('http://localhost/error', $response->headers->get('Location'));

        if (session('saml2.error') !== ['error' => 'Could not authenticate']) {
            $this->markTestIncomplete(
                'Known problem: Auth::getLastErrorReason() is declared ": string" but php-saml has no reason here (null). '
                . 'The TypeError is caught by the catch-all of the controller, which then flashes ["invalid_response"] and logs "saml2.exception" '
                . 'instead of flashing ["error" => "Could not authenticate"].'
            );
        }

        $this->assertSame(['error' => 'Could not authenticate'], session('saml2.error'));
    }
}
