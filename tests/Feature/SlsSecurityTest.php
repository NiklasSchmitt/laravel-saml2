<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use NiklasSchmitt\Saml2\Events\SignedOut;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * The logout messages of the identity provider: the answer to a logout request of the application (LogoutResponse)
 * and the request of the identity provider to log a user out (LogoutRequest), unsigned and signed (HTTP-Redirect
 * binding: the signature is in the query string).
 */
class SlsSecurityTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();
        Event::fake([SignedOut::class]);
    }

    private function slsUrl(): string
    {
        return 'http://localhost/saml2/' . $this->tenant->uuid . '/sls';
    }

    /** Sends a message that is signed in the query string like an identity provider does for the redirect binding. */
    private function getSignedSls(string $parameter, string $xml, string $signer = 'idp', string $relayState = 'http://localhost/'): TestResponse
    {
        $encoded = base64_encode(gzdeflate($xml));
        $algorithm = XMLSecurityKey::RSA_SHA256;
        $signed = $parameter . '=' . urlencode($encoded) . '&RelayState=' . urlencode($relayState) . '&SigAlg=' . urlencode($algorithm);

        $key = new XMLSecurityKey($algorithm, ['type' => 'private']);
        $key->loadKey(self::samlKeyPair($signer)['key'], false);
        $query = [$parameter => $encoded, 'RelayState' => $relayState, 'SigAlg' => $algorithm, 'Signature' => base64_encode($key->signData($signed))];

        foreach ($query as $name => $value) {
            $_GET[$name] = $value;
        }
        $this->receiveAt('/saml2/' . $this->tenant->uuid . '/sls');

        return $this->get('/saml2/' . $this->tenant->uuid . '/sls?' . http_build_query($query));
    }

    private function assertRefused(TestResponse $response): void
    {
        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error');
        Event::assertNotDispatched(SignedOut::class);
    }

    // --- the logout response (the application asked the identity provider to log the user out)

    public function test_a_successful_logout_response_ends_the_session_and_goes_to_the_logout_route(): void
    {
        $response = $this->getSls($this->tenant->uuid, $this->logoutResponseXml(), parameter: 'SAMLResponse');

        $response->assertRedirect('http://localhost/goodbye');
        Event::assertDispatched(SignedOut::class);
    }

    public function test_a_logout_response_that_is_not_a_success_is_an_error(): void
    {
        $xml = $this->logoutResponseXml(['status' => 'urn:oasis:names:tc:SAML:2.0:status:Responder']);

        $this->assertRefused($this->getSls($this->tenant->uuid, $xml, parameter: 'SAMLResponse'));
    }

    public function test_a_logout_response_of_another_identity_provider_is_refused(): void
    {
        $xml = $this->logoutResponseXml(['issuer' => 'https://evil.example/idp']);

        $this->assertRefused($this->getSls($this->tenant->uuid, $xml, parameter: 'SAMLResponse'));
    }

    public function test_a_logout_response_for_another_destination_is_refused(): void
    {
        $xml = $this->logoutResponseXml(['destination' => 'https://other-service.example.org/sls']);

        $this->assertRefused($this->getSls($this->tenant->uuid, $xml, parameter: 'SAMLResponse'));
    }

    // --- what has to be signed (security.wantMessagesSigned)

    public function test_an_unsigned_logout_request_is_accepted_by_default(): void
    {
        // anybody who knows the URL can make the application log a user out (a nuisance, not a login):
        // that is why wantMessagesSigned exists (see the next tests)
        $this->getSls($this->tenant->uuid, $this->logoutRequestXml('jdoe'))->assertRedirect();

        Event::assertDispatched(SignedOut::class);
    }

    public function test_an_unsigned_logout_request_is_refused_when_messages_have_to_be_signed(): void
    {
        config(['saml2.security.wantMessagesSigned' => true]);

        $this->assertRefused($this->getSls($this->tenant->uuid, $this->logoutRequestXml('jdoe')));
    }

    public function test_an_unsigned_logout_response_is_refused_when_messages_have_to_be_signed(): void
    {
        config(['saml2.security.wantMessagesSigned' => true]);

        $this->assertRefused($this->getSls($this->tenant->uuid, $this->logoutResponseXml(), parameter: 'SAMLResponse'));
    }

    public function test_a_logout_request_signed_by_the_identity_provider_is_accepted_when_messages_have_to_be_signed(): void
    {
        config(['saml2.security.wantMessagesSigned' => true]);

        $response = $this->getSignedSls('SAMLRequest', $this->logoutRequestXml('jdoe'));

        $this->assertStringStartsWith(self::IDP_LOGOUT_URL . '?', $response->headers->get('Location'));
        Event::assertDispatched(SignedOut::class);
    }

    public function test_a_logout_request_signed_with_the_second_certificate_of_the_tenant_is_accepted(): void
    {
        // rollover: the identity provider already signs with its new key
        config(['saml2.security.wantMessagesSigned' => true]);
        $this->assertRefused($this->getSignedSls('SAMLRequest', $this->logoutRequestXml('jdoe'), 'idp-new'));

        $this->tenant->forceFill(['idp_x509_cert_next' => \OneLogin\Saml2\Utils::formatCert(self::samlKeyPair('idp-new')['cert'], false)])->save();
        Event::fake([SignedOut::class]);

        $response = $this->getSignedSls('SAMLRequest', $this->logoutRequestXml('jdoe'), 'idp-new');

        $this->assertStringStartsWith(self::IDP_LOGOUT_URL . '?', $response->headers->get('Location'));
        Event::assertDispatched(SignedOut::class);
    }

    public function test_a_logout_request_signed_by_somebody_else_is_refused(): void
    {
        config(['saml2.security.wantMessagesSigned' => true]);

        $this->assertRefused($this->getSignedSls('SAMLRequest', $this->logoutRequestXml('jdoe'), 'attacker'));
    }

    public function test_a_signed_logout_request_with_a_changed_relay_state_is_refused(): void
    {
        config(['saml2.security.wantMessagesSigned' => true]);

        $encoded = base64_encode(gzdeflate($this->logoutRequestXml('jdoe')));
        $algorithm = XMLSecurityKey::RSA_SHA256;
        $key = new XMLSecurityKey($algorithm, ['type' => 'private']);
        $key->loadKey(self::samlKeyPair('idp')['key'], false);
        $signature = base64_encode($key->signData('SAMLRequest=' . urlencode($encoded) . '&RelayState=' . urlencode('http://localhost/') . '&SigAlg=' . urlencode($algorithm)));
        // the attacker keeps the signature and swaps the relay state
        $query = ['SAMLRequest' => $encoded, 'RelayState' => 'https://evil.example/', 'SigAlg' => $algorithm, 'Signature' => $signature];
        foreach ($query as $name => $value) {
            $_GET[$name] = $value;
        }
        $this->receiveAt('/saml2/' . $this->tenant->uuid . '/sls');

        $this->assertRefused($this->get('/saml2/' . $this->tenant->uuid . '/sls?' . http_build_query($query)));
    }

    public function test_a_signed_logout_response_is_accepted_when_messages_have_to_be_signed(): void
    {
        config(['saml2.security.wantMessagesSigned' => true]);

        $this->getSignedSls('SAMLResponse', $this->logoutResponseXml())->assertRedirect('http://localhost/goodbye');

        Event::assertDispatched(SignedOut::class);
    }
}
