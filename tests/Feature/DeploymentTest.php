<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use NiklasSchmitt\Saml2\Events\SignedIn;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\Support\PhpSamlReason;
use NiklasSchmitt\Saml2\Tests\TestCase;
use OneLogin\Saml2\Utils;

/**
 * How the package behaves where it runs: behind a reverse proxy that terminates TLS, on another port, with public URLs
 * that differ from the ones the application sees (SAML2_SP_ACS_URL, SAML2_SP_SLS_URL). php-saml checks that a message
 * was received at the address it is meant for, so these settings decide whether a login works at all.
 */
class DeploymentTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        config(['saml2.security.wantAssertionsEncrypted' => false]);
        $this->tenant = $this->createTenant();
        Event::fake([SignedIn::class]);
    }

    protected function tearDown(): void
    {
        Utils::setProxyVars(false);
        Utils::setSelfPort(null);
        unset($_SERVER['HTTP_X_FORWARDED_HOST'], $_SERVER['HTTP_X_FORWARDED_PROTO'], $_SERVER['HTTP_X_FORWARDED_PORT'], $_SERVER['HTTPS']);

        parent::tearDown();
    }

    private function acsPath(): string
    {
        return '/saml2/' . $this->tenant->uuid . '/acs';
    }

    /** A response that is addressed to $destination (the address the identity provider knows). */
    private function responseFor(string $destination, array $options = []): string
    {
        return $this->samlResponseXml('jdoe', $options + [
            'encrypt' => false,
            'responseTransform' => fn (string $response) => str_replace('<samlp:Response ', '<samlp:Response Destination="' . $destination . '" ', $response),
        ]);
    }

    private function sendAcs(string $xml): TestResponse
    {
        return $this->postAcs($this->tenant->uuid, $xml);
    }

    /** The request as the proxy forwards it: the application is called as http://localhost, the browser used https://portal.example.org. */
    private function behindTlsProxy(): void
    {
        $this->receiveAt($this->acsPath());
        $_SERVER['HTTP_X_FORWARDED_HOST'] = 'portal.example.org';
        $_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
        $_SERVER['HTTP_X_FORWARDED_PORT'] = '443';
    }

    // --- reverse proxy

    public function test_behind_a_proxy_the_public_address_is_the_destination_when_proxy_variables_are_trusted(): void
    {
        config(['saml2.proxyVars' => true]);
        $xml = $this->responseFor('https://portal.example.org' . $this->acsPath());
        $this->behindTlsProxy();
        $encoded = base64_encode($xml);
        $_POST['SAMLResponse'] = $encoded;

        $response = $this->call('POST', $this->acsPath(), ['SAMLResponse' => $encoded]);

        $response->assertRedirect('http://localhost/dashboard');
        Event::assertDispatched(SignedIn::class);
    }

    public function test_without_trusting_proxy_variables_the_public_address_is_refused(): void
    {
        config(['saml2.proxyVars' => false]);
        $xml = $this->responseFor('https://portal.example.org' . $this->acsPath());
        $this->behindTlsProxy();
        $encoded = base64_encode($xml);
        $_POST['SAMLResponse'] = $encoded;

        $response = $this->call('POST', $this->acsPath(), ['SAMLResponse' => $encoded]);

        $response->assertRedirect('http://localhost/error');
        $this->assertStringContainsString(PhpSamlReason::WRONG_DESTINATION, html_entity_decode(implode(' ', session('saml2.error_detail')), ENT_QUOTES));
        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_forged_proxy_headers_do_not_help_when_the_destination_is_wrong(): void
    {
        // the identity provider addressed the response to another service: no header can turn it into ours
        config(['saml2.proxyVars' => true]);
        $xml = $this->responseFor('https://other-service.example.org' . $this->acsPath());
        $this->behindTlsProxy();
        $encoded = base64_encode($xml);
        $_POST['SAMLResponse'] = $encoded;

        $this->call('POST', $this->acsPath(), ['SAMLResponse' => $encoded])->assertRedirect('http://localhost/error');

        Event::assertNotDispatched(SignedIn::class);
    }

    // --- another port

    public function test_the_configured_server_port_is_part_of_the_address(): void
    {
        config(['saml2.serverPort' => 8080]);
        $xml = $this->responseFor('http://localhost:8080' . $this->acsPath());
        $this->receiveAt($this->acsPath());
        $encoded = base64_encode($xml);
        $_POST['SAMLResponse'] = $encoded;

        $response = $this->call('POST', $this->acsPath(), ['SAMLResponse' => $encoded]);

        $response->assertRedirect('http://localhost/dashboard');
        Event::assertDispatched(SignedIn::class);
    }

    public function test_a_response_for_the_address_without_the_port_is_refused_when_a_server_port_is_set(): void
    {
        config(['saml2.serverPort' => 8080]);
        $xml = $this->responseFor('http://localhost' . $this->acsPath());
        $this->receiveAt($this->acsPath());
        $encoded = base64_encode($xml);
        $_POST['SAMLResponse'] = $encoded;

        $this->call('POST', $this->acsPath(), ['SAMLResponse' => $encoded])->assertRedirect('http://localhost/error');

        Event::assertNotDispatched(SignedIn::class);
    }

    // --- public URLs in the metadata and in the requests

    public function test_the_public_urls_are_in_the_metadata_and_in_the_login_request(): void
    {
        config([
            'saml2.sp.assertionConsumerService.url' => 'https://portal.example.org/saml2/' . $this->tenant->uuid . '/acs',
            'saml2.sp.singleLogoutService.url' => 'https://portal.example.org/saml2/' . $this->tenant->uuid . '/sls',
        ]);

        $metadata = $this->get('/saml2/' . $this->tenant->uuid . '/metadata')->getContent();
        $login = $this->get('/saml2/' . $this->tenant->uuid . '/login')->headers->get('Location');
        parse_str(parse_url($login, PHP_URL_QUERY), $query);
        $request = gzinflate(base64_decode($query['SAMLRequest']));

        $this->assertStringContainsString('Location="https://portal.example.org/saml2/' . $this->tenant->uuid . '/acs"', $metadata);
        $this->assertStringContainsString('Location="https://portal.example.org/saml2/' . $this->tenant->uuid . '/sls"', $metadata);
        $this->assertStringContainsString('AssertionConsumerServiceURL="https://portal.example.org/saml2/' . $this->tenant->uuid . '/acs"', $request);
    }

    // --- attributes

    /** The values of an attribute of the user of the (only) login. */
    private function attribute(string $name): ?array
    {
        return Event::dispatched(SignedIn::class)->first()[0]->getSaml2User()->getAttribute($name);
    }

    public function test_an_attribute_can_have_several_values(): void
    {
        $xml = $this->samlResponseXml('jdoe', [
            'encrypt' => false,
            'assertionTransform' => fn (string $assertion) => str_replace(
                '</saml:AttributeStatement>',
                '<saml:Attribute Name="memberOf" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">'
                    . '<saml:AttributeValue xsi:type="xs:string">staff</saml:AttributeValue>'
                    . '<saml:AttributeValue xsi:type="xs:string">admins</saml:AttributeValue>'
                    . '</saml:Attribute></saml:AttributeStatement>',
                $assertion
            ),
        ]);

        $this->sendAcs($xml)->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['staff', 'admins'], $this->attribute('memberOf'));
    }

    private function responseWithRepeatedAttribute(): string
    {
        return $this->samlResponseXml('jdoe', [
            'encrypt' => false,
            'assertionTransform' => fn (string $assertion) => str_replace(
                '</saml:AttributeStatement>',
                '<saml:Attribute Name="uid" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">'
                    . '<saml:AttributeValue xsi:type="xs:string">second</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>',
                $assertion
            ),
        ]);
    }

    public function test_a_repeated_attribute_name_is_refused_by_default(): void
    {
        $response = $this->sendAcs($this->responseWithRepeatedAttribute());

        $response->assertRedirect('http://localhost/error');
        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_a_repeated_attribute_name_is_merged_when_the_option_allows_it(): void
    {
        config(['saml2.security.allowRepeatAttributeName' => true]);
        $this->sendAcs($this->responseWithRepeatedAttribute())->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['jdoe', 'second'], $this->attribute('uid'));
    }

    // --- encrypted name id

    public function test_a_plain_name_id_is_refused_when_it_has_to_be_encrypted(): void
    {
        config(['saml2.security.wantNameIdEncrypted' => true]);

        $this->sendAcs($this->samlResponseXml('jdoe', ['encrypt' => false]))->assertRedirect('http://localhost/error');

        Event::assertNotDispatched(SignedIn::class);
    }
}
