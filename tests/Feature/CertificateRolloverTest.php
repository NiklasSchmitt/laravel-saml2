<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use NiklasSchmitt\Saml2\Events\SignedIn;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\Support\PhpSamlReason;
use NiklasSchmitt\Saml2\Tests\TestCase;
use OneLogin\Saml2\Auth as OneLoginAuth;
use OneLogin\Saml2\Utils;

/**
 * An identity provider replaces its signing certificate. A tenant stores ONE certificate (idp_x509_cert), so a response
 * signed with the new key is refused until the tenant is updated: there is no overlap in which both are valid. php-saml
 * can do it (idp.x509certMulti); the package does not hand that on yet (see the open points of the project).
 */
class CertificateRolloverTest extends TestCase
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

    public function test_a_response_signed_with_the_new_key_of_the_identity_provider_is_refused_until_the_tenant_is_updated(): void
    {
        $response = $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => 'idp-new']));

        $response->assertRedirect('http://localhost/error');
        $this->assertStringContainsString(PhpSamlReason::SIGNATURE_INVALID, html_entity_decode(implode(' ', session('saml2.error_detail')), ENT_QUOTES));
        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_after_updating_the_certificate_the_old_key_stops_working(): void
    {
        $this->tenant->forceFill(['idp_x509_cert' => Utils::formatCert(self::samlKeyPair('idp-new')['cert'], false)])->save();

        $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => 'idp-new']))
            ->assertRedirect('http://localhost/dashboard');
        $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => 'idp']))
            ->assertRedirect('http://localhost/error');

        $this->assertCount(1, Event::dispatched(SignedIn::class));
    }

    /** php-saml with both certificates configured, the way a rollover would be set up. */
    private function authWithBothCertificates(): OneLoginAuth
    {
        $settings = config('saml2');
        $settings['idp'] = [
            'entityId' => self::IDP_ENTITY_ID,
            'singleSignOnService' => ['url' => self::IDP_LOGIN_URL],
            'singleLogoutService' => ['url' => self::IDP_LOGOUT_URL],
            'x509certMulti' => ['signing' => [
                Utils::formatCert(self::samlKeyPair('idp')['cert'], false),
                Utils::formatCert(self::samlKeyPair('idp-new')['cert'], false),
            ]],
        ];
        $settings['sp']['assertionConsumerService']['url'] = 'http://localhost/saml2/' . $this->tenant->uuid . '/acs';
        $settings['sp']['singleLogoutService']['url'] = 'http://localhost/saml2/' . $this->tenant->uuid . '/sls';

        return new OneLoginAuth($settings);
    }

    public function test_php_saml_accepts_the_old_and_the_new_key_when_both_certificates_are_configured(): void
    {
        $this->receiveAt('/saml2/' . $this->tenant->uuid . '/acs');

        foreach (['idp', 'idp-new'] as $signer) {
            $_POST['SAMLResponse'] = base64_encode($this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => $signer]));
            $auth = $this->authWithBothCertificates();

            $auth->processResponse();

            $this->assertSame([], $auth->getErrors(), $signer);
            $this->assertTrue($auth->isAuthenticated(), $signer);
        }
    }

    public function test_php_saml_with_both_certificates_still_refuses_a_stranger(): void
    {
        $this->receiveAt('/saml2/' . $this->tenant->uuid . '/acs');
        $_POST['SAMLResponse'] = base64_encode($this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => 'attacker']));
        $auth = $this->authWithBothCertificates();

        $auth->processResponse();

        $this->assertNotSame([], $auth->getErrors());
        $this->assertFalse($auth->isAuthenticated());
    }
}
