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
 * An identity provider replaces its signing certificate. A tenant has the certificate (idp_x509_cert) and an optional
 * second one (idp_x509_cert_next): while both are set, a response signed with either key is accepted (php-saml
 * idp.x509certMulti), so the identity provider can switch without a gap. Without the second certificate a response
 * signed with the new key is refused.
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

    private function setNextCertificate(): void
    {
        $this->tenant->forceFill(['idp_x509_cert_next' => Utils::formatCert(self::samlKeyPair('idp-new')['cert'], false)])->save();
    }

    public function test_with_a_second_certificate_the_old_and_the_new_key_are_accepted(): void
    {
        $this->setNextCertificate();

        foreach (['idp', 'idp-new'] as $signer) {
            $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => $signer]))
                ->assertRedirect('http://localhost/dashboard');
        }

        $this->assertCount(2, Event::dispatched(SignedIn::class));
    }

    public function test_with_a_second_certificate_a_stranger_is_still_refused(): void
    {
        $this->setNextCertificate();

        $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => 'attacker']))
            ->assertRedirect('http://localhost/error');

        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_the_whole_rollover_with_the_commands(): void
    {
        $id = $this->tenant->id;
        $accepted = fn (string $signer): bool => $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => $signer]))
            ->headers->get('Location') === 'http://localhost/dashboard';

        // 1. before: only the old key
        $this->assertTrue($accepted('idp'));
        $this->assertFalse($accepted('idp-new'));

        // 2. the new certificate is added: both keys work
        $this->artisan('saml2:update-tenant', ['id' => $id, '--x509certNext' => Utils::formatCert(self::samlKeyPair('idp-new')['cert'], false)])->assertExitCode(0);
        $this->assertTrue($accepted('idp'));
        $this->assertTrue($accepted('idp-new'));

        // 3. the identity provider has switched: the new certificate becomes the only one, the old key stops working
        $this->artisan('saml2:update-tenant', ['id' => $id, '--promote-x509certNext' => true])->assertExitCode(0);
        $this->assertTrue($accepted('idp-new'));
        $this->assertFalse($accepted('idp'));
        $this->assertNull($this->tenant->refresh()->idp_x509_cert_next);
    }

    public function test_the_old_certificate_can_be_dropped_without_promoting_the_new_one(): void
    {
        // the identity provider did not switch after all: the second certificate is removed, the old key stays valid
        $this->setNextCertificate();
        $this->artisan('saml2:update-tenant', ['id' => $this->tenant->id, '--clear-x509certNext' => true])->assertExitCode(0);

        $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => 'idp-new']))->assertRedirect('http://localhost/error');
        $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['encrypt' => false, 'sign' => 'idp']))->assertRedirect('http://localhost/dashboard');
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
