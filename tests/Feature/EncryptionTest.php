<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use NiklasSchmitt\Saml2\Events\SignedIn;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Encrypted assertions and name ids with the algorithms identity providers use, decrypted by php-saml with the
 * private key of the service provider.
 */
class EncryptionTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();
        Event::fake([SignedIn::class]);
    }

    private function acs(string $xml): TestResponse
    {
        return $this->postAcs($this->tenant->uuid, $xml);
    }

    private function loggedInAs(): array
    {
        return Event::dispatched(SignedIn::class)->map(fn (array $arguments) => $arguments[0]->getSaml2User()->getUserId())->values()->all();
    }

    #[DataProvider('dataEncryptionAlgorithms')]
    public function test_an_assertion_encrypted_with_the_algorithm_is_decrypted(string $algorithm): void
    {
        $this->acs($this->samlResponseXml('jdoe', ['encryptionAlgorithm' => $algorithm]))->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['jdoe'], $this->loggedInAs());
    }

    public static function dataEncryptionAlgorithms(): array
    {
        return [
            'AES-128-CBC' => [XMLSecurityKey::AES128_CBC],
            'AES-192-CBC' => [XMLSecurityKey::AES192_CBC],
            'AES-256-CBC' => [XMLSecurityKey::AES256_CBC],
            'AES-128-GCM' => [XMLSecurityKey::AES128_GCM],
            'AES-256-GCM' => [XMLSecurityKey::AES256_GCM],
        ];
    }

    public function test_an_assertion_with_the_key_wrapped_by_rsa_oaep_is_decrypted(): void
    {
        $this->acs($this->samlResponseXml('jdoe', ['keyTransportAlgorithm' => XMLSecurityKey::RSA_OAEP_MGF1P]))
            ->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['jdoe'], $this->loggedInAs());
    }

    public function test_an_assertion_with_the_key_wrapped_by_rsa_1_5_is_refused_or_decrypted_but_never_a_crash(): void
    {
        // RSA 1.5 key transport is vulnerable (Bleichenbacher): xmlseclibs 3.1 disables it unless asked for. Either way the
        // user gets an answer (a login or the error page), not an exception page.
        $response = $this->acs($this->samlResponseXml('jdoe', ['keyTransportAlgorithm' => XMLSecurityKey::RSA_1_5]));

        $response->assertRedirect();
        $this->assertContains($response->headers->get('Location'), ['http://localhost/dashboard', 'http://localhost/error']);
    }

    public function test_an_encrypted_name_id_in_an_encrypted_assertion_is_decrypted(): void
    {
        // Shibboleth (encryptAssertions + encryptNameIds) encrypts both. php-saml up to 4.3 could not read it (the
        // symmetric key was handed to Utils::decryptElement(), "Algorithm mismatch"); php-saml 4.6 can.
        foreach ([false, true] as $required) {
            config(['saml2.security.wantNameIdEncrypted' => $required]);

            $this->acs($this->samlResponseXml('jdoe', ['encryptNameId' => true]))->assertRedirect('http://localhost/dashboard');

            $this->assertContains('jdoe', $this->loggedInAs());
        }
    }

    public function test_an_encrypted_name_id_is_decrypted_when_it_has_to_be_encrypted(): void
    {
        // the assertion itself is readable (signed), only the name id is encrypted: this works
        config(['saml2.security.wantNameIdEncrypted' => true, 'saml2.security.wantAssertionsEncrypted' => false]);

        $this->acs($this->samlResponseXml('jdoe', ['encrypt' => false, 'encryptNameId' => true]))->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['jdoe'], $this->loggedInAs());
    }

    public function test_an_encrypted_name_id_in_a_readable_assertion_is_decrypted(): void
    {
        config(['saml2.security.wantAssertionsEncrypted' => false]);

        $this->acs($this->samlResponseXml('jdoe', ['encrypt' => false, 'encryptNameId' => true]))->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['jdoe'], $this->loggedInAs());
    }

    public function test_a_name_id_that_is_not_encrypted_is_refused_when_it_has_to_be_encrypted(): void
    {
        config(['saml2.security.wantNameIdEncrypted' => true]);

        $this->acs($this->samlResponseXml('jdoe'))->assertRedirect('http://localhost/error');

        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_an_assertion_encrypted_for_the_attacker_key_is_refused_even_when_the_signature_is_valid(): void
    {
        $xml = $this->samlResponseXml('jdoe');
        config(['saml2.sp.privateKey' => \OneLogin\Saml2\Utils::formatPrivateKey(self::samlKeyPair('attacker')['key'], false)]);

        $this->acs($xml)->assertRedirect('http://localhost/error');

        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_a_tampered_encrypted_assertion_is_refused(): void
    {
        // flipping bytes in the ciphertext must not give a login (and not an error page either)
        $xml = $this->samlResponseXml('jdoe', [
            'afterSigning' => function (string $signed) {
                return preg_replace_callback(
                    '~(<xenc:CipherValue>)([^<]{40,})(</xenc:CipherValue>)~',
                    fn (array $m) => $m[1] . strrev($m[2]) . $m[3],
                    $signed,
                    -1
                );
            },
        ]);

        $this->acs($xml)->assertRedirect('http://localhost/error');

        Event::assertNotDispatched(SignedIn::class);
    }
}
