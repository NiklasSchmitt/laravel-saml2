<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use NiklasSchmitt\Saml2\Events\SignedIn;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\Support\PhpSamlReason;
use NiklasSchmitt\Saml2\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The assertion consumer service: php-saml validates real (generated) responses, nothing is mocked. Only a response
 * that is signed by the identity provider of the tenant, addressed to the service provider and still valid may fire
 * SignedIn; every other one must end in a redirect to the error route without the event.
 */
class AcsTest extends TestCase
{
    private const UID = 'jdoe';

    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();
        Event::fake([SignedIn::class]);
    }

    private function acs(string $xml, array $extra = []): TestResponse
    {
        return $this->postAcs($this->tenant->uuid, $xml, $extra);
    }

    /** Asserts that the response was refused for the given reason: error redirect, flashed error, no event. */
    private function assertRefused(TestResponse $response, string $reason): void
    {
        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error', ['invalid_response']);
        $this->assertStringContainsString(
            $reason,
            html_entity_decode(implode(' ', session('saml2.error_detail') ?? []), ENT_QUOTES),
            'refused, but for another reason'
        );
        Event::assertNotDispatched(SignedIn::class);
    }

    // --- a valid response

    public function test_a_valid_response_fires_signed_in_with_the_user(): void
    {
        $this->acs($this->samlResponseXml(self::UID))->assertRedirect('http://localhost/dashboard');

        Event::assertDispatched(SignedIn::class, function (SignedIn $event) {
            $user = $event->getSaml2User();

            return $user->getUserId() === self::UID
                && $user->getAttribute('uid') === [self::UID]
                && $user->getAttribute('mail') === [self::UID . '@example.org']
                && $user->getTenant()->is($this->tenant)
                && $event->getAuth()->getTenant()->is($this->tenant);
        });
    }

    public function test_the_relay_state_of_the_tenant_is_the_target_without_a_relay_state_in_the_request(): void
    {
        $this->tenant->forceFill(['relay_state_url' => 'http://localhost/start'])->save();

        $this->acs($this->samlResponseXml(self::UID))->assertRedirect('http://localhost/start');
    }

    public function test_the_login_returns_to_the_page_the_user_came_from(): void
    {
        $this->acs($this->samlResponseXml(self::UID), ['RelayState' => 'http://localhost/profile'])
            ->assertRedirect('http://localhost/profile');
    }

    #[DataProvider('foreignRelayStates')]
    public function test_the_login_does_not_return_to_another_site(string $relayState): void
    {
        $response = $this->acs($this->samlResponseXml(self::UID), ['RelayState' => $relayState]);

        Event::assertDispatched(SignedIn::class);
        $location = $response->headers->get('Location');
        $this->assertStringNotContainsString('evil.example', $location);
        $this->assertSame('localhost', parse_url($location, PHP_URL_HOST));
    }

    public static function foreignRelayStates(): array
    {
        return [
            'other host' => ['https://evil.example/phish'],
            'protocol relative' => ['//evil.example/phish'],
            'user info' => ['https://localhost@evil.example/phish'],
            'backslash' => ['https://localhost\\@evil.example/phish'],
            'javascript' => ['javascript:alert(1)'],
        ];
    }

    // --- responses that must not log anybody in

    public function test_a_response_that_is_not_signed_is_refused(): void
    {
        $this->assertRefused($this->acs($this->samlResponseXml(self::UID, ['sign' => null])), PhpSamlReason::NO_SIGNATURE);
    }

    public function test_a_response_signed_by_somebody_else_is_refused(): void
    {
        $this->assertRefused($this->acs($this->samlResponseXml(self::UID, ['sign' => 'attacker'])), PhpSamlReason::SIGNATURE_INVALID);
    }

    public function test_a_response_that_was_changed_after_signing_is_refused(): void
    {
        $signed = $this->samlResponseXml(self::UID);
        $xml = preg_replace('/(<samlp:Response[^>]*\sID=")[^"]+/', '${1}_forged', $signed, 1);
        $this->assertNotSame($signed, $xml, 'the response was changed');

        $this->assertRefused($this->acs($xml), PhpSamlReason::REFERENCE_URI_AMBIGUOUS);
    }

    public function test_the_user_can_not_be_exchanged_in_a_signed_response(): void
    {
        // the assertion is readable (no encryption): the signature has to protect the name id
        config(['saml2.security.wantAssertionsEncrypted' => false]);

        $xml = $this->samlResponseXml('victim', [
            'afterSigning' => fn (string $signed) => str_replace('>victim<', '>' . self::UID . '<', $signed),
            'encrypt' => false,
        ]);
        $this->assertStringContainsString('>' . self::UID . '<', $xml, 'the name id was exchanged');

        $this->assertRefused($this->acs($xml), PhpSamlReason::REFERENCE_INVALID);
    }

    public function test_the_same_response_without_changes_is_accepted_without_the_encryption_option(): void
    {
        // the counterpart of the test above: only the exchange makes it fail, not the missing encryption
        config(['saml2.security.wantAssertionsEncrypted' => false]);

        $this->acs($this->samlResponseXml(self::UID, ['encrypt' => false]))->assertRedirect('http://localhost/dashboard');

        Event::assertDispatched(SignedIn::class);
    }

    public function test_an_expired_response_is_refused(): void
    {
        $xml = $this->samlResponseXml(self::UID, ['notBefore' => time() - 7200, 'notOnOrAfter' => time() - 3600]);

        $this->assertRefused($this->acs($xml), PhpSamlReason::EXPIRED);
    }

    public function test_a_response_that_is_not_yet_valid_is_refused(): void
    {
        $xml = $this->samlResponseXml(self::UID, ['notBefore' => time() + 3600, 'notOnOrAfter' => time() + 7200]);

        $this->assertRefused($this->acs($xml), PhpSamlReason::NOT_YET_VALID);
    }

    public function test_a_response_for_another_service_is_refused(): void
    {
        $xml = $this->samlResponseXml(self::UID, ['audience' => 'https://other-service.example.org/saml2/metadata']);

        $this->assertRefused($this->acs($xml), PhpSamlReason::INVALID_AUDIENCE);
    }

    public function test_a_response_from_another_identity_provider_is_refused(): void
    {
        $this->assertRefused($this->acs($this->samlResponseXml(self::UID, ['issuer' => 'https://evil.example/idp'])), PhpSamlReason::INVALID_ISSUER);
    }

    public function test_the_identity_provider_of_the_tenant_decides(): void
    {
        $this->tenant->forceFill(['idp_entity_id' => 'https://other-idp.example.org/idp'])->save();

        $this->assertRefused($this->acs($this->samlResponseXml(self::UID)), PhpSamlReason::INVALID_ISSUER);
    }

    public function test_an_assertion_that_is_not_encrypted_is_refused_when_encryption_is_required(): void
    {
        $this->assertRefused($this->acs($this->samlResponseXml(self::UID, ['encrypt' => false])), PhpSamlReason::NOT_ENCRYPTED);
    }

    public function test_an_assertion_encrypted_for_somebody_else_is_an_error_not_a_crash(): void
    {
        $xml = $this->samlResponseXml(self::UID);
        config(['saml2.sp.privateKey' => \OneLogin\Saml2\Utils::formatPrivateKey(self::samlKeyPair('attacker')['key'], false)]);

        // php-saml throws when it can not decrypt: the package turns it into an error redirect
        $response = $this->acs($xml);

        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error', ['invalid_response']);
        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_a_request_without_response_is_an_error_not_a_crash(): void
    {
        unset($_POST['SAMLResponse']);

        $response = $this->post('/saml2/' . $this->tenant->uuid . '/acs', []);

        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error', ['invalid_response']);
        Event::assertNotDispatched(SignedIn::class);
    }

    #[DataProvider('garbage')]
    public function test_garbage_instead_of_a_response_is_refused(string $content): void
    {
        $_POST['SAMLResponse'] = $content;

        $response = $this->post('/saml2/' . $this->tenant->uuid . '/acs', ['SAMLResponse' => $content]);

        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error');
        Event::assertNotDispatched(SignedIn::class);
    }

    public static function garbage(): array
    {
        return [
            'base64 of broken xml' => [base64_encode('<samlp:Response><unclosed>')],
            'base64 of text' => [base64_encode('not a saml response')],
            'empty' => [''],
            'text' => ['not a saml response'],
        ];
    }

    // --- the tenant

    public function test_an_unknown_tenant_is_not_found(): void
    {
        $this->postAcs('00000000-0000-4000-8000-000000000000', $this->samlResponseXml(self::UID))->assertNotFound();

        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_a_deleted_tenant_is_not_found(): void
    {
        $this->tenant->delete();

        $this->acs($this->samlResponseXml(self::UID))->assertNotFound();

        Event::assertNotDispatched(SignedIn::class);
    }

    public function test_the_acs_accepts_only_post(): void
    {
        $this->get('/saml2/' . $this->tenant->uuid . '/acs')->assertStatus(405);
    }
}
