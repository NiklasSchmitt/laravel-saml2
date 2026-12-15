<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use NiklasSchmitt\Saml2\Events\SignedIn;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\Support\PhpSamlReason;
use NiklasSchmitt\Saml2\Tests\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Known attacks on SAML service providers, run against real (generated) responses and php-saml itself: XML signature
 * wrapping, NameID tampering, XML entity attacks, weak algorithms, wrong recipients and status codes, clock skew.
 * Whatever the attacker sends, the result must be a refusal (error redirect, no SignedIn) or at least never a login
 * as another user.
 */
class AcsAttackTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        // readable assertions: the attacks below change the XML (encryption would hide it from the attacker anyway)
        config(['saml2.security.wantAssertionsEncrypted' => false]);
        $this->tenant = $this->createTenant();
        Event::fake([SignedIn::class]);
    }

    private function acs(string $xml): TestResponse
    {
        return $this->postAcs($this->tenant->uuid, $xml);
    }

    private function assertRefused(TestResponse $response, string $reason = ''): void
    {
        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error');
        Event::assertNotDispatched(SignedIn::class);

        if ($reason !== '') {
            $this->assertStringContainsString(
                $reason,
                html_entity_decode(implode(' ', session('saml2.error_detail') ?? []), ENT_QUOTES),
                'refused, but for another reason'
            );
        }
    }

    /** The name ids of every login that went through. */
    private function loggedInAs(): array
    {
        $names = [];

        Event::assertDispatched(SignedIn::class, function (SignedIn $event) use (&$names) {
            $names[] = $event->getSaml2User()->getUserId();

            return true;
        });

        return $names;
    }

    // --- XML signature wrapping: the signature stays valid, the content that is read is another one

    public function test_a_second_unsigned_assertion_for_another_user_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', [
            'afterSigning' => function (string $signed) {
                // the attacker adds an assertion for "admin" next to the signed one
                preg_match('~<saml:Assertion\b.*</saml:Assertion>~s', $signed, $match);
                $forged = str_replace('>victim<', '>admin<', $match[0]);
                $forged = preg_replace('~<ds:Signature.*</ds:Signature>~s', '', $forged);

                return str_replace($match[0], $forged . $match[0], $signed);
            },
            'encrypt' => false,
            'signAssertion' => 'idp',
            'sign' => null,
        ]);
        $this->assertStringContainsString('>admin<', $xml);

        $this->assertRefused($this->acs($xml));
    }

    public function test_an_assertion_wrapped_into_an_extension_element_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'afterSigning' => function (string $signed) {
                // classic wrapping: the signed assertion is moved into an element that is not evaluated and a forged
                // assertion for "admin" takes its place
                preg_match('~<saml:Assertion\b.*</saml:Assertion>~s', $signed, $match);
                $forged = str_replace('>victim<', '>admin<', $match[0]);
                $forged = preg_replace('~<ds:Signature.*</ds:Signature>~s', '', $forged);

                return str_replace($match[0], $forged . '<samlp:Extensions>' . $match[0] . '</samlp:Extensions>', $signed);
            },
        ]);

        $this->assertRefused($this->acs($xml));
    }

    public function test_a_response_with_two_assertions_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'responseTransform' => function (string $response) {
                preg_match('~<saml:Assertion\b.*</saml:Assertion>~s', $response, $match);

                return str_replace($match[0], $match[0] . str_replace('>victim<', '>admin<', $match[0]), $response);
            },
        ]);

        $this->assertRefused($this->acs($xml), PhpSamlReason::MORE_THAN_ONE_ASSERTION);
    }

    // --- the name id

    public function test_a_comment_in_the_name_id_does_not_cut_the_user_name(): void
    {
        // the identity provider signs the name id of an account of the attacker at "attacker.test"; the comment
        // splits the text: a parser that reads only the first text node sees "victim@example.org"
        $xml = $this->samlResponseXml('x', [
            'encrypt' => false,
            'nameId' => 'victim@example.org<!---->.attacker.test',
        ]);

        $this->acs($xml)->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['victim@example.org.attacker.test'], $this->loggedInAs(), 'the whole text, not the part before the comment');
    }

    public function test_a_response_without_a_name_id_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'assertionTransform' => fn (string $assertion) => preg_replace('~<saml:NameID\b.*?</saml:NameID>~s', '', $assertion),
        ]);

        // php-saml throws: the package turns it into an error redirect
        $this->assertRefused($this->acs($xml));
        $this->assertSame(['invalid_response'], session('saml2.error'));
    }

    // --- XML entities

    public function test_a_doctype_with_an_external_entity_is_refused_and_leaks_nothing(): void
    {
        $xml = $this->samlResponseXml('victim', ['encrypt' => false, 'sign' => null]);
        $xml = str_replace(
            '<samlp:Response ',
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><samlp:Response ',
            $xml
        );
        $xml = str_replace('<?xml version="1.0" encoding="UTF-8"?>', '<?xml version="1.0" encoding="UTF-8"?>', $xml);
        $xml = str_replace('<saml:Issuer>' . self::IDP_ENTITY_ID, '<saml:Issuer>&xxe;' . self::IDP_ENTITY_ID, $xml);

        $response = $this->acs($xml);

        $this->assertRefused($response);
        $this->assertStringNotContainsString('root:', json_encode(session()->all()), 'the file was not read');
        $this->assertStringNotContainsString('root:', (string) $response->getContent());
    }

    public function test_an_entity_expansion_bomb_is_refused(): void
    {
        $bomb = '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
            . '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>';
        $xml = str_replace('<samlp:Response ', $bomb . '<samlp:Response ', $this->samlResponseXml('victim', ['encrypt' => false, 'sign' => null]));

        $this->assertRefused($this->acs($xml));
    }

    // --- weak or unexpected algorithms

    public function test_a_sha1_signature_is_accepted_because_php_saml_has_no_option_to_reject_it(): void
    {
        // Characterization, not a wish: php-saml 4.3 validates SHA-1 signatures and offers no setting to refuse them.
        // The identity provider has to sign with SHA-256 (see the security notes). If php-saml starts rejecting
        // SHA-1, this test fails: update it and the notes then.
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'signAlgorithm' => XMLSecurityKey::RSA_SHA1,
            'digestAlgorithm' => XMLSecurityDSig::SHA1,
        ]);
        $this->assertStringContainsString('rsa-sha1', $xml);

        $this->acs($xml)->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['victim'], $this->loggedInAs());
    }

    public function test_a_response_signed_with_sha256_is_accepted(): void
    {
        $this->acs($this->samlResponseXml('victim', ['encrypt' => false]))->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['victim'], $this->loggedInAs());
    }

    // --- recipient, destination, status

    public function test_a_response_for_another_destination_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'responseTransform' => fn (string $response) => str_replace(
                '<samlp:Response ',
                '<samlp:Response Destination="https://other-service.example.org/acs" ',
                $response
            ),
        ]);

        $this->assertRefused($this->acs($xml), PhpSamlReason::WRONG_DESTINATION);
    }

    public function test_a_response_for_this_destination_is_accepted(): void
    {
        // the counterpart: only the wrong address makes the test above fail
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'responseTransform' => fn (string $response) => str_replace(
                '<samlp:Response ',
                '<samlp:Response Destination="http://localhost/saml2/' . self::TENANT_UUID . '/acs" ',
                $response
            ),
        ]);

        $this->acs($xml)->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['victim'], $this->loggedInAs());
    }

    public function test_a_response_that_is_not_a_success_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'responseTransform' => fn (string $response) => str_replace(
                'urn:oasis:names:tc:SAML:2.0:status:Success',
                'urn:oasis:names:tc:SAML:2.0:status:Responder',
                $response
            ),
        ]);

        $this->assertRefused($this->acs($xml), PhpSamlReason::STATUS_NOT_SUCCESS);
    }

    public function test_a_response_for_this_recipient_is_accepted(): void
    {
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'assertionTransform' => fn (string $assertion) => str_replace(
                '<saml:SubjectConfirmationData ',
                '<saml:SubjectConfirmationData Recipient="http://localhost/saml2/' . self::TENANT_UUID . '/acs" ',
                $assertion
            ),
        ]);

        $this->acs($xml)->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['victim'], $this->loggedInAs());
    }

    public function test_a_response_for_another_recipient_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', [
            'encrypt' => false,
            'assertionTransform' => fn (string $assertion) => str_replace(
                '<saml:SubjectConfirmationData ',
                '<saml:SubjectConfirmationData Recipient="https://other-service.example.org/acs" ',
                $assertion
            ),
        ]);

        $this->assertRefused($this->acs($xml), PhpSamlReason::NO_SUBJECT_CONFIRMATION);
    }

    // --- what has to be signed

    public function test_a_signed_response_is_refused_when_the_assertion_has_to_be_signed(): void
    {
        config(['saml2.security.wantAssertionsSigned' => true]);

        $this->assertRefused($this->acs($this->samlResponseXml('victim', ['encrypt' => false])), PhpSamlReason::ASSERTION_NOT_SIGNED);
    }

    public function test_a_signed_assertion_is_accepted_when_the_assertion_has_to_be_signed(): void
    {
        config(['saml2.security.wantAssertionsSigned' => true]);

        $this->acs($this->samlResponseXml('victim', ['encrypt' => false, 'signAssertion' => 'idp', 'sign' => null]))
            ->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['victim'], $this->loggedInAs());
    }

    public function test_an_assertion_signed_by_somebody_else_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', ['encrypt' => false, 'signAssertion' => 'attacker', 'sign' => null]);

        $this->assertRefused($this->acs($xml), PhpSamlReason::SIGNATURE_INVALID);
    }

    public function test_a_response_signed_by_the_identity_provider_with_a_forged_assertion_signature_is_refused(): void
    {
        // the response is signed correctly, the assertion inside carries a signature of the attacker
        $xml = $this->samlResponseXml('victim', ['encrypt' => false, 'signAssertion' => 'attacker']);

        $this->assertRefused($this->acs($xml));
    }

    // --- time (php-saml allows a clock drift of 2 minutes)

    public function test_a_response_that_expired_a_moment_ago_is_still_accepted(): void
    {
        $xml = $this->samlResponseXml('victim', ['encrypt' => false, 'notBefore' => time() - 600, 'notOnOrAfter' => time() - 30]);

        $this->acs($xml)->assertRedirect('http://localhost/dashboard');

        $this->assertSame(['victim'], $this->loggedInAs());
    }

    public function test_a_response_that_expired_beyond_the_clock_drift_is_refused(): void
    {
        $xml = $this->samlResponseXml('victim', ['encrypt' => false, 'notBefore' => time() - 900, 'notOnOrAfter' => time() - 300]);

        $this->assertRefused($this->acs($xml), PhpSamlReason::EXPIRED);
    }

    // --- replay

    public function test_a_replayed_response_is_not_blocked_by_the_package_but_the_message_id_allows_it(): void
    {
        // SAML wants a response to be used once. php-saml and this package keep no record of the ids: the application
        // does it with the id of the message (SignedIn -> getAuth()->getLastMessageId()). This test documents that.
        $xml = $this->samlResponseXml('victim', ['encrypt' => false]);

        $this->acs($xml)->assertRedirect('http://localhost/dashboard');
        $this->acs($xml)->assertRedirect('http://localhost/dashboard');

        $ids = Event::dispatched(SignedIn::class)->map(fn (array $arguments) => $arguments[0]->getAuth()->getLastMessageId())->all();
        $this->assertCount(2, $ids);
        $this->assertNotEmpty($ids[0]);
        $this->assertSame($ids[0], $ids[1], 'the same message has the same id: an application can refuse the second one');
    }
}
