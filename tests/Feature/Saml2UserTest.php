<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use NiklasSchmitt\Saml2\Events\SignedIn;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Saml2User;
use NiklasSchmitt\Saml2\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The user the listener of SignedIn gets. It is read inside the listener, in a real login flow (a generated, signed
 * response), because it reads the message from the request.
 */
class Saml2UserTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();
    }

    /** Logs in and returns what $inspect made of the user inside the listener. */
    private function login(callable $inspect, array $extra = [], string $uid = 'jdoe'): mixed
    {
        $result = null;
        Event::listen(SignedIn::class, function (SignedIn $event) use ($inspect, &$result) {
            $result = $inspect($event->getSaml2User(), $event);
        });

        $this->postAcs($this->tenant->uuid, $this->samlResponseXml($uid), $extra)->assertRedirect();

        return $result;
    }

    public function test_name_id_user_id_and_session_index(): void
    {
        $values = $this->login(fn (Saml2User $user) => [$user->getUserId(), $user->getNameId(), $user->getSessionIndex()]);

        $this->assertSame('jdoe', $values[0]);
        $this->assertSame('jdoe', $values[1]);
        $this->assertStringStartsWith('_session', $values[2]);
    }

    public function test_the_attributes(): void
    {
        $values = $this->login(fn (Saml2User $user) => [
            $user->getAttributes(),
            $user->getAttribute('mail'),
            $user->getAttribute('missing'),
            $user->getAttributesWithFriendlyName(),
        ]);

        $this->assertSame(['uid' => ['jdoe'], 'mail' => ['jdoe@example.org']], $values[0]);
        $this->assertSame(['jdoe@example.org'], $values[1]);
        $this->assertNull($values[2]);
        $this->assertSame([], $values[3], 'the test attributes have no friendly name');
    }

    public function test_the_raw_assertion_is_the_posted_response(): void
    {
        $xml = $this->samlResponseXml('jdoe');
        $result = null;
        Event::listen(SignedIn::class, function (SignedIn $event) use (&$result) {
            $result = $event->getSaml2User()->getRawSamlAssertion();
        });

        $this->postAcs($this->tenant->uuid, $xml);

        $this->assertSame(base64_encode($xml), $result);
    }

    public function test_the_attributes_can_be_parsed_into_properties(): void
    {
        $values = $this->login(function (Saml2User $user) {
            $user->parseAttributes(['name' => 'uid', 'email' => 'mail', 'ignored' => null, 'unknown' => 'missing']);

            return [
                $user->getParsedAttributes(),
                $user->getParsedAttribute('email'),
                $user->getParsedAttribute('nothing'),
                $user->name,
                $user->nothing,
                isset($user->email),
                isset($user->ignored),
                isset($user->unknown),
            ];
        });

        $this->assertSame(['name' => ['jdoe'], 'email' => ['jdoe@example.org'], 'unknown' => null], $values[0]);
        $this->assertSame(['jdoe@example.org'], $values[1]);
        $this->assertNull($values[2]);
        $this->assertSame(['jdoe'], $values[3]);
        $this->assertNull($values[4]);
        $this->assertTrue($values[5]);
        $this->assertFalse($values[6], 'an attribute without a SAML name is skipped');
        $this->assertTrue($values[7], 'parsed, but the identity provider did not send it');
    }

    public function test_one_attribute_can_be_parsed_without_storing_it(): void
    {
        $values = $this->login(fn (Saml2User $user) => [
            $user->parseUserAttribute('uid'),
            $user->parseUserAttribute(null, 'name'),
            $user->parseUserAttribute('uid', 'name'),
            $user->getParsedAttributes(),
        ]);

        $this->assertSame(['jdoe'], $values[0]);
        $this->assertNull($values[1]);
        $this->assertSame(['jdoe'], $values[2]);
        $this->assertSame(['name' => ['jdoe']], $values[3]);
    }

    public function test_the_tenant_of_the_user_can_be_changed(): void
    {
        $other = $this->createTenant(['uuid' => '0197a8d0-0000-7000-8000-000000000002']);

        $values = $this->login(function (Saml2User $user) use ($other) {
            $before = $user->getTenant()->uuid;
            $user->setTenant($other);

            return [$before, $user->getTenant()->uuid];
        });

        $this->assertSame([$this->tenant->uuid, $other->uuid], $values);
    }

    // --- the intended URL: the RelayState, if it stays on this site

    #[DataProvider('relayStates')]
    public function test_the_intended_url(?string $relayState, ?string $expected): void
    {
        $url = $this->login(fn (Saml2User $user) => $user->getIntendedUrl(), $relayState === null ? [] : ['RelayState' => $relayState]);

        $this->assertSame($expected, $url);
    }

    public static function relayStates(): array
    {
        return [
            'none' => [null, null],
            'empty' => ['', null],
            'a page of this site' => ['http://localhost/profile', 'http://localhost/profile'],
            'a path' => ['/profile', '/profile'],
            'another site' => ['https://evil.example/phish', null],
            'protocol relative' => ['//evil.example/phish', null],
            'user info' => ['https://localhost@evil.example/phish', null],
        ];
    }

    public function test_the_acs_url_itself_is_not_a_target(): void
    {
        $url = $this->login(fn (Saml2User $user) => $user->getIntendedUrl(), ['RelayState' => 'http://localhost/saml2/' . $this->tenant->uuid . '/acs']);

        $this->assertNull($url, 'redirecting to the ACS would loop');
    }

    public function test_the_relay_state_must_be_a_string(): void
    {
        $url = $this->login(fn (Saml2User $user) => $user->getIntendedUrl(), ['RelayState' => ['http://localhost/a']]);

        $this->assertNull($url);
    }
}
