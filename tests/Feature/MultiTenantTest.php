<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use NiklasSchmitt\Saml2\Events\SignedIn;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;
use OneLogin\Saml2\Utils;

/**
 * Two tenants, each with its own identity provider (own entity id, own signing key). A message that one identity
 * provider signed must only ever log somebody in through the tenant of that identity provider: the tenant comes from
 * the URL (the attacker chooses it), the identity provider from the database.
 */
class MultiTenantTest extends TestCase
{
    private const UUID_B = '0197a8d0-0000-7000-8000-00000000000b';
    private const ISSUER_B = 'https://idp-b.example.org/idp';

    private Tenant $a;

    private Tenant $b;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        config(['saml2.security.wantAssertionsEncrypted' => false]);

        $this->a = $this->createTenant(['key' => 'a', 'relay_state_url' => 'http://localhost/a-home']);
        $this->b = $this->createTenant([
            'key' => 'b',
            'uuid' => self::UUID_B,
            'idp_entity_id' => self::ISSUER_B,
            'idp_login_url' => 'https://idp-b.example.org/sso',
            'idp_logout_url' => 'https://idp-b.example.org/slo',
            'idp_x509_cert' => Utils::formatCert(self::samlKeyPair('idpb')['cert'], false),
            'name_id_format' => 'emailAddress',
            'relay_state_url' => 'http://localhost/b-home',
        ]);
        Event::fake([SignedIn::class]);
    }

    /** A response of the identity provider of tenant A (the default one of the helper). */
    private function responseOfA(string $uid = 'alice'): string
    {
        return $this->samlResponseXml($uid, ['encrypt' => false]);
    }

    /** A response of the identity provider of tenant B. */
    private function responseOfB(string $uid = 'bob'): string
    {
        return $this->samlResponseXml($uid, ['encrypt' => false, 'issuer' => self::ISSUER_B, 'sign' => 'idpb']);
    }

    private function acs(Tenant $tenant, string $xml): TestResponse
    {
        return $this->postAcs($tenant->uuid, $xml);
    }

    /** @return list<array{string, string}> the user id and the tenant uuid of every login */
    private function logins(): array
    {
        return Event::dispatched(SignedIn::class)
            ->map(fn (array $arguments) => [$arguments[0]->getSaml2User()->getUserId(), $arguments[0]->getSaml2User()->getTenant()->uuid])
            ->values()
            ->all();
    }

    // --- each identity provider logs in through its own tenant

    public function test_each_tenant_accepts_the_response_of_its_own_identity_provider(): void
    {
        $this->acs($this->a, $this->responseOfA())->assertRedirect('http://localhost/a-home');
        $this->acs($this->b, $this->responseOfB())->assertRedirect('http://localhost/b-home');

        $this->assertSame([['alice', $this->a->uuid], ['bob', $this->b->uuid]], $this->logins());
    }

    public function test_the_second_request_is_handled_with_the_settings_of_its_own_tenant(): void
    {
        // the container binds the builder's objects per request: nothing of tenant A may be left for tenant B
        $this->acs($this->a, $this->responseOfA('first'));
        $this->acs($this->b, $this->responseOfB('second'));
        $this->acs($this->a, $this->responseOfA('third'));

        $this->assertSame(
            [['first', $this->a->uuid], ['second', $this->b->uuid], ['third', $this->a->uuid]],
            $this->logins()
        );
    }

    // --- a response of one identity provider through the other tenant

    public function test_a_response_of_the_identity_provider_of_a_is_refused_by_tenant_b(): void
    {
        $response = $this->acs($this->b, $this->responseOfA());

        $response->assertRedirect('http://localhost/error');
        $this->assertSame([], $this->logins());
    }

    public function test_a_response_of_the_identity_provider_of_b_is_refused_by_tenant_a(): void
    {
        $response = $this->acs($this->a, $this->responseOfB());

        $response->assertRedirect('http://localhost/error');
        $this->assertSame([], $this->logins());
    }

    public function test_the_issuer_of_a_cannot_be_claimed_by_the_signing_key_of_b(): void
    {
        // tenant A trusts the entity id of A and the key of A: B's key with A's entity id is neither
        $xml = $this->samlResponseXml('mallory', ['encrypt' => false, 'sign' => 'idpb']);

        $this->assertSame('http://localhost/error', $this->acs($this->a, $xml)->headers->get('Location'));
        $this->assertSame([], $this->logins());
    }

    public function test_the_issuer_of_b_cannot_be_claimed_by_the_signing_key_of_a(): void
    {
        $xml = $this->samlResponseXml('mallory', ['encrypt' => false, 'issuer' => self::ISSUER_B, 'sign' => 'idp']);

        $this->assertSame('http://localhost/error', $this->acs($this->b, $xml)->headers->get('Location'));
        $this->assertSame([], $this->logins());
    }

    public function test_a_refused_response_for_one_tenant_does_not_log_in_through_the_other(): void
    {
        $this->acs($this->b, $this->responseOfA('alice'));
        $this->acs($this->a, $this->responseOfA('alice'))->assertRedirect('http://localhost/a-home');

        $this->assertSame([['alice', $this->a->uuid]], $this->logins());
    }

    // --- deleting or changing one tenant

    public function test_deleting_a_tenant_does_not_affect_the_other(): void
    {
        $this->a->delete();

        $this->acs($this->a, $this->responseOfA())->assertNotFound();
        $this->acs($this->b, $this->responseOfB())->assertRedirect('http://localhost/b-home');

        $this->assertSame([['bob', $this->b->uuid]], $this->logins());
    }

    public function test_changing_the_certificate_of_one_tenant_does_not_affect_the_other(): void
    {
        $this->b->forceFill(['idp_x509_cert' => Utils::formatCert(self::samlKeyPair('attacker')['cert'], false)])->save();

        $this->acs($this->b, $this->responseOfB())->assertRedirect('http://localhost/error');
        $this->acs($this->a, $this->responseOfA())->assertRedirect('http://localhost/a-home');
    }

    // --- everything else that belongs to a tenant

    public function test_each_tenant_sends_the_user_to_its_own_identity_provider(): void
    {
        $this->assertStringStartsWith('https://idp.example.org/saml2/sso?', $this->get('/saml2/' . $this->a->uuid . '/login')->headers->get('Location'));
        $this->assertStringStartsWith('https://idp-b.example.org/sso?', $this->get('/saml2/' . $this->b->uuid . '/login')->headers->get('Location'));
    }

    public function test_each_tenant_asks_for_its_own_name_id_format(): void
    {
        $request = function (Tenant $tenant): string {
            parse_str(parse_url($this->get('/saml2/' . $tenant->uuid . '/login')->headers->get('Location'), PHP_URL_QUERY), $query);

            return gzinflate(base64_decode($query['SAMLRequest']));
        };

        $this->assertStringContainsString('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $request($this->a));
        $this->assertStringContainsString('urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', $request($this->b));
    }

    public function test_each_tenant_has_its_own_urls_in_the_metadata(): void
    {
        config(['saml2.sp.entityId' => '']);

        $a = $this->get('/saml2/' . $this->a->uuid . '/metadata')->getContent();
        $b = $this->get('/saml2/' . $this->b->uuid . '/metadata')->getContent();

        $this->assertStringContainsString('/saml2/' . $this->a->uuid . '/acs', $a);
        $this->assertStringNotContainsString($this->b->uuid, $a);
        $this->assertStringContainsString('/saml2/' . $this->b->uuid . '/acs', $b);
        $this->assertStringNotContainsString($this->a->uuid, $b);
        $this->assertStringContainsString('entityID="http://localhost/saml2/' . $this->a->uuid . '/metadata"', $a);
        $this->assertStringContainsString('entityID="http://localhost/saml2/' . $this->b->uuid . '/metadata"', $b);
    }

    public function test_a_logout_request_of_the_other_identity_provider_is_refused(): void
    {
        $xml = str_replace(self::IDP_ENTITY_ID, self::ISSUER_B, $this->logoutRequestXml('alice'));

        $response = $this->getSls($this->a->uuid, $xml);

        $response->assertRedirect('http://localhost/error');
    }

    public function test_the_uuid_decides_not_the_key(): void
    {
        // a tenant is addressed by its uuid; its key (a label for the console) is no way in
        $this->postAcs('a', $this->responseOfA())->assertNotFound();
        $this->postAcs('b', $this->responseOfB())->assertNotFound();

        $this->assertSame([], $this->logins());
    }
}
