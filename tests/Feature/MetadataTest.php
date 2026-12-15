<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\TestCase;

class MetadataTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();
    }

    private function metadata(): string
    {
        return $this->get('/saml2/' . $this->tenant->uuid . '/metadata')->assertOk()->getContent();
    }

    public function test_the_metadata_describe_the_service_provider(): void
    {
        $response = $this->get('/saml2/' . $this->tenant->uuid . '/metadata');

        $response->assertOk();
        $this->assertStringStartsWith('text/xml', $response->headers->get('Content-Type'));
        $xml = simplexml_load_string($response->getContent());
        $this->assertNotFalse($xml, 'valid XML');
        $this->assertSame(self::SP_ENTITY_ID, (string) $xml['entityID']);
        $this->assertStringContainsString('AuthnRequestsSigned="true"', $response->getContent());
        $this->assertStringContainsString('/saml2/' . $this->tenant->uuid . '/acs', $response->getContent());
        $this->assertStringContainsString('/saml2/' . $this->tenant->uuid . '/sls', $response->getContent());
    }

    public function test_the_entity_id_defaults_to_the_metadata_route_of_the_tenant(): void
    {
        config(['saml2.sp.entityId' => '']);

        $this->assertStringContainsString('entityID="http://localhost/saml2/' . $this->tenant->uuid . '/metadata"', $this->metadata());
    }

    public function test_the_urls_can_be_configured(): void
    {
        config([
            'saml2.sp.assertionConsumerService.url' => 'https://public.example.org/acs',
            'saml2.sp.singleLogoutService.url' => 'https://public.example.org/sls',
        ]);

        $content = $this->metadata();

        $this->assertStringContainsString('Location="https://public.example.org/acs"', $content);
        $this->assertStringContainsString('Location="https://public.example.org/sls"', $content);
    }

    public function test_the_validity_can_be_configured(): void
    {
        config(['saml2.metadata.validUntil' => 2052377687, 'saml2.metadata.cacheDuration' => 86400]);

        $content = $this->metadata();

        $this->assertStringContainsString('validUntil="' . gmdate('Y-m-d\TH:i:s\Z', 2052377687) . '"', $content);
        $this->assertStringContainsString('cacheDuration="PT86400S"', $content);
    }

    public function test_the_metadata_never_contain_the_private_key(): void
    {
        $content = $this->metadata();

        $this->assertStringNotContainsString('PRIVATE KEY', $content);
        $this->assertStringNotContainsString(str_replace(["\r", "\n"], '', substr(self::samlKeyPair('sp')['key'], 40, 60)), $content);
    }

    public function test_the_metadata_contain_the_certificate_of_the_service_provider(): void
    {
        $certificate = str_replace(["\r", "\n", '-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----'], '', self::samlKeyPair('sp')['cert']);

        $this->assertStringContainsString($certificate, $this->metadata());
    }

    public function test_the_metadata_of_an_unknown_tenant_are_not_found(): void
    {
        $this->get('/saml2/00000000-0000-4000-8000-000000000000/metadata')->assertNotFound();
    }
}
