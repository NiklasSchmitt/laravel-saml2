<?php

namespace NiklasSchmitt\Saml2\Tests\Feature;

use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use Monolog\Handler\TestHandler;
use Monolog\LogRecord;
use NiklasSchmitt\Saml2\Models\Tenant;
use NiklasSchmitt\Saml2\Tests\Support\PhpSamlReason;
use NiklasSchmitt\Saml2\Tests\TestCase;

/**
 * What the controller writes to the log when a message is refused (real Monolog TestHandler, no mock): the tenant,
 * the reason and the error codes - and what it keeps out of the answer to the user.
 */
class LoggingTest extends TestCase
{
    private Tenant $tenant;

    protected function setUp(): void
    {
        parent::setUp();

        $this->useServiceProviderSettings();
        $this->tenant = $this->createTenant();

        config([
            'logging.default' => 'saml2test',
            'logging.channels.saml2test' => ['driver' => 'monolog', 'handler' => TestHandler::class, 'level' => 'debug'],
        ]);
    }

    /** @return list<LogRecord> */
    private function records(): array
    {
        /** @var TestHandler $handler */
        $handler = Log::channel('saml2test')->getLogger()->getHandlers()[0];

        return $handler->getRecords();
    }

    private function record(string $message): LogRecord
    {
        $found = array_values(array_filter($this->records(), fn (LogRecord $record) => $record->message === $message));
        $this->assertCount(1, $found, 'exactly one "' . $message . '" record');

        return $found[0];
    }

    public function test_a_refused_response_is_logged_with_the_tenant_and_the_reason(): void
    {
        $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['sign' => 'attacker']));

        $detail = $this->record('saml2.error_detail');
        $this->assertSame('ERROR', $detail->level->getName());
        $this->assertSame($this->tenant->uuid, $detail->context['uuid']);
        $this->assertStringContainsString(PhpSamlReason::SIGNATURE_INVALID, $detail->context['error']);

        $errors = $this->record('saml2.error');
        $this->assertSame('ERROR', $errors->level->getName());
        $this->assertSame(['invalid_response'], $errors->context);
    }

    public function test_the_error_codes_are_flashed_for_the_application(): void
    {
        $response = $this->postAcs($this->tenant->uuid, $this->samlResponseXml('jdoe', ['sign' => null]));

        $this->assertSame(['invalid_response'], session('saml2.error'));
        $this->assertStringContainsString(PhpSamlReason::NO_SIGNATURE, html_entity_decode(session('saml2.error_detail')[0], ENT_QUOTES));
        $response->assertRedirect('http://localhost/error');
    }

    public function test_an_exception_of_php_saml_is_logged_but_not_shown_to_the_user(): void
    {
        // php-saml throws when there is no SAMLResponse to read (a decryption error no longer throws since php-saml 4.6:
        // the response is just invalid, see the next test)
        $this->post(URL::route('saml.acs', ['uuid' => $this->tenant->uuid], false), []);

        $exception = $this->record('saml2.exception');
        $this->assertSame('ERROR', $exception->level->getName());
        $this->assertSame($this->tenant->uuid, $exception->context['uuid']);
        $this->assertNotEmpty($exception->context['exception']);
        $this->assertTrue(class_exists($exception->context['exception']) || interface_exists($exception->context['exception']), 'the class of the exception');
        $this->assertNotEmpty($exception->context['message']);

        // the user gets a fixed text, never the message of the exception (it can contain details of the message)
        $this->assertSame(['The SAML message could not be processed.'], session('saml2.error_detail'));
        $this->assertStringNotContainsString($exception->context['message'], json_encode(session('saml2.error_detail')));
    }

    public function test_an_assertion_that_can_not_be_decrypted_is_a_refused_response_not_an_exception(): void
    {
        $xml = $this->samlResponseXml('jdoe');
        config(['saml2.sp.privateKey' => \OneLogin\Saml2\Utils::formatPrivateKey(self::samlKeyPair('attacker')['key'], false)]);

        $response = $this->postAcs($this->tenant->uuid, $xml);

        $response->assertRedirect('http://localhost/error');
        $response->assertSessionHas('saml2.error', ['invalid_response']);
        $this->assertSame([], array_values(array_filter($this->records(), fn (LogRecord $r) => $r->message === 'saml2.exception')));
        $this->assertSame($this->tenant->uuid, $this->record('saml2.error_detail')->context['uuid']);
    }

    public function test_a_logout_request_without_a_message_is_logged_as_an_exception(): void
    {
        $this->get('/saml2/' . $this->tenant->uuid . '/sls');

        $this->assertSame($this->tenant->uuid, $this->record('saml2.exception')->context['uuid']);
        $this->assertSame(['invalid_logout_message'], session('saml2.error'));
        $this->assertSame(['The SAML message could not be processed.'], session('saml2.error_detail'));
    }

    public function test_a_broken_logout_request_is_logged_with_the_reason(): void
    {
        $this->getSls($this->tenant->uuid, '<not-a-logout-request/>');

        $detail = $this->record('saml2.error_detail');
        $this->assertSame($this->tenant->uuid, $detail->context['uuid']);
        $this->assertNotEmpty($detail->context['error']);
        $this->assertSame(['invalid_logout_request'], $this->record('saml2.error')->context);
    }
}
