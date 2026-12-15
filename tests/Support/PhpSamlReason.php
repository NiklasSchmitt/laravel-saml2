<?php

namespace NiklasSchmitt\Saml2\Tests\Support;

/**
 * The reasons php-saml gives (Auth::getLastErrorReason()) when it refuses a message, as far as a test needs them to tell
 * one refusal from another. They are the wording of php-saml 4.6 (xmlseclibs 4): they live here and nowhere else, so that a php-saml
 * update that rewords a message is one edit in this file, not a hunt through the tests. Where a test only needs "was
 * refused" it does not use them.
 */
final class PhpSamlReason
{
    public const NO_SIGNATURE = 'No Signature found';
    public const SIGNATURE_INVALID = 'Signature validation failed';
    public const REFERENCE_URI_AMBIGUOUS = 'Reference URI identifies multiple nodes';
    public const REFERENCE_INVALID = 'Reference validation failed';
    public const EXPIRED = 'expired';
    public const NOT_YET_VALID = 'not yet valid';
    public const INVALID_AUDIENCE = 'Invalid audience';
    public const INVALID_ISSUER = 'Invalid issuer';
    public const NOT_ENCRYPTED = 'not encrypted';
    public const MORE_THAN_ONE_ASSERTION = 'must contain 1 assertion';
    public const WRONG_DESTINATION = 'instead of';
    public const STATUS_NOT_SUCCESS = 'status code';
    public const NO_SUBJECT_CONFIRMATION = 'SubjectConfirmation was not found';
    public const ASSERTION_NOT_SIGNED = 'Assertion of the Response is not signed';
}
