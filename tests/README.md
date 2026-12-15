# Tests

The tests run against real SAML messages: `tests/Concerns/BuildsSamlResponses.php` builds signed (and encrypted)
responses with key pairs that are generated for each run, and php-saml validates them. Mocks are used only for edge
cases.

## What is tested

- `tests/Feature/AcsTest.php`, `AcsAttackTest.php`: the login (ACS) against generated, signed/encrypted responses and known
  attacks (signature wrapping, NameID comments, XML entities, wrong recipient/destination/status, clock skew, replay).
- `SlsTest.php`, `SlsSecurityTest.php`: logout requests/responses, signed and unsigned (`wantMessagesSigned`).
- `LoginLogoutTest.php`, `MetadataTest.php`, `OneLoginBuilderTest.php`, `AuthTest.php`, `Saml2UserTest.php`,
  `ResolveTenantTest.php`, `TenantRepositoryTest.php`, `ServiceProviderTest.php`, `Commands/`: the rest of the package.
- `tests/Unit/`: helpers without the framework.

## Run the tests



```bash
composer install
composer test
```

Needs PHP 8.3+ with `openssl`, `dom` and `pdo_sqlite` (the database is in memory). No Docker needed.

## Code coverage (optional, local only)

Coverage needs a PHP extension (PCOV). If your PHP can not load extensions (e.g. the static PHP of Laravel Herd
Lite), use the Docker image in [`docker/Dockerfile`](docker/Dockerfile):

```bash
composer test:coverage
```

This builds the image `saml2-php84-pcov` (PHP + PCOV) and runs the tests in a container with your checkout mounted.

> **The Dockerfile is only a test tool.** It is not part of the package, it is not used to install or run the package
> in an application, and `tests/` is excluded from the Composer dist (`.gitattributes`). You do not need Docker to
> use or to test the package, only to measure coverage if your PHP has no PCOV/Xdebug.

## Mutation testing (optional, local)

[Infection](https://infection.github.io) changes the code on purpose (`>` to `>=`, a removed call, ...) and checks that a test
fails. Line coverage only shows what ran; the mutation score shows what the tests would notice.

```bash
composer test:mutation        # uses the same Docker image as test:coverage
```

The minimum scores are in `infection.json5` (90 %). Some mutants are harmless by nature (the order of `<comment>` tags in console
output, `usleep()` durations, defaults of options that are always set by the merged config); the visibility mutators are
switched off because protected methods are extension points. The report is written to `.infection/` (not committed).

In CI there is no need for the image: set up PHP with PCOV there (e.g. `shivammathur/setup-php` with
`coverage: pcov`) and run `vendor/bin/phpunit --coverage-text`.

The GitHub Actions workflow (`.github/workflows/tests.yml`) runs the tests for PHP 8.3/8.4/8.5 x Laravel 12/13 x
`prefer-lowest`/`prefer-stable`, measures the coverage with PCOV and fails below 95 % line coverage
(`php tests/bin/check-coverage.php coverage.xml 95`), and audits the dependencies.
