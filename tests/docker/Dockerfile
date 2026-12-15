# ------------------------------------------------------------------------------------------------------------
# ONLY FOR RUNNING THE TESTS (code coverage). NOT part of the package and NOT for production.
#
# This image is never used to run an application or to install the package. It exists for one reason: measuring
# the code coverage of the unit/feature tests locally. Coverage needs a PHP extension (PCOV), and PHP builds that
# can not load extensions (e.g. the static binary of Laravel Herd Lite) can not provide it.
#
# The image is PHP + PCOV and nothing else: the source code and `vendor/` are mounted from your checkout when the
# tests run (see tests/README.md or `composer test:coverage`), nothing is copied into the image.
#
# Not needed for the normal test run (`composer test`) and not needed in CI (set up PHP with PCOV there).
# `tests/` is excluded from the Composer dist by .gitattributes, so this file is not shipped to users.
# ------------------------------------------------------------------------------------------------------------
ARG PHP_VERSION=8.4
FROM php:${PHP_VERSION}-cli-bookworm

# PCOV is built with the PHP build tools, which are removed again afterwards to keep the image small.
RUN apt-get update \
 && apt-get install -y --no-install-recommends $PHPIZE_DEPS \
 && pecl install pcov \
 && docker-php-ext-enable pcov \
 && apt-get purge -y --auto-remove $PHPIZE_DEPS \
 && rm -rf /var/lib/apt/lists/* /tmp/pear

WORKDIR /app
