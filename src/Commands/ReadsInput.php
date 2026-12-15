<?php

namespace NiklasSchmitt\Saml2\Commands;

use NiklasSchmitt\Saml2\Models\Tenant;

/**
 * Trait ReadsInput
 *
 * The options and arguments of a console command are typed as "array|bool|string|null" by Laravel: these methods give
 * the value that the commands need.
 *
 * @package NiklasSchmitt\Saml2\Commands
 */
trait ReadsInput
{
    /**
     * The value of an option, or null if the option is not given or empty.
     */
    protected function stringOption(string $name): ?string
    {
        $value = $this->option($name);

        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * The value of an argument as a string.
     */
    protected function stringArgument(string $name): string
    {
        $value = $this->argument($name);

        // (a command that is called from code can get an int)
        return is_string($value) || is_int($value) ? (string) $value : '';
    }

    /**
     * The tenant of the argument "id" (also a deleted one). Reports it if there is none, e.g. for "abc".
     */
    protected function tenantOfIdArgument(): ?Tenant
    {
        $id = $this->stringArgument('id');

        if (!ctype_digit($id) || !$tenant = $this->tenants->findById((int) $id)) {
            $this->error('Cannot find a tenant #' . $id);

            return null;
        }

        return $tenant;
    }
}
