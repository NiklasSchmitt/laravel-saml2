<?php

declare(strict_types=1);

namespace NiklasSchmitt\Saml2\Repositories;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
use NiklasSchmitt\Saml2\Models\Tenant;

class TenantRepository
{
    /**
     * @return Builder<Tenant>
     */
    public function query(bool $withTrashed = false): Builder
    {
        $query = $this->modelClass()::query();

        if ($withTrashed) {
            $query->withTrashed();
        }

        return $query;
    }

    /**
     * A new tenant (of the model class of the config, not saved).
     *
     * @param array<string, mixed> $attributes
     */
    public function make(array $attributes = []): Tenant
    {
        $class = $this->modelClass();

        return new $class($attributes);
    }

    /**
     * @return class-string<Tenant>
     */
    protected function modelClass(): string
    {
        return config('saml2.tenantModel', Tenant::class);
    }

    /**
     * @return Collection<int, Tenant>
     */
    public function all(bool $withTrashed = true): Collection
    {
        return $this->query($withTrashed)->get();
    }

    /**
     * @return Collection<int, Tenant>
     */
    public function findByAnyIdentifier(int|string $key, bool $withTrashed = true): Collection
    {
        $query = $this->query($withTrashed);

        if (is_int($key)) {
            return $query->where('id', $key)->get();
        }

        // the argument of a console command is always a string: "12" is an ID (or a key that consists of digits)
        if (ctype_digit($key)) {
            return $query->where(fn (Builder $query) => $query->where('id', (int) $key)->orWhere('key', $key))->get();
        }

        return $query->where('key', $key)
            ->orWhere('uuid', $key)
            ->get();
    }

    public function findByKey(string $key, bool $withTrashed = true): ?Tenant
    {
        return $this->query($withTrashed)
            ->where('key', $key)
            ->first();
    }

    public function findById(int $id, bool $withTrashed = true): ?Tenant
    {
        return $this->query($withTrashed)
            ->where('id', $id)
            ->first();
    }

    public function findByUUID(string $uuid, bool $withTrashed = true): ?Tenant
    {
        return $this->query($withTrashed)
            ->where('uuid', $uuid)
            ->first();
    }
}
