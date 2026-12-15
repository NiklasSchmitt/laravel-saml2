<?php

declare(strict_types=1);

namespace NiklasSchmitt\Saml2\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletes;

/**
 * Class Tenant
 *
 * @property int $id
 * @property string $uuid
 * @property string|null $key
 * @property string $idp_entity_id
 * @property string $idp_login_url
 * @property string $idp_logout_url
 * @property string $idp_x509_cert
 * @property string|null $idp_x509_cert_next
 * @property string|null $relay_state_url
 * @property string $name_id_format
 * @property array<int|string, string> $metadata
 * @property \Carbon\Carbon $created_at
 * @property \Carbon\Carbon $updated_at
 * @property \Carbon\Carbon|null $deleted_at
 *
 * @package NiklasSchmitt\Saml2\Models
 */
class Tenant extends Model
{
    use SoftDeletes;

    /**
     * The database table used by the model.
     *
     * @var string
     */
    protected $table = 'saml2_tenants';

    /**
     * The attributes that are mass assignable.
     *
     * @var list<string>
     */
    protected $fillable = [
        'uuid',
        'key',
        'idp_entity_id',
        'idp_login_url',
        'idp_logout_url',
        'idp_x509_cert',
        'idp_x509_cert_next',
        'relay_state_url',
        'name_id_format',
        'metadata'
    ];

    /**
     * The attributes that should be cast to native types.
     *
     * @var array<string, string>
     */
    protected $casts = [
        'metadata' => 'array',
    ];
}
