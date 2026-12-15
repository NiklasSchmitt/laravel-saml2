<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    /**
     * Run the migrations.
     *
     * The second certificate of the identity provider: it is accepted next to idp_x509_cert while the identity provider
     * replaces its signing certificate (rollover).
     *
     * @return void
     */
    public function up(): void
    {
        Schema::table('saml2_tenants', function (Blueprint $table): void {
            $table->text('idp_x509_cert_next')->nullable();
        });
    }

    /**
     * Reverse the migrations.
     *
     * @return void
     */
    public function down(): void
    {
        Schema::table('saml2_tenants', function (Blueprint $table): void {
            $table->dropColumn('idp_x509_cert_next');
        });
    }
};
