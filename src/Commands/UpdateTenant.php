<?php

namespace NiklasSchmitt\Saml2\Commands;

use NiklasSchmitt\Saml2\Helpers\ConsoleHelper;
use NiklasSchmitt\Saml2\Repositories\TenantRepository;

/**
 * Class UpdateTenant
 *
 * @package NiklasSchmitt\Saml2\Commands
 */
class UpdateTenant extends \Illuminate\Console\Command
{
    use RendersTenants, ValidatesInput, ReadsInput;

    /**
     * The options that remove a value, and the option that sets it.
     */
    private const CLEARABLE = [
        'clear-key' => 'key',
        'clear-relayStateUrl' => 'relayStateUrl',
        'clear-metadata' => 'metadata',
        'clear-x509certNext' => 'x509certNext',
    ];

    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'saml2:update-tenant {id}
                            { --k|key= : A tenant custom key }
                            { --entityId= : IdP Issuer URL }
                            { --loginUrl= : IdP Sign on URL }
                            { --logoutUrl= : IdP Logout URL }
                            { --relayStateUrl= : Redirection URL after successful login }
                            { --nameIdFormat= : Name ID Format ("persistent" by default) }
                            { --x509cert= : x509 certificate (base64) }
                            { --x509certNext= : Second x509 certificate (base64), accepted next to the first one while the IdP replaces its certificate }
                            { --metadata= : A custom metadata (replaces the current one) }
                            { --clear-key : Remove the key }
                            { --clear-relayStateUrl : Remove the relay state URL }
                            { --clear-metadata : Remove the custom metadata }
                            { --clear-x509certNext : Remove the second x509 certificate }
                            { --promote-x509certNext : Make the second x509 certificate the (only) certificate, after the IdP has replaced its certificate }';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Update a Tenant entity (relying identity provider)';

    /**
     * @var TenantRepository
     */
    protected $tenants;

    /**
     * DeleteTenant constructor.
     *
     * @param TenantRepository $tenants
     */
    public function __construct(TenantRepository $tenants)
    {
        $this->tenants = $tenants;

        parent::__construct();
    }

    /**
     * Execute the console command.
     *
     * @return void
     */
    public function handle()
    {
        if(!$tenant = $this->tenantOfIdArgument()) {
            return;
        }

        // an option and the option that removes the same value exclude each other
        foreach (self::CLEARABLE as $clear => $option) {
            if ($this->option($clear) && $this->stringOption($option) !== null) {
                $this->error("--{$option} and --{$clear} cannot be used together.");
                return;
            }
        }

        $updates = array_filter([
            'key' => $this->stringOption('key'),
            'idp_entity_id' => $this->stringOption('entityId'),
            'idp_login_url' => $this->stringOption('loginUrl'),
            'idp_logout_url' => $this->stringOption('logoutUrl'),
            'idp_x509_cert' => $this->stringOption('x509cert'),
            'idp_x509_cert_next' => $this->stringOption('x509certNext'),
            'relay_state_url' => $this->stringOption('relayStateUrl'),
            'metadata' => ConsoleHelper::stringToArray($this->stringOption('metadata'))
        ]);

        if ($this->option('clear-key')) {
            $updates['key'] = null;
        }

        if ($this->option('clear-relayStateUrl')) {
            $updates['relay_state_url'] = null;
        }

        if ($this->option('clear-metadata')) {
            $updates['metadata'] = [];
        }

        if ($this->option('clear-x509certNext')) {
            $updates['idp_x509_cert_next'] = null;
        }

        if ($this->option('promote-x509certNext')) {
            if (isset($updates['idp_x509_cert']) || array_key_exists('idp_x509_cert_next', $updates)) {
                $this->error('--promote-x509certNext cannot be combined with --x509cert, --x509certNext or --clear-x509certNext.');
                return;
            }

            if (!$tenant->idp_x509_cert_next) {
                $this->error('The tenant #' . $tenant->id . ' has no second certificate to promote.');
                return;
            }

            $updates['idp_x509_cert'] = $tenant->idp_x509_cert_next;
            $updates['idp_x509_cert_next'] = null;
        }

        if ($this->option('nameIdFormat') !== null) {
            if (!$nameIdFormat = $this->resolveNameIdFormat()) {
                return;
            }

            $updates['name_id_format'] = $nameIdFormat;
        }

        $tenant->update($updates);

        if(!$tenant->save()) {
            $this->error('Tenant cannot be saved.');
            return;
        }

        $this->info("The tenant #{$tenant->id} ({$tenant->uuid}) was successfully updated.");

        $this->renderTenantCredentials($tenant);

        $this->output->newLine();
    }
}
