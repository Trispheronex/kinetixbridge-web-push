<?php
/**
 * Uninstall cleanup for KinetixBridge Web Push & Unsold Ad-Gap Recovery.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
    exit;
}

delete_option( 'kinetixbridge_site_key' );
delete_option( 'kinetixbridge_mode' );
delete_option( 'kinetixbridge_ephemeral' );
delete_option( 'kinetixbridge_consent_required' );
