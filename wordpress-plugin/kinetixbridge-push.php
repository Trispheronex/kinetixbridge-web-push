<?php
/**
 * Plugin Name: KinetixBridge Web Push & Unsold Ad-Gap Recovery
 * Plugin URI: https://kinetixbridge.com/docs
 * Description: Open-auditable W3C VAPID Web Push and unsold ad-gap recovery with SHA-384 Subresource Integrity, canonical notification-only Service Worker, and GDPR/CCPA/GPC controls.
 * Version: 1.3.6
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author: Trispheronex Engineering
 * Author URI: https://kinetixbridge.com
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: kinetixbridge-push
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'KINETIXBRIDGE_VERSION', '1.3.6' );
define( 'KINETIXBRIDGE_SDK_URL', 'https://kinetixbridge.com/sdk-v1.3.6.js' );
define( 'KINETIXBRIDGE_SDK_SRI', 'sha384-+WPbItuaIxteyJnOfWDqPjQr+gLnCXCwfYw2tpQw4NTyyA7/MMhKP9tu66uPBMaq' );
define( 'KINETIXBRIDGE_SW_SHA256', '8415854231fd105d4f3c140b206ef60018a799e87a17df9e3096497ac2bfdff6' );

function kinetixbridge_canonical_sw_source() {
    return <<<'KBSW'
'use strict';
function isEnumeratedClickRoute(pathname, search) {
  const prefix = '/v1/public/click/';
  if (!pathname.startsWith(prefix) || pathname.length <= prefix.length || pathname.length > 96 || search !== '') {
    return false;
  }
  for (let i = prefix.length; i < pathname.length; i++) {
    const c = pathname.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95;
    if (!ok) { return false; }
  }
  return true;
}

self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', function (event) {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch (_e) {
    payload = { title: 'Update', body: event.data ? event.data.text() : '' };
  }
  const title = String(payload.title || 'Notification').slice(0, 120);
  const options = {
    body: String(payload.body || '').slice(0, 240),
    icon: (typeof payload.icon === 'string' && payload.icon.startsWith('https://') && payload.icon.indexOf('\\') === -1) ? payload.icon : undefined,
    data: { click_path: typeof payload.click_path === 'string' ? payload.click_path : '/' }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  const rawPath = (event.notification.data && event.notification.data.click_path) ? String(event.notification.data.click_path).trim() : '/';
  let safeTarget = self.location.origin + '/';
  try {
    if (rawPath.indexOf('\\') === -1 && rawPath.indexOf('\0') === -1 && rawPath.indexOf('/..') === -1) {
      if (rawPath.startsWith('/') && !rawPath.startsWith('//')) {
        const candidate = new URL(rawPath, self.location.origin);
        if (candidate.protocol === 'https:' && candidate.origin === self.location.origin && candidate.username === '' && candidate.password === '' && candidate.pathname.indexOf('/..') === -1) {
          safeTarget = candidate.href;
        }
      } else {
        const parsed = new URL(rawPath);
        if (parsed.protocol === 'https:' && parsed.username === '' && parsed.password === '' && parsed.pathname.indexOf('/..') === -1) {
          if (parsed.origin === self.location.origin || (parsed.hostname === 'kinetixbridge.com' && isEnumeratedClickRoute(parsed.pathname, parsed.search))) {
            safeTarget = parsed.href;
          }
        }
      }
    }
  } catch (_err) {
    safeTarget = self.location.origin + '/';
  }
  event.waitUntil(self.clients.openWindow(safeTarget));
});
KBSW
    . "\n";
}

function kinetixbridge_activate() {
    $sw_file = ABSPATH . 'sw.js';
    if ( ! file_exists( $sw_file ) && is_writable( ABSPATH ) ) {
        file_put_contents( $sw_file, kinetixbridge_canonical_sw_source() );
    }
}
register_activation_hook( __FILE__, 'kinetixbridge_activate' );

add_action( 'init', function () {
    if ( isset( $_GET['kinetixbridge_sw'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['kinetixbridge_sw'] ) ) ) {
        status_header( 200 );
        header( 'Content-Type: application/javascript; charset=utf-8' );
        header( 'Service-Worker-Allowed: /' );
        header( 'X-Content-Type-Options: nosniff' );
        header( 'Cache-Control: no-cache, must-revalidate' );
        echo kinetixbridge_canonical_sw_source(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        exit;
    }
} );

add_action( 'admin_menu', function () {
    add_options_page(
        'KinetixBridge Web Push',
        'KinetixBridge Push',
        'manage_options',
        'kinetixbridge-push',
        'kinetixbridge_render_settings_page'
    );
} );

add_action( 'admin_init', function () {
    register_setting( 'kinetixbridge_settings', 'kinetixbridge_site_key', array( 'sanitize_callback' => 'sanitize_text_field' ) );
    register_setting( 'kinetixbridge_settings', 'kinetixbridge_mode', array( 'sanitize_callback' => 'sanitize_text_field', 'default' => 'push_prompt' ) );
    register_setting( 'kinetixbridge_settings', 'kinetixbridge_ephemeral', array( 'sanitize_callback' => 'absint', 'default' => 0 ) );
    register_setting( 'kinetixbridge_settings', 'kinetixbridge_consent_required', array( 'sanitize_callback' => 'absint', 'default' => 0 ) );
} );

function kinetixbridge_render_settings_page() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    ?>
    <div class="wrap">
        <h1><?php echo esc_html( 'KinetixBridge Web Push & Ad-Gap Settings (v' . KINETIXBRIDGE_VERSION . ')' ); ?></h1>
        <form method="post" action="options.php">
            <?php settings_fields( 'kinetixbridge_settings' ); ?>
            <table class="form-table" role="presentation">
                <tr>
                    <th scope="row"><label for="kinetixbridge_site_key">Public Site Key</label></th>
                    <td><input name="kinetixbridge_site_key" id="kinetixbridge_site_key" type="text" class="regular-text" value="<?php echo esc_attr( get_option( 'kinetixbridge_site_key', '' ) ); ?>" /></td>
                </tr>
                <tr>
                    <th scope="row"><label for="kinetixbridge_mode">Widget Mode</label></th>
                    <td>
                        <select name="kinetixbridge_mode" id="kinetixbridge_mode">
                            <?php $mode = get_option( 'kinetixbridge_mode', 'push_prompt' ); ?>
                            <option value="push_prompt" <?php selected( $mode, 'push_prompt' ); ?>>Web Push + Unsold Ad-Gap</option>
                            <option value="companion_backfill" <?php selected( $mode, 'companion_backfill' ); ?>>Companion Silent Ad-Gap Only</option>
                            <option value="chat_shield" <?php selected( $mode, 'chat_shield' ); ?>>Utility / Push Only (Zero Ad-Gap)</option>
                        </select>
                    </td>
                </tr>
                <tr>
                    <th scope="row">Ephemeral Session Mode</th>
                    <td><label><input name="kinetixbridge_ephemeral" type="checkbox" value="1" <?php checked( 1, (int) get_option( 'kinetixbridge_ephemeral', 0 ) ); ?> /> Use sessionStorage only (zero persistent localStorage)</label></td>
                </tr>
                <tr>
                    <th scope="row">EU ePrivacy Consent Gate</th>
                    <td><label><input name="kinetixbridge_consent_required" type="checkbox" value="1" <?php checked( 1, (int) get_option( 'kinetixbridge_consent_required', 0 ) ); ?> /> Wait for CMP signal (window.KinetixBridgeConsent = true) before storage or prompt</label></td>
                </tr>
            </table>
            <?php submit_button(); ?>
        </form>
    </div>
    <?php
}

add_action( 'wp_footer', function () {
    $site_key = trim( (string) get_option( 'kinetixbridge_site_key', '' ) );
    if ( '' === $site_key ) {
        return;
    }
    $mode = sanitize_text_field( (string) get_option( 'kinetixbridge_mode', 'push_prompt' ) );
    $ephemeral = (int) get_option( 'kinetixbridge_ephemeral', 0 ) === 1 ? 'true' : 'false';
    $consent_req = (int) get_option( 'kinetixbridge_consent_required', 0 ) === 1 ? 'true' : 'false';
    $root_sw = ABSPATH . 'sw.js';
    $sw_url = ( file_exists( $root_sw ) && hash_file( 'sha256', $root_sw ) === KINETIXBRIDGE_SW_SHA256 )
        ? home_url( '/sw.js' )
        : add_query_arg( 'kinetixbridge_sw', '1', home_url( '/' ) );

    printf(
        '<script async src="%s" integrity="%s" crossorigin="anonymous" data-site-key="%s" data-mode="%s" data-sw-path="%s" data-ephemeral-session="%s" data-consent-required="%s"></script>' . "\n",
        esc_url( KINETIXBRIDGE_SDK_URL ),
        esc_attr( KINETIXBRIDGE_SDK_SRI ),
        esc_attr( $site_key ),
        esc_attr( $mode ),
        esc_url( $sw_url ),
        esc_attr( $ephemeral ),
        esc_attr( $consent_req )
    );
} );
