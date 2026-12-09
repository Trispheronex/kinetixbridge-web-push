<?php
/**
 * Plugin Name: KinetixBridge Web Push & Unsold Ad-Gap Recovery
 * Plugin URI: https://kinetixbridge.com/docs
 * Description: Open-auditable W3C VAPID Web Push and unsold ad-gap recovery with SHA-384 Subresource Integrity, canonical notification-only Service Worker, and GDPR/CCPA/GPC controls.
 * Version: 1.3.6
 * Requires at least: 6.4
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
define( 'KINETIXBRIDGE_API_ORIGIN', 'https://kinetixbridge.com' );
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

function kinetixbridge_register_query_vars( $vars ) {
    $vars[] = 'kinetixbridge_sw';
    return $vars;
}
add_filter( 'query_vars', 'kinetixbridge_register_query_vars' );

function kinetixbridge_maybe_serve_sw( $wp ) {
    if ( isset( $wp->query_vars['kinetixbridge_sw'] ) && '1' === (string) $wp->query_vars['kinetixbridge_sw'] ) {
        status_header( 200 );
        header( 'Content-Type: application/javascript; charset=utf-8' );
        header( 'Service-Worker-Allowed: /' );
        header( 'X-Content-Type-Options: nosniff' );
        header( 'Cache-Control: no-cache, must-revalidate' );
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static canonical W3C Service Worker JavaScript source.
        echo kinetixbridge_canonical_sw_source();
        exit;
    }
}
add_action( 'parse_request', 'kinetixbridge_maybe_serve_sw' );

function kinetixbridge_add_admin_menu() {
    add_options_page(
        esc_html__( 'KinetixBridge Web Push', 'kinetixbridge-push' ),
        esc_html__( 'KinetixBridge Push', 'kinetixbridge-push' ),
        'manage_options',
        'kinetixbridge-push',
        'kinetixbridge_render_settings_page'
    );
}
add_action( 'admin_menu', 'kinetixbridge_add_admin_menu' );

function kinetixbridge_sanitize_mode( $value ) {
    $clean   = sanitize_text_field( (string) $value );
    $allowed = array( 'push_prompt', 'companion_backfill', 'chat_shield' );
    return in_array( $clean, $allowed, true ) ? $clean : 'push_prompt';
}

function kinetixbridge_register_settings() {
    register_setting(
        'kinetixbridge_settings',
        'kinetixbridge_site_key',
        array(
            'type'              => 'string',
            'sanitize_callback' => 'sanitize_text_field',
            'default'           => '',
        )
    );
    register_setting(
        'kinetixbridge_settings',
        'kinetixbridge_mode',
        array(
            'type'              => 'string',
            'sanitize_callback' => 'kinetixbridge_sanitize_mode',
            'default'           => 'push_prompt',
        )
    );
    register_setting(
        'kinetixbridge_settings',
        'kinetixbridge_ephemeral',
        array(
            'type'              => 'integer',
            'sanitize_callback' => 'absint',
            'default'           => 0,
        )
    );
    register_setting(
        'kinetixbridge_settings',
        'kinetixbridge_consent_required',
        array(
            'type'              => 'integer',
            'sanitize_callback' => 'absint',
            'default'           => 0,
        )
    );
}
add_action( 'admin_init', 'kinetixbridge_register_settings' );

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
                    <th scope="row"><label for="kinetixbridge_site_key"><?php esc_html_e( 'Public Site Key', 'kinetixbridge-push' ); ?></label></th>
                    <td><input name="kinetixbridge_site_key" id="kinetixbridge_site_key" type="text" class="regular-text" value="<?php echo esc_attr( (string) get_option( 'kinetixbridge_site_key', '' ) ); ?>" /></td>
                </tr>
                <tr>
                    <th scope="row"><label for="kinetixbridge_mode"><?php esc_html_e( 'Widget Mode', 'kinetixbridge-push' ); ?></label></th>
                    <td>
                        <select name="kinetixbridge_mode" id="kinetixbridge_mode">
                            <?php $mode = kinetixbridge_sanitize_mode( get_option( 'kinetixbridge_mode', 'push_prompt' ) ); ?>
                            <option value="push_prompt" <?php selected( $mode, 'push_prompt' ); ?>><?php esc_html_e( 'Web Push + Unsold Ad-Gap', 'kinetixbridge-push' ); ?></option>
                            <option value="companion_backfill" <?php selected( $mode, 'companion_backfill' ); ?>><?php esc_html_e( 'Companion Silent Ad-Gap Only', 'kinetixbridge-push' ); ?></option>
                            <option value="chat_shield" <?php selected( $mode, 'chat_shield' ); ?>><?php esc_html_e( 'Utility / Push Only (Zero Ad-Gap)', 'kinetixbridge-push' ); ?></option>
                        </select>
                    </td>
                </tr>
                <tr>
                    <th scope="row"><?php esc_html_e( 'Ephemeral Session Mode', 'kinetixbridge-push' ); ?></th>
                    <td><label><input name="kinetixbridge_ephemeral" type="checkbox" value="1" <?php checked( 1, (int) get_option( 'kinetixbridge_ephemeral', 0 ) ); ?> /> <?php esc_html_e( 'Use sessionStorage only (zero persistent localStorage)', 'kinetixbridge-push' ); ?></label></td>
                </tr>
                <tr>
                    <th scope="row"><?php esc_html_e( 'EU ePrivacy Consent Gate', 'kinetixbridge-push' ); ?></th>
                    <td><label><input name="kinetixbridge_consent_required" type="checkbox" value="1" <?php checked( 1, (int) get_option( 'kinetixbridge_consent_required', 0 ) ); ?> /> <?php esc_html_e( 'Wait for CMP signal (window.KinetixBridgeConsent = true) before storage or prompt', 'kinetixbridge-push' ); ?></label></td>
                </tr>
            </table>
            <?php submit_button(); ?>
        </form>
    </div>
    <?php
}

function kinetixbridge_enqueue_scripts() {
    if ( is_admin() ) {
        return;
    }
    $site_key = trim( (string) get_option( 'kinetixbridge_site_key', '' ) );
    if ( '' === $site_key ) {
        return;
    }
    wp_enqueue_script(
        'kinetixbridge-sdk',
        plugin_dir_url( __FILE__ ) . 'assets/js/sdk-v' . KINETIXBRIDGE_VERSION . '.js',
        array(),
        KINETIXBRIDGE_VERSION,
        array(
            'strategy'  => 'async',
            'in_footer' => true,
        )
    );
}
add_action( 'wp_enqueue_scripts', 'kinetixbridge_enqueue_scripts' );

function kinetixbridge_filter_script_tag( $tag, $handle ) {
    if ( 'kinetixbridge-sdk' !== $handle ) {
        return $tag;
    }
    $site_key = trim( (string) get_option( 'kinetixbridge_site_key', '' ) );
    if ( '' === $site_key ) {
        return $tag;
    }
    $mode        = kinetixbridge_sanitize_mode( get_option( 'kinetixbridge_mode', 'push_prompt' ) );
    $ephemeral   = 1 === (int) get_option( 'kinetixbridge_ephemeral', 0 ) ? 'true' : 'false';
    $consent_req = 1 === (int) get_option( 'kinetixbridge_consent_required', 0 ) ? 'true' : 'false';
    $root_sw     = ABSPATH . 'sw.js';
    $sw_url      = ( is_readable( $root_sw ) && hash_file( 'sha256', $root_sw ) === KINETIXBRIDGE_SW_SHA256 )
        ? home_url( '/sw.js' )
        : add_query_arg( 'kinetixbridge_sw', '1', home_url( '/' ) );

    $extra_attrs = sprintf(
        ' integrity="%s" crossorigin="anonymous" data-api-origin="%s" data-site-key="%s" data-mode="%s" data-sw-path="%s" data-ephemeral-session="%s" data-consent-required="%s" src=',
        esc_attr( KINETIXBRIDGE_SDK_SRI ),
        esc_url( KINETIXBRIDGE_API_ORIGIN ),
        esc_attr( $site_key ),
        esc_attr( $mode ),
        esc_url( $sw_url ),
        esc_attr( $ephemeral ),
        esc_attr( $consent_req )
    );
    return str_replace( ' src=', $extra_attrs, $tag );
}
add_filter( 'script_loader_tag', 'kinetixbridge_filter_script_tag', 10, 2 );
