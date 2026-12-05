<?php
/*
Plugin Name: KinetixBridge Web Push & Ad-Gap
Plugin URI: https://kinetixbridge.com/security
Description: Open-auditable W3C VAPID Web Push notifications and optional unsold Ad-Gap recovery. SHA-384 Subresource Integrity (SRI) pinned SDK and byte-identical notification-only Service Worker (/sw.js).
Version: 1.3.3
Requires at least: 5.8
Requires PHP: 7.4
Author: KinetixBridge Engineering (Trispheronex)
Author URI: https://kinetixbridge.com/
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html
*/

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// Byte-for-byte identical canonical Service Worker matching https://kinetixbridge.com/sw.js (SHA-256: e14274dbabdd18aa31735621f45e99b613cd845400320f5175cf799e9a730591)
function kinetixbridge_canonical_sw_source() {
    return <<<'KINETIX_CANONICAL_SW'
'use strict';
// KinetixBridge Canonical Notification-Only Service Worker (v1.3.3)
// AUDIT INVARIANTS: Notification-only worker — zero network interception, zero external script loading, zero cookie access.
const EDGE_ORIGIN = "https://kinetixbridge.com";

self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', function (event) {
  let payload = { title: 'Update', body: '', icon: null, image: null, data: {} };
  if (event.data) {
    try {
      payload = Object.assign(payload, event.data.json());
    } catch (err) {
      payload.body = event.data.text();
    }
  }
  const opts = {
    body: payload.body || '',
    data: payload.data || {},
    renotify: false
  };
  if (payload.icon) opts.icon = payload.icon;
  if (payload.image) opts.image = payload.image;
  event.waitUntil(self.registration.showNotification(payload.title || 'Notification', opts));
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  const data = event.notification.data || {};
  const rawPath = data.click_path || '/';
  let targetUrl = EDGE_ORIGIN;
  try {
    targetUrl = rawPath.startsWith('http://') || rawPath.startsWith('https://')
      ? rawPath
      : new URL(rawPath, EDGE_ORIGIN).href;
  } catch (err) {
    targetUrl = EDGE_ORIGIN;
  }
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (winClients) {
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      if (winClients.length > 0 && 'focus' in winClients[0]) {
        winClients[0].navigate(targetUrl);
        return winClients[0].focus();
      }
    })
  );
});
KINETIX_CANONICAL_SW
    . "\n";
}

function kinetixbridge_activate_plugin() {
    $sw_file = ABSPATH . 'sw.js';
    if ( ! file_exists( $sw_file ) && is_writable( ABSPATH ) ) {
        @file_put_contents( $sw_file, kinetixbridge_canonical_sw_source() );
    }
}
register_activation_hook( __FILE__, 'kinetixbridge_activate_plugin' );

function kinetixbridge_register_settings() {
    register_setting( 'kinetixbridge_settings_group', 'kinetixbridge_site_key', array(
        'type'              => 'string',
        'sanitize_callback' => 'sanitize_text_field',
        'default'           => '',
    ) );
    register_setting( 'kinetixbridge_settings_group', 'kinetixbridge_auto_prompt', array(
        'type'              => 'string',
        'sanitize_callback' => 'sanitize_text_field',
        'default'           => 'true',
    ) );
    register_setting( 'kinetixbridge_settings_group', 'kinetixbridge_ephemeral_session', array(
        'type'              => 'string',
        'sanitize_callback' => 'sanitize_text_field',
        'default'           => 'false',
    ) );
}
add_action( 'admin_init', 'kinetixbridge_register_settings' );

function kinetixbridge_admin_menu() {
    add_options_page(
        'KinetixBridge Web Push',
        'KinetixBridge Push',
        'manage_options',
        'kinetixbridge-push',
        'kinetixbridge_render_settings_page'
    );
}
add_action( 'admin_menu', 'kinetixbridge_admin_menu' );

function kinetixbridge_render_settings_page() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    $site_key  = get_option( 'kinetixbridge_site_key', '' );
    $auto_prm  = get_option( 'kinetixbridge_auto_prompt', 'true' );
    $ephemeral = get_option( 'kinetixbridge_ephemeral_session', 'false' );
    ?>
    <div class="wrap">
        <h1>KinetixBridge Web Push &amp; Unsold Ad-Gap (v1.3.3)</h1>
        <p>Enter only your public <code>pub_...</code> Site Key from <a href="https://kinetixbridge.com/" target="_blank" rel="noopener noreferrer">https://kinetixbridge.com</a>. Never paste your secret <code>tk_live_...</code> Workspace Key into WordPress.</p>
        <form method="post" action="options.php">
            <?php settings_fields( 'kinetixbridge_settings_group' ); ?>
            <table class="form-table" role="presentation">
                <tr>
                    <th scope="row"><label for="kinetixbridge_site_key">Public Site Key (pub_...)</label></th>
                    <td><input name="kinetixbridge_site_key" type="text" id="kinetixbridge_site_key" value="<?php echo esc_attr( $site_key ); ?>" class="regular-text" placeholder="pub_..." /></td>
                </tr>
                <tr>
                    <th scope="row"><label for="kinetixbridge_auto_prompt">Browser Opt-In Prompt</label></th>
                    <td>
                        <select name="kinetixbridge_auto_prompt" id="kinetixbridge_auto_prompt">
                            <option value="true" <?php selected( $auto_prm, 'true' ); ?>>Enabled (Web Push + Optional Ad-Gap)</option>
                            <option value="false" <?php selected( $auto_prm, 'false' ); ?>>Disabled (Silent Ad-Gap Only)</option>
                        </select>
                    </td>
                </tr>
                <tr>
                    <th scope="row"><label for="kinetixbridge_ephemeral_session">Frequency-Cap Identifier Storage</label></th>
                    <td>
                        <select name="kinetixbridge_ephemeral_session" id="kinetixbridge_ephemeral_session">
                            <option value="false" <?php selected( $ephemeral, 'false' ); ?>>Standard First-Party localStorage (_am_vhash_v1)</option>
                            <option value="true" <?php selected( $ephemeral, 'true' ); ?>>Strict Ephemeral sessionStorage (Cleared on Tab Close)</option>
                        </select>
                    </td>
                </tr>
            </table>
            <?php submit_button( 'Save KinetixBridge Settings' ); ?>
        </form>
        <p>Shortcode for optional unsold ad-gap fallback container: <code>[kinetixbridge_ad_gap]</code></p>
    </div>
    <?php
}

// Serve canonical Service Worker at /sw.js (if routed through WP) or /?kinetixbridge_sw=1 with exact SHA-256 parity
function kinetixbridge_serve_canonical_sw() {
    $req_uri = isset( $_SERVER['REQUEST_URI'] ) ? strtok( wp_unslash( $_SERVER['REQUEST_URI'] ), '?' ) : '';
    $is_sw_query = ( isset( $_GET['kinetixbridge_sw'] ) && '1' === $_GET['kinetixbridge_sw'] );
    if ( '/sw.js' === $req_uri || '/kinetixbridge-sw.js' === $req_uri || $is_sw_query ) {
        $body = kinetixbridge_canonical_sw_source();
        nocache_headers();
        header( 'Content-Type: application/javascript; charset=utf-8' );
        header( 'Service-Worker-Allowed: /' );
        header( 'X-Content-Type-Options: nosniff' );
        header( 'X-Checksum-Sha256: ' . hash( 'sha256', $body ) );
        echo $body;
        exit;
    }
}
add_action( 'init', 'kinetixbridge_serve_canonical_sw', 1 );

function kinetixbridge_resolve_sw_path() {
    $sw_file = ABSPATH . 'sw.js';
    if ( file_exists( $sw_file ) ) {
        $existing = @file_get_contents( $sw_file );
        if ( false !== $existing && hash( 'sha256', $existing ) === 'e14274dbabdd18aa31735621f45e99b613cd845400320f5175cf799e9a730591' ) {
            return '/sw.js';
        }
    } else {
        return '/sw.js';
    }
    return '/?kinetixbridge_sw=1';
}

function kinetixbridge_inject_head_sdk() {
    if ( is_admin() ) {
        return;
    }
    $site_key = trim( (string) get_option( 'kinetixbridge_site_key', '' ) );
    if ( strlen( $site_key ) < 8 || strpos( $site_key, 'pub_' ) !== 0 ) {
        return;
    }
    $auto_prm  = ( 'false' === get_option( 'kinetixbridge_auto_prompt', 'true' ) ) ? 'false' : 'true';
    $ephemeral = ( 'true' === get_option( 'kinetixbridge_ephemeral_session', 'false' ) ) ? 'true' : 'false';
    $sw_path   = kinetixbridge_resolve_sw_path();
    printf(
        '<script src="%s" integrity="%s" crossorigin="anonymous" data-site-key="%s" data-sw-path="%s" data-auto-prompt="%s" data-ephemeral-session="%s" async></script>' . "\n",
        esc_url( 'https://kinetixbridge.com/sdk-v1.3.3.js' ),
        esc_attr( 'sha384-E/y5R2j6zGnYpvqoFv15WvTZsyToJcNGv/XoS7YZrL854bFLkDz4LR0AKpAyMG1S' ),
        esc_attr( $site_key ),
        esc_attr( $sw_path ),
        esc_attr( $auto_prm ),
        esc_attr( $ephemeral )
    );
}
add_action( 'wp_head', 'kinetixbridge_inject_head_sdk', 20 );

function kinetixbridge_gap_shortcode() {
    return '<div data-ad-gap-slot="wp-shortcode-slot"></div>';
}
add_shortcode( 'kinetixbridge_ad_gap', 'kinetixbridge_gap_shortcode' );
