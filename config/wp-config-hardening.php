<?php
/**
 * Paste these lines into wp-config.php, ABOVE the line
 * "That's all, stop editing!". Not deployed automatically on purpose:
 * wp-config.php holds the database password and stays only on the server.
 */

// No file editing or plugin/theme installs from wp-admin. Code comes only from Git.
define( 'DISALLOW_FILE_EDIT', true );
define( 'DISALLOW_FILE_MODS', true );

// Admin and login only over HTTPS.
define( 'FORCE_SSL_ADMIN', true );

// Core security updates stay automatic (minor releases).
define( 'WP_AUTO_UPDATE_CORE', 'minor' );

// No error output to visitors.
define( 'WP_DEBUG', false );
define( 'WP_DEBUG_DISPLAY', false );
@ini_set( 'display_errors', '0' );

// Fewer stored revisions.
define( 'WP_POST_REVISIONS', 20 );

// SorsTali security mu-plugin settings.
define( 'SORSTALI_APP_PASSWORD_USERS', 'claude-api' ); // the only user allowed to use the REST API with an app password
define( 'SORSTALI_HSTS', false ); // set to true once HTTPS is confirmed on every subdomain

// Also: regenerate the salts at https://api.wordpress.org/secret-key/1.1/salt/
