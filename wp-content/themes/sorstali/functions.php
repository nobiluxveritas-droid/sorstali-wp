<?php
/**
 * SorsTali theme setup.
 */

defined( 'ABSPATH' ) || exit;

add_action(
	'after_setup_theme',
	static function () {
		add_theme_support( 'wp-block-styles' );
		add_theme_support( 'editor-styles' );
		add_theme_support( 'responsive-embeds' );
		load_theme_textdomain( 'sorstali', get_template_directory() . '/languages' );
	}
);

add_action(
	'wp_enqueue_scripts',
	static function () {
		$ver = wp_get_theme()->get( 'Version' );
		wp_enqueue_style( 'sorstali', get_stylesheet_uri(), array(), $ver );
		$custom = get_template_directory() . '/assets/main.css';
		if ( file_exists( $custom ) ) {
			wp_enqueue_style( 'sorstali-main', get_template_directory_uri() . '/assets/main.css', array( 'sorstali' ), (string) filemtime( $custom ) );
		}
	}
);
