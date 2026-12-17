<?php
/**
 * Plugin Name: SorsTali – valódi látogatói IP Cloudflare mögött
 * Description: Ha a kérés a Cloudflare-től jön, a REMOTE_ADDR-t a látogató valódi IP-jére cseréli (CF-Connecting-IP). Más forrásból jövő fejlécet figyelmen kívül hagy.
 * Version: 1.0.0
 *
 * Miért kell: Cloudflare mögött minden kérés a Cloudflare szervereiről érkezik,
 * így a REMOTE_ADDR a Cloudflare IP-je lenne. Ekkor a belépés-korlátozás
 * (és az iThemes/Loginizer tiltás is) egy támadó miatt sok ártatlan látogatót
 * zárna ki. Ez a fájl betöltődik minden más bővítmény előtt (a "0-" előtag miatt),
 * így mindenki a valódi IP-t látja.
 *
 * Biztonság: a CF-Connecting-IP fejlécet bárki elküldheti, ezért CSAK akkor
 * hiszünk neki, ha a kapcsolat ténylegesen a Cloudflare IP-tartományából jön.
 * Forrás: https://www.cloudflare.com/ips/ (ellenőrizve 2026-12-17).
 *
 * Visszaállítás: a fájl törlése. Cloudflare nélkül nem csinál semmit.
 */

defined( 'ABSPATH' ) || exit;

/**
 * Cloudflare IP-tartományok.
 *
 * @return string[]
 */
function sorstali_cf_ranges() {
	return array(
		// IPv4.
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		// IPv6.
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);
}

/**
 * Benne van-e az IP a CIDR tartományban (IPv4 és IPv6).
 *
 * @param string $ip   IP cím.
 * @param string $cidr Tartomány, pl. 104.16.0.0/13.
 * @return bool
 */
function sorstali_ip_in_cidr( $ip, $cidr ) {
	list( $net, $bits ) = explode( '/', $cidr );
	$ip_bin  = @inet_pton( $ip );
	$net_bin = @inet_pton( $net );
	if ( false === $ip_bin || false === $net_bin || strlen( $ip_bin ) !== strlen( $net_bin ) ) {
		return false;
	}
	$bits  = (int) $bits;
	$bytes = intdiv( $bits, 8 );
	if ( 0 !== strncmp( $ip_bin, $net_bin, $bytes ) ) {
		return false;
	}
	$rest = $bits % 8;
	if ( 0 === $rest ) {
		return true;
	}
	$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;
	return ( ord( $ip_bin[ $bytes ] ) & $mask ) === ( ord( $net_bin[ $bytes ] ) & $mask );
}

( static function () {
	$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? (string) $_SERVER['REMOTE_ADDR'] : '';
	$cf_ip  = isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? trim( (string) $_SERVER['HTTP_CF_CONNECTING_IP'] ) : '';

	if ( '' === $remote || '' === $cf_ip || ! filter_var( $cf_ip, FILTER_VALIDATE_IP ) ) {
		return;
	}

	foreach ( sorstali_cf_ranges() as $range ) {
		if ( sorstali_ip_in_cidr( $remote, $range ) ) {
			$_SERVER['SORSTALI_CF_EDGE_IP'] = $remote; // Hibakereséshez.
			$_SERVER['REMOTE_ADDR']         = $cf_ip;
			return;
		}
	}
} )();
