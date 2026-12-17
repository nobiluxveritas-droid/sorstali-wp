<?php
defined('ABSPATH') || exit;

function sorstali_location_data(string $file): array {
    static $data = [];
    if (!isset($data[$file])) {
        $path = __DIR__ . '/site/locations/' . $file . '.json';
        $data[$file] = is_readable($path) ? (json_decode(file_get_contents($path), true) ?: []) : [];
    }
    return $data[$file];
}

function sorstali_normalize_location(array $input, bool $allow_partial = false): ?array {
    $legacy = !array_key_exists('country', $input);
    $country = $legacy ? 'HU' : $input['country'];
    $county = $input['county'] ?? '';
    $city = $input['city'] ?? '';
    if (!is_string($country) || !is_string($county) || !is_string($city) || strlen($city) > 240) {
        return null;
    }
    $city = sanitize_text_field($city);
    if ($country === '') {
        return $allow_partial && $county === '' && $city === '' ? compact('country', 'county', 'city') : null;
    }
    if (!array_key_exists($country, sorstali_location_data('countries'))) {
        return null;
    }
    if ($country === 'HU') {
        $settlements = sorstali_location_data('HU');
        if (($county === '' && (!$allow_partial || (!$legacy && $city !== '')))
            || ($county !== '' && !array_key_exists($county, $settlements))
            || (!$legacy && $city !== '' && !in_array($city, $settlements[$county] ?? [], true))) {
            return null;
        }
    } else {
        $county = '';
    }
    if (!$allow_partial && $city === '') {
        return null;
    }
    return $legacy ? compact('county', 'city') : compact('country', 'county', 'city');
}

function sorstali_location_complete(array $location): bool {
    $country = $location['country'] ?? 'HU';
    return $country !== '' && $location['city'] !== '' && ($country !== 'HU' || $location['county'] !== '');
}

function sorstali_registration_location_input(): array {
    $value = $_POST['sorstali_location'] ?? [];
    return is_array($value) ? wp_unslash($value) : ['country' => null, 'city' => null];
}

function sorstali_registration_location(): ?array {
    $value = sorstali_registration_location_input() + ['country' => '', 'county' => '', 'city' => ''];
    return sorstali_normalize_location($value, $value['country'] === '');
}

function sorstali_render_registration_location(): void {
    $input = sorstali_registration_location_input();
    $countries = sorstali_location_data('countries');
    $counties = sorstali_location_data('HU');
    $country = is_string($input['country'] ?? null) ? $input['country'] : '';
    $county = is_string($input['county'] ?? null) ? $input['county'] : '';
    $city = is_string($input['city'] ?? null) ? $input['city'] : '';
    ?>
    <fieldset id="sorstali-registration-location" data-locations="<?php echo esc_url(plugins_url('site/locations/', __FILE__)); ?>">
        <legend>Lakhely (opcionális)</legend>
        <label for="st-register-country">Ország</label>
        <select name="sorstali_location[country]" id="st-register-country" autocomplete="country">
            <option value="">Válassz országot</option>
            <?php foreach ($countries as $code => $label) { ?>
                <option value="<?php echo esc_attr($code); ?>" <?php selected($country, $code); ?>><?php echo esc_html($label); ?></option>
            <?php } ?>
        </select>
        <div data-county <?php if ($country !== 'HU') { echo 'hidden'; } ?>>
            <label for="st-register-county">Vármegye vagy Budapest</label>
            <select name="sorstali_location[county]" id="st-register-county">
                <option value="">Válassz vármegyét vagy Budapestet</option>
                <?php foreach (array_keys($counties) as $name) { ?>
                    <option <?php selected($county, $name); ?>><?php echo esc_html($name); ?></option>
                <?php } ?>
            </select>
        </div>
        <div data-hungarian-place <?php if ($country !== 'HU') { echo 'hidden'; } ?>>
            <label for="st-register-hu-place"><?php echo $county === 'Budapest' ? 'Kerület' : 'Település'; ?></label>
            <select id="st-register-hu-place" <?php if ($country === 'HU') { echo 'name="sorstali_location[city]"'; } ?>>
                <option value="">Válassz települést vagy kerületet</option>
                <?php foreach (($counties[$county] ?? []) as $name) { ?>
                    <option <?php selected($city, $name); ?>><?php echo esc_html($name); ?></option>
                <?php } ?>
            </select>
        </div>
        <div data-foreign-place <?php if ($country === '' || $country === 'HU') { echo 'hidden'; } ?>>
            <label for="st-register-foreign-place">Város vagy település</label>
            <input id="st-register-foreign-place" type="text" maxlength="60" list="st-register-cities"
                <?php if ($country !== '' && $country !== 'HU') { echo 'name="sorstali_location[city]"'; } ?>
                value="<?php echo esc_attr($country !== 'HU' ? $city : ''); ?>">
            <datalist id="st-register-cities"></datalist>
        </div>
    </fieldset>
    <?php
}
