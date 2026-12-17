(() => {
  const fieldset = document.querySelector('#sorstali-registration-location');
  if (!fieldset) return;

  const country = fieldset.querySelector('#st-register-country');
  const county = fieldset.querySelector('#st-register-county');
  const domesticCity = fieldset.querySelector('#st-register-hu-place');
  const foreignCity = fieldset.querySelector('#st-register-foreign-place');
  const suggestions = fieldset.querySelector('#st-register-cities');
  const label = fieldset.querySelector('label[for="st-register-hu-place"]');
  let sequence = 0;
  let foreignPlaces = [];

  function suggestForeignPlaces() {
    const term = foreignCity.value.trim().toLocaleLowerCase('hu');
    const matches = term ? foreignPlaces.filter((name) => name.toLocaleLowerCase('hu').includes(term)).slice(0, 40) : [];
    suggestions.replaceChildren(...matches.map((name) => new Option(name, name)));
  }

  async function populate(select, code, region, current) {
    const request = ++sequence;
    if (select === domesticCity) select.replaceChildren(new Option('Válassz…', ''));
    else {
      foreignPlaces = [];
      suggestForeignPlaces();
    }
    if (!code || (code === 'HU' && !region)) return;
    try {
      const response = await fetch(new URL(code + '.json', fieldset.dataset.locations));
      if (!response.ok) return;
      const data = await response.json();
      if (request !== sequence) return;
      if (code === 'HU') {
        for (const city of data[region] || []) select.append(new Option(city, city, false, city === current));
      } else {
        foreignPlaces = data;
        suggestForeignPlaces();
      }
    } catch {
      // Foreign addresses can still be typed if suggestions are unavailable.
    }
  }

  function show(reset) {
    const domestic = country.value === 'HU';
    const foreign = Boolean(country.value) && !domestic;
    fieldset.querySelector('[data-county]').hidden = !domestic;
    fieldset.querySelector('[data-hungarian-place]').hidden = !domestic;
    fieldset.querySelector('[data-foreign-place]').hidden = !foreign;
    county.disabled = !domestic;
    county.required = domestic;
    domesticCity.disabled = !domestic;
    domesticCity.name = domestic ? 'sorstali_location[city]' : '';
    domesticCity.required = domestic;
    foreignCity.disabled = !foreign;
    foreignCity.name = foreign ? 'sorstali_location[city]' : '';
    foreignCity.required = foreign;
    if (reset) {
      county.value = '';
      foreignCity.value = '';
    }
    label.textContent = county.value === 'Budapest' ? 'Kerület' : 'Település';
    if (domestic) {
      if (reset) populate(domesticCity, 'HU', county.value, '');
    } else populate(suggestions, country.value, '', '');
  }

  foreignCity.addEventListener('input', suggestForeignPlaces);
  country.addEventListener('change', () => show(true));
  county.addEventListener('change', () => {
    label.textContent = county.value === 'Budapest' ? 'Kerület' : 'Település';
    populate(domesticCity, 'HU', county.value, '');
  });
  show(false);
})();
