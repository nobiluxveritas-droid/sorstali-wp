(() => {
  const messages = {
    valueMissing: 'Töltsd ki ezt a mezőt.',
    typeMismatch: 'Ellenőrizd a megadott formátumot.',
    patternMismatch: 'Ellenőrizd a megadott formátumot.',
    tooShort: 'A megadott szöveg túl rövid.',
    tooLong: 'A megadott szöveg túl hosszú.',
    rangeUnderflow: 'A megadott érték túl alacsony.',
    rangeOverflow: 'A megadott érték túl magas.',
    stepMismatch: 'Adj meg érvényes értéket.',
    badInput: 'Adj meg érvényes értéket.',
  };
  const assigned = new WeakMap();
  function clear(event) {
    const field = event.target;
    const message = assigned.get(field);
    if (message && field.validationMessage === message) field.setCustomValidity('');
    assigned.delete(field);
  }
  document.addEventListener('invalid', (event) => {
    const field = event.target;
    const validity = field.validity;
    if (!validity || validity.customError) return;
    const rule = Object.keys(messages).find((key) => validity[key]);
    if (!rule) return;
    let message = messages[rule];
    if (rule === 'valueMissing' && field.type === 'checkbox') message = 'Jelöld be ezt a négyzetet.';
    if (rule === 'valueMissing' && (field.tagName === 'SELECT' || field.type === 'radio')) message = 'Válassz egy lehetőséget.';
    if (rule === 'typeMismatch' && field.type === 'email') message = 'Adj meg érvényes e-mail-címet.';
    field.setCustomValidity(message);
    assigned.set(field, message);
  }, true);
  document.addEventListener('input', clear, true);
  document.addEventListener('change', clear, true);
})();
