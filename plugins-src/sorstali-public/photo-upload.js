const maxOriginalBytes = 25 * 1024 * 1024;
const preparedBytes = 1024 * 1024;

async function preparePhoto(file) {
    const image = await createImageBitmap(file);
    try {
        const scale = Math.min(1, 1600 / Math.max(image.width, image.height));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(image.width * scale));
        canvas.height = Math.max(1, Math.round(image.height * scale));
        const context = canvas.getContext('2d', { alpha: false });
        context.fillStyle = '#fff';
        context.fillRect(0, 0, canvas.width, canvas.height);
        context.drawImage(image, 0, 0, canvas.width, canvas.height);
        return await new Promise((resolve, reject) => {
            canvas.toBlob((blob) => blob ? resolve(blob) : reject(new Error()), 'image/jpeg', 0.82);
        });
    } finally {
        image.close();
    }
}

document.querySelectorAll('[data-photo-upload]').forEach((form) => {
    const input = form.elements.namedItem('photo');
    const status = form.querySelector('[data-photo-status]');
    let preparing = false;
    form.addEventListener('submit', async (event) => {
        if (event.submitter?.name === 'remove') return;
        if (preparing) {
            event.preventDefault();
            return;
        }
        const original = input.files[0];
        if (!original) return;
        if (original.size > maxOriginalBytes) {
            event.preventDefault();
            status.textContent = 'Ez a kép nagyobb 25 MB-nál. Válassz kisebb fájlt.';
            return;
        }
        if (original.size <= preparedBytes || !window.createImageBitmap || !window.DataTransfer) return;
        event.preventDefault();
        if (!['image/jpeg', 'image/png', 'image/webp'].includes(original.type)
            && !(!original.type && /\.(?:jpe?g|png|webp)$/i.test(original.name))) {
            status.textContent = 'JPG, PNG vagy WebP képet válassz.';
            return;
        }
        preparing = true;
        input.disabled = true;
        status.textContent = 'A kép előkészítése…';
        try {
            const photo = await preparePhoto(original);
            const transfer = new DataTransfer();
            transfer.items.add(new File([photo], 'sorstali-photo.jpg', { type: 'image/jpeg' }));
            input.files = transfer.files;
            input.disabled = false;
            HTMLFormElement.prototype.submit.call(form);
        } catch {
            status.textContent = 'A böngésző nem tudta megnyitni ezt a képet. Próbálj egy másik JPG, PNG vagy WebP fájlt.';
        } finally {
            preparing = false;
            input.disabled = false;
        }
    });
});
