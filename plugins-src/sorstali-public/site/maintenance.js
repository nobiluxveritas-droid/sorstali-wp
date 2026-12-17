const video = document.querySelector('.backdrop video');
const button = document.querySelector('.motion');
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

function playVideo() {
    if (reducedMotion.matches) return;
    if (!video.hasAttribute('src')) video.src = video.dataset.source;
    video.play().catch(() => { button.hidden = !video.classList.contains('is-playing'); });
}

video.addEventListener('playing', () => {
    if (reducedMotion.matches) {
        video.pause();
        return;
    }
    video.classList.add('is-playing');
    button.textContent = 'Videó megállítása';
    button.hidden = false;
});

video.addEventListener('pause', () => { button.textContent = 'Videó indítása'; });
button.addEventListener('click', () => {
    if (video.paused) playVideo();
    else video.pause();
});

reducedMotion.addEventListener('change', () => {
    if (reducedMotion.matches) {
        video.pause();
        button.hidden = true;
    } else {
        playVideo();
    }
});

playVideo();
