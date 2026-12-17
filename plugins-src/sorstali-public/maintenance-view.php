<?php
defined('ABSPATH') || exit;

$assets = plugins_url('site/', __FILE__);
?>
<!doctype html>
<html lang="hu">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="theme-color" content="#19233a">
    <title>Az oldal átmenetileg nem elérhető – SorsTali</title>
    <link rel="icon" href="<?php echo esc_url($assets . '65f5d7069_SorsTaliaranyszinuszivemblemaval.png'); ?>">
    <style>
        * { box-sizing: border-box; }
        body { margin: 0; background: #19233a; color: #fff6ef; font: 1rem/1.55 system-ui, sans-serif; }
        main { min-height: 100vh; min-height: 100svh; display: grid; place-items: center; position: relative; isolation: isolate; padding: 2rem 1.25rem; }
        .backdrop, .backdrop img, .backdrop video, .backdrop::after { position: absolute; inset: 0; width: 100%; height: 100%; }
        .backdrop { z-index: -1; overflow: hidden; }
        .backdrop img, .backdrop video { object-fit: cover; }
        .backdrop video { opacity: 0; transition: opacity .55s ease-in-out; }
        .backdrop video.is-playing { opacity: 1; }
        .backdrop::after { content: ""; background: linear-gradient(160deg, #1b233c95, #141b2abc 62%, #241626a8); pointer-events: none; }
        .notice { max-width: 46rem; text-align: center; padding: clamp(1.5rem,6vw,4rem); }
        .mark { display: block; width: clamp(5rem,18vw,8rem); height: auto; margin: 0 auto 1.2rem; filter: drop-shadow(0 6px 22px #120e1c77); }
        .brand { margin: 0 0 1rem; color: #f5d1bc; font-weight: 650; letter-spacing: .21em; text-transform: uppercase; }
        h1 { margin: 0; font: 500 clamp(2.7rem,8vw,5.3rem)/1.02 Georgia, serif; text-wrap: balance; text-shadow: 0 6px 22px #120e1c80; }
        .detail { margin: 1.3rem 0 0; font-size: clamp(1rem,2.7vw,1.2rem); }
        .motion { position: absolute; right: 1rem; bottom: 1rem; right: max(1rem,env(safe-area-inset-right)); bottom: max(1rem,env(safe-area-inset-bottom)); padding: .5rem .85rem; border: 1px solid #fff6ef85; border-radius: 2rem; background: #19233ae6; color: inherit; font: inherit; cursor: pointer; }
        .motion:focus-visible { outline: 2px solid #ffddbb; outline-offset: 3px; }
        @media (prefers-reduced-motion: reduce) { .backdrop video { display: none; transition: none; } }
    </style>
</head>
<body>
    <main>
        <div class="backdrop" aria-hidden="true">
            <img src="<?php echo esc_url($assets . 'maintenance-poster.webp'); ?>" alt="" fetchpriority="high">
            <video muted playsinline loop preload="none" data-source="<?php echo esc_url($assets . 'maintenance-loop.mp4'); ?>"></video>
        </div>
        <section class="notice" aria-labelledby="maintenance-title">
            <img class="mark" src="<?php echo esc_url($assets . '65f5d7069_SorsTaliaranyszinuszivemblemaval.png'); ?>" alt="">
            <p class="brand">SorsTali</p>
            <h1 id="maintenance-title">Az oldal átmenetileg nem elérhető</h1>
            <p class="detail">Köszönjük a türelmedet.</p>
        </section>
        <button class="motion" type="button" hidden>Videó megállítása</button>
    </main>
    <script defer src="<?php echo esc_url($assets . 'maintenance.js'); ?>"></script>
</body>
</html>
