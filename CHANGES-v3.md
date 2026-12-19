# BLOOM v3ii.4 — fixed Student ID login

This revision applies the final simplified authentication decision.

- Students sign in only with the admin-issued Student ID and fixed password.
- No student self-registration, OTP, email verification, forced password change, password-change screen, password reset, or recovery flow.
- Owner remains a separate account and its existing password is retained. New Owner bootstrap does not force a password change.
- The Worker no longer pre-seeds 80 student password hashes with no matching credentials file. The Owner creates/prepares BLOOM001–BLOOM080 from the dashboard; passwords are generated randomly, returned once, and can be downloaded in an Excel file.
- Existing accounts with the old `must_change_password=1` flag are assigned a newly generated fixed password only when Owner explicitly runs Create / prepare BLOOM001–080. Existing accounts already using a permanent password are not changed.
- Student password hashes remain PBKDF2 hashes; plaintext passwords are not stored in D1.
- Existing study materials, favorites, quizzes, announcements, tracker, and PWA design are retained.

Database note: if the preflight shows `users.email` is NOT NULL, migration `0005b_users_email_nullable.sql` must be reviewed against the actual table and applied after a backup.

## v3ii.5 - Noble Renaissance + student display-name edit
- frontend/index.html: Noble Renaissance masthead at the TOP of Home ("An initiative of" + the decorative name, ornament with a crown, soft corner frames and a slow shine that stops for reduced-motion users); uses the existing colors, fonts and card style, so it follows light/dark themes. Profile > Save Profile now saves to the server FIRST and updates the screen only after the server confirms (the old code changed the name locally even when the save failed). Name validated 2-60 characters. frontend/sw.js: cache v9.
- worker/worker.js: PATCH /auth/profile edits only the signed-in user's own name/bio (validated; Student ID, email, role, status and password are ignored). GET /auth/me restored: the app calls it when reopened to restore the session and the saved name (it was missing, so the session was dropped on every reopen).
- No database migration is needed: the name is stored in the existing users.name column.
- tests/worker.test.mjs: +14 checks (29 per scenario).

## v3ii.6 - Admin Team by ID NUM + name; simpler Noble Renaissance card
- Admin Team (Owner only): an Admin is now assigned with ID NUM + Student Name, no email. POST /admin/admins takes { student_id, name, permissions }, promotes the existing student account (same ID NUM and fixed password; the admin keeps signing in on the Student tab), sets the entered name, and refuses unknown IDs (404), the Owner (400) and suspended/pending accounts (409). Revoke works by account id. Current Admins shows the ID NUM. frontend/sw.js: cache v10.
- Noble Renaissance card redesigned to match the app's own card language (NR avatar in the same style as the user avatar, small caps "An initiative of", name in the app's display font). The ornaments, gradient text and animation were removed.
- tests: 40 checks per scenario.

## v3ii.7 - Royal Noble Renaissance card
- frontend/index.html: Home card redesigned as a royal, candlelit card: crown between flickering candles, gold corner frames, floating gold dust, a gold shimmer that sweeps the name "Noble Renaissance", and a quote below it that changes every 7 seconds (English + Arabic, tap to go to the next). All drawn in CSS/SVG - no images. Motion stops for reduced-motion users and while the tab is hidden. frontend/sw.js: cache v11.

## v3ii.8 - Noble Renaissance banner polish (banner only)
- frontend/index.html: ONLY the Noble Renaissance banner changed (its CSS, markup and script). Dreamy aurora glow, twinkling golden sparkles, rising gold dust, glowing shimmering name, haloed crown between candles, a light sheen that sweeps across the banner, and slides that change by themselves with a fade + slide. No clicks needed. Nothing else on Home or in the app was touched. frontend/sw.js: cache v12 (so the new banner shows after deploy).

## v3ii.9 - Noble Renaissance banner v3 (banner + one Settings option)
- frontend/index.html: Noble Renaissance banner rebuilt with the BLOOM sticker set (frontend/nr/*.webp, cut from the supplied reference images): crowned hanging sign behind the name, rotating gold star-burst, twinkling sparkles, drifting butterflies, rising hearts, a shooting star, a floating swan and a swaying planet ornament, gold flourish divider. Quotes are now English only, about reading, learning and growing, auto-advance with a word-by-word reveal, and come in a new random order every visit.
- Settings -> Wallpaper: new "Noble Renaissance background" picker (Hanging sign, Opera hall, Golden doors, Royal crown, Mirror & pearls, Plain). Saved in the account's existing prefs (prefs.nrBg), so it syncs like other settings. No other part of the app was changed.
- frontend/sw.js: cache v13; sticker files precached.

## v3ii.10 - Noble Renaissance "Gilded Glint" (banner + its Settings only)
- frontend/index.html: ONLY the Noble Renaissance banner changed. New typography: "Noble" in large gilded italic over spaced capitals "RENAISSANCE", metallic gold gradient with a soft breathing glow. Shimmering Light: a champagne / rose-gold beam glides across the letters from left to right, fades, then repeats by itself every ~7.5 s (one small CSS animation on the name only; paused while the banner is off screen; off for reduced-motion users). A tiny glint appears as the beam passes.
- Ornaments reduced: hearts, butterflies, swan, planet, spinning burst and the hanging sign were removed. Replaced by hairline rules, a small diamond, thin corner frames, a few sparkles/dust and a slow warm light flare. The small crown from the reference stays.
- Quotes: English only, 24 original lines (Evolve, Grow, Glow, Bloom, Learn, Become, Create, Rise ...), 12 in a new random order each visit, change automatically with a word-by-word blur-in reveal and a thin progress line. Tap the quote to move on.
- Settings -> Wallpaper -> "Noble Renaissance": switch for the shimmering light; background choices (Gilded default, 4 earlier photos, 4 new from your references: Golden flare, Starlight, Spiral galaxy, Ember star, Plain); "Upload photo" from the device (resized, stored on the device in IndexedDB, kept after closing the app) and "Remove my photo". Choice + switch are saved in prefs (nrBg, nrShine) like the other settings.
- frontend/sw.js: cache v14; only the sticker files still in use are precached. Removed unused files frontend/nr/{heart,butterfly,swan,saturn,burst,sign,flourish}.webp. No other screen, color, function, Worker or database file was touched.

## v3ii.11 - Noble Renaissance: splash light + entrance (banner only)
- frontend/index.html: touching or moving the pointer inside the banner shows a soft light that follows the finger with a short trail of gold sparkles; a tap adds a ripple and a small burst. The banner parts also rise in one after another when the page opens. Uses the same Settings switch as the shimmering light (off = no splash light). Off for reduced-motion users. Crown is an inline SVG (no image file). sw.js: cache v16.

## v3ii.12 - Banner effects no longer disabled by the phone's "reduce motion"
- frontend/index.html: the Noble Renaissance shimmer, sparkles, splash light and entrance now run even when the device has "Remove animations" / battery saver on; the Settings switch is the only control. sw.js: cache v17.

## v3ii.13 - Noble Renaissance: aurora + galaxy (banner only)
- frontend/index.html: one small canvas behind the banner content draws a slowly drifting aurora / nebula glow (rose, gold, blue) and about 240 tiny stars in a spiral galaxy that turns around the name; stars lean toward the finger or pointer. No library, no network, 30 fps, paused when the banner is off screen or the tab is hidden, switched off by the existing Settings switch. sw.js: cache v18.

## v3ii.14 - Noble Renaissance: symbol slot + more samples (banner only)
- frontend/index.html: the crown spot is now a "symbol" (default crown). Settings -> Wallpaper -> Noble Renaissance -> "Symbol above the name": Crown, Lens star, Prism, Aurora, or "Upload symbol" from the gallery (centre-cropped to a circle, kept on the device) and "Remove my symbol". A soft lens-flare glint turns slowly over the symbol; tapping the symbol makes it spin one full turn.
- New background samples from the reference photos: Aurora, Prism burst, Chandelier, Chandeliers 2 (nr/bg_*.webp, th_*.webp). New nr/sym_{star,prism,aurora}.webp. Prefs: nrSym. sw.js cache v19.

## v3ii.15 - Second design "Prism" (additional, optional)
- The original design is untouched and stays the default ("Classic"). Prism is an extra look for the whole app, scoped entirely under html[data-design="prism"] in one appended CSS block; Classic = the attribute is absent.
- Switch: Settings -> Themes -> "Design" (Classic / Prism). Saved in prefs.design and localStorage bloom_design (applied before first paint). Switching only sets/removes the attribute: no data, settings, themes, fonts, wallpapers or features are changed or lost, and switching back restores Classic exactly.
- Prism: obsidian base, champagne accent, pearl text, glass-edged cards, Cormorant headings, slowly turning prism-ray light behind the app (two fixed pseudo-elements, transform-only animation, off for reduced-motion). While Prism is on, Color Themes / Fonts / Wallpaper are not shown (they come back in Classic). sw.js cache v20.

## v3ii.16 - Prism: same page height as Classic
- Prism no longer changes the fonts (that made lines taller and the page longer) and no longer changes the position of top-level elements. Measured: scroll height and every element's size/position are identical in Classic and Prism (1620 = 1620). The prism light now sits behind the app (z-index -1). sw.js cache v21.

## v3ii.17 - Version check for the Owner + DEPLOY.md
- worker/worker.js: public GET /version (and "version" in /health). frontend/index.html: after the Owner signs in, the app asks /version; if the Worker is missing it (older) or a different version, a notice appears on Users & Roles (with "Check again") and a toast; nothing is shown to students or admins. DEPLOY.md added (deploy order, how to verify, release checklist). tests: 41 checks (new: Worker and app versions must match). sw.js cache v22.

## v3ii.17 (frontend only) - Admin picker + one-tap update
- Users & Roles -> Admin Team: search a student by name or ID NUM and tap to fill the ID/name fields (owner excluded; pending/suspended/already-admin shown but disabled). The old fields still work. New "A new version of BLOOM is ready - Update / Later" bar when the service worker installs a newer version (checked on open, on return to the app, and every 20 min). No Worker or database change; API version number stays v3ii.17. sw.js cache v23.

## v3ii.18 - Only the Owner can change an Admin's status
- worker/worker.js: PATCH /admin/users/:id/status now returns 403 when the target is an Admin and the caller is not the Owner (an Admin with Manage Students could suspend a fellow Admin). Everything else unchanged (Admins still manage students; assigning/removing Admins was already Owner-only). WORKER_VERSION and APP_VERSION = v3ii.18; tests: 8 new checks. sw.js cache v24. Requires deploying the Worker.
