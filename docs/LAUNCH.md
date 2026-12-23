# OPSEC-TOR — launch kit

Цель: чтобы репозиторий увидели и звёзды/форки пошли в первые 72 часа.

## 0. Прямо сейчас (5 минут)

1. `gh auth login` → затем выполнить блок «GitHub metadata» ниже (описание + 20 топиков).
2. Залить изменения: `git add -A && git commit -m "Promo README, screenshot, launch kit" && git push`.
3. Прикрепить скриншот `docs/screenshot.png` к первому issue/релизу или в пост.
4. Создать релиз `v1.0.0` (тег `v1.0.0`), приложить `dist/OPSEC-TOR.exe` (44 МБ) — готовые бинарники дают x5 к скачиваниям.

### GitHub metadata

```bash
gh repo edit MyNameIsNikki/OPSEC-TOR \
  --description "Offline-first anonymity toolkit: PGP, file encryption, metadata scrub, DNS/STUN leak check, secure wipe, vanity v3 onion. No telemetry." \
  --homepage "https://github.com/MyNameIsNikki/OPSEC-TOR" \
  --add-topic tor,onion,opsec,privacy,pgp,metadatacleaner,fileencryption,passphrase,vanity-onion,cybersecurity,security-tools,desktop-app,tkinter,argon2,xchacha20,secure-wipe,dns-leak,infosec,hacking-tools,anonymity
```

---

## 1. Где постить (по приоритету)

| Площадка | Формат | Почему зайдёт |
|---|---|---|
| **Reddit r/privacy** | [Showcase] + скрин | Большое ядро privacy-энтузиастов, любят офлайн-инструменты |
| **Reddit r/onions** | Короткий пост про vanity onion + leak check | Целевая аудитория Tor |
| **Reddit r/TOR** | «Open-source Tor hygiene GUI» | Задаёт вопросы «am I leaking DNS?» |
| **Reddit r/selfhosted / r/PrivacyGuides** | Аккуратно, без спама | Ценят отсутствие телеметрии |
| **Hacker News (Show HN)** | Английский, технический тон | При удачном тайминге 100+ звёзд |
| **X / Twitter** | Тред из 5 твитов + скрин | Репосты у infosec-аккаунтов |
| **Telegram-каналы** (рус/англ, infosec, darknet-обзоры) | Пост с готовым текстом ниже | Русскоязычное комьюнити, твой формат |
| **Habr** | Статья «Как я собрал офлайн OPSEC-тулкит на Tkinter» | Хорошо залетает, если раскрыть технические детали (Argon2id, secretstream, v3 onion) |
| **Awesome lists PR** | PR в `awesome-privacy`, `awesome-tor`, `awesome-selfhosted` | Долгий хвост звёзд на месяцы |

---

## 2. Готовые тексты

### Reddit r/privacy (EN)

**Title:** I built a free offline OPSEC toolkit — PGP, XChaCha20 file encryption, EXIF/PDF/OOXML scrub, DNS/STUN leak check, vanity .onion, secure wipe, all in one GUI

**Body:**
Hey r/privacy,

Tired of gluing together random scripts for basic hygiene, I built OPSEC-TOR. It's a single Python/Tkinter window, MIT-licensed, no telemetry, no accounts, no cloud.

What's inside:
- Passphrase generator (2001-word list, live entropy in bits)
- OpenPGP keygen 2048/3072/4096 + encrypt/decrypt/sign/verify
- XChaCha20-Poly1305 + Argon2id file/folder encryption (128 MB, 3 passes)
- Metadata cleaner: JPEG/PNG/GIF, PDF (info+XMP+ID), DOCX/XLSX/PPTX/ODT, media via ffmpeg
- Leak check: Tor verdict, DNS leak via bash.ws, STUN/UDP exposure, local interfaces
- Tor check, secure multi-pass wipe, hashes (SHA-256/512/BLAKE2b), v3 vanity onion miner with Tor HS key export

Seven of nine modules are fully offline. The two network ones only fire when you click.

Repo + screenshot: https://github.com/MyNameIsNikki/OPSEC-TOR

Windows exe is in releases. Would love feedback on what hygiene tool you'd add next.

### Reddit r/onions (EN)

**Title:** Open-source v3 vanity .onion miner + Tor hygiene GUI (leak check, PGP, encryption) — free, MIT

**Body:**
If you've ever wanted `coolname…onion` without trusting a web generator, this does it locally across all cores and exports `hs_ed25519_secret_key`, `hs_ed25519_public_key`, and `hostname`. Also includes a DNS/STUN/Tor leak audit and a bunch of offline privacy tools. Code is readable, MIT.

https://github.com/MyNameIsNikki/OPSEC-TOR

### Hacker News — Show HN

**Title:** Show HN: OPSEC-TOR – offline anonymity toolbox in one Tkinter window

**Text:**
I kept re-writing throwaway scripts for passphrases, EXIF stripping, PGP, PGP-style file encryption, DNS leak checks and vanity v3 onion keys, so I bundled them into one Python desktop app. Seven of the nine modules are offline; only Tor/DNS/STUN checks touch the network and only on click. Crypto: libsodium secretstream XChaCha20-Poly1305 + Argon2id, PGPy, Pillow, pypdf. 29 pytest tests. MIT. Windows onefile build included. Repo: https://github.com/MyNameIsNikki/OPSEC-TOR

### X / Twitter — тред

1. I built OPSEC-TOR — a free, offline anonymity toolkit in one window. PGP, file encryption, metadata scrub, leak audit, secure wipe, vanity .onion. No telemetry. MIT. https://github.com/MyNameIsNikki/OPSEC-TOR
2. Every file is XChaCha20-Poly1305 (libsodium secretstream) with Argon2id (128 MB). Wrong passphrase = clean error, truncation is detected via FINAL tag.
3. Metadata cleaner strips EXIF, PDF info/XMP/IDs, Office docProps, media tags. Batch + recursive.
4. Leak check: DNS via bash.ws, STUN over UDP, Tor verdict, local NICs. Know what leaks before you connect.
5. Vanity `you…onion` mined locally across all cores, exports real Tor HS keys. 29 tests passing. Stars/PRs welcome.

### Telegram / RU

**OPSEC-TOR — офлайн-тулкит для анонимности в одном окне**

Собрал на Python + Tkinter, MIT, без телеметрии и аккаунтов:
• Генератор парольных фраз (энтропия в битах)
• PGP: ключи 2048–4096, шифрование, подпись
• Шифрование файлов и папок: XChaCha20-Poly1305 + Argon2id
• Чистка метаданных: фото, PDF, DOCX/XLSX, медиа
• Проверка утечек: Tor, DNS, STUN/UDP, локальные интерфейсы
• Безвозвратное стирание, хеши, vanity .onion с экспортом ключей Tor

7 из 9 модулей работают полностью офлайн. Есть готовый exe и тесты.

Репозиторий: https://github.com/MyNameIsNikki/OPSEC-TOR

### Habr (заголовок + план статьи)

**Заголовок:** «OPSEC-TOR: как я упаковал 9 инструментов анонимности в одно офлайн-окно на Python»

План: зачем нужен; архитектура (core/ui, 29 тестов); крипто-контейнер OPSEC01 (salt → Argon2id → secretstream, length-prefixed кадры, TAG_FINAL); метаданные по форматам; v3 onion адрес = base32(pk ‖ checksum ‖ 0x03), почему ключи квадратичны; leak-check (DNS/STUN); что дальше. В конце — ссылка на GitHub и скриншот.

---

## 3. Технические приёмы для видимости

- **Топики GitHub**: 20 штук выше → репо попадает в поиск по `tor`, `opsec`, `privacy`.
- **Releases**: бинарник + SHA-256 + changelog. Без релиза половина не качает.
- **README**: скриншот в первом экране, бейджи, таблица модулей, quick start в 3 команды.
- **Хорошее время постинга**: вторник–четверг, 15:00–18:00 UTC (HN утром по US Eastern).
- **Ask for feedback, not stars**: «что добавить?» даёт комментарии и апвоуты алгоритмом.
- **Отвечай в первые 2 часа**: комментарии поднимают пост.
- **Кросс-пост**: через день после Reddit — HN и X, ещё через день — Habr/Telegram.
- **Awesome-list PR**: `awesome-privacy` → категория Tools; `awesome-tor`; `awesome-selfhosted` (если добавить headless/web режим).
- **Не спамь** в один сабреддит дважды за неделю — забанят.

---

## 4. Чек-лист

- [ ] `gh auth login`
- [ ] `gh repo edit ... --add-topic ...`
- [ ] Релиз `v1.0.0` с `OPSEC-TOR.exe`
- [ ] Reddit r/privacy
- [ ] Reddit r/onions
- [ ] Hacker News Show HN
- [ ] X-тред
- [ ] Telegram-каналы
- [ ] Habr
- [ ] PR в awesome-privacy / awesome-tor
