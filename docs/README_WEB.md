# 📄 Файли для веб-сторінки GitHub Pages

## Створені файли

### HTML файли

- ✅ **`index.html`** - Головна сторінка з повним HTML
- ✅ **`404.html`** - Сторінка помилки 404
- ✅ **`_layouts/default.html`** - Базовий layout для всіх сторінок

### CSS файли

- ✅ **`assets/css/style.css`** - Основні стилі (alert boxes, tables, code blocks)
- ✅ **`assets/css/theme.css`** - Тематичні стилі (header, navigation, footer, кольори)

### JavaScript файли

- ✅ **`assets/js/main.js`** - Основний функціонал:
  - Підсвітка активної навігації
  - Smooth scroll для anchor links
  - Копіювання code blocks
  - Автоматична генерація Table of Contents

### Конфігураційні файли

- ✅ **`_config.yml`** - Jekyll конфігурація з навігацією
- ✅ **`.nojekyll`** - Для GitHub Pages (без Jekyll processing)
- ✅ **`.gitignore`** - Ігнорування Jekyll файлів
- ✅ **`Gemfile`** - Ruby залежності (для локального перегляду)
- ✅ **`sitemap.xml`** - Sitemap для SEO
- ✅ **`robots.txt`** - Правила для пошукових роботів

### Markdown файли (конвертуються в HTML)

- ✅ **`index.md`** - Головна сторінка (Markdown версія)
- ✅ **`getting-started.md`** - Швидкий старт
- ✅ **`configuration.md`** - Конфігурація
- ✅ **`api.md`** - API документація
- ✅ **`development.md`** - Розробка
- ✅ **`contributing.md`** - Внесок
- ✅ **`faq.md`** - FAQ
- ✅ **`license.md`** - Ліцензія

## Структура

```
docs/
├── index.html / index.md      # Головна сторінка
├── 404.html                   # Сторінка помилки
├── _config.yml                # Jekyll конфігурація
├── _layouts/
│   └── default.html           # Базовий layout
├── assets/
│   ├── css/
│   │   ├── style.css          # Основні стилі
│   │   └── theme.css          # Тематичні стилі
│   ├── js/
│   │   └── main.js            # JavaScript
│   └── images/                # Зображення (порожня папка)
├── *.md                       # Markdown сторінки
├── sitemap.xml                # Sitemap
├── robots.txt                 # Robots.txt
└── ...
```

## Швидка публікація

1. **Оновіть `_config.yml`:**
   ```yaml
   baseurl: "/BanyScanVir"  # Ваша назва репозиторію
   url: "https://yourusername.github.io"  # Ваш username
   ```

2. **Commit та Push:**
   ```bash
   git add docs/
   git commit -m "Додано файли для веб-сторінки"
   git push origin main
   ```

3. **Налаштуйте GitHub Pages:**
   - Settings → Pages
   - Source: Deploy from a branch
   - Branch: `main`, Folder: `/docs`

4. **Очікуйте 1-2 хвилини**

5. **Перевірте:** `https://yourusername.github.io/BanyScanVir/`

## Особливості

- ✅ Адаптивний дизайн (mobile-friendly)
- ✅ Кольорові alert boxes
- ✅ Підсвітка синтаксису для кодів
- ✅ Кнопки копіювання коду
- ✅ Smooth scroll навігація
- ✅ SEO оптимізація (sitemap, robots.txt)
- ✅ Автоматична генерація Table of Contents

---

**Готово до публікації!** 🎉

