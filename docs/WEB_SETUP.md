# Налаштування веб-сторінки GitHub Pages

## Створені файли для веб-сторінки

### HTML файли

✅ **`index.html`** - Головна сторінка (альтернатива index.md)  
✅ **`404.html`** - Сторінка помилки 404  
✅ **`_layouts/default.html`** - Базовий layout для всіх сторінок  

### CSS файли

✅ **`assets/css/style.css`** - Основні стилі  
✅ **`assets/css/theme.css`** - Тематичні стилі з кольорами та градієнтами  

### JavaScript файли

✅ **`assets/js/main.js`** - Основний JavaScript:
   - Підсвітка активної навігації
   - Smooth scroll для anchor links
   - Копіювання code blocks
   - Автоматична генерація Table of Contents

### Конфігураційні файли

✅ **`_config.yml`** - Jekyll конфігурація  
✅ **`.nojekyll`** - Для GitHub Pages  
✅ **`.gitignore`** - Ігнорування файлів  
✅ **`Gemfile`** - Ruby залежності (для локального перегляду)  
✅ **`sitemap.xml`** - Sitemap для пошукових систем  
✅ **`robots.txt`** - Правила для пошукових роботів  

## Структура веб-сторінки

```
docs/
├── index.html / index.md      # Головна сторінка
├── 404.html                   # Сторінка помилки
├── _config.yml                # Конфігурація Jekyll
├── _layouts/
│   └── default.html           # Базовий layout
├── assets/
│   ├── css/
│   │   ├── style.css          # Основні стилі
│   │   └── theme.css          # Тематичні стилі
│   ├── js/
│   │   └── main.js            # JavaScript функціонал
│   └── images/                 # Зображення
├── *.md                        # Markdown сторінки
└── ...
```

## Особливості веб-сторінки

### Дизайн

- ✅ Сучасний градієнтний header
- ✅ Адаптивна навігація
- ✅ Кольорові alert boxes
- ✅ Підсвітка синтаксису для code blocks
- ✅ Кнопки копіювання для кодів
- ✅ Автоматична генерація Table of Contents

### Функціонал

- ✅ Smooth scroll для anchor links
- ✅ Підсвітка активної сторінки в навігації
- ✅ Копіювання коду одним кліком
- ✅ Адаптивний дизайн (mobile-friendly)
- ✅ SEO оптимізація (sitemap, robots.txt)

## Налаштування

### 1. Оновіть _config.yml

```yaml
baseurl: "/BanyScanVir"  # Назва вашого репозиторію
url: "https://yourusername.github.io"  # Ваш GitHub username
```

### 2. Додайте favicon (опціонально)

Замініть `docs/favicon.ico` на ваш favicon файл.

### 3. Додайте зображення (опціонально)

Додайте зображення у `docs/assets/images/` та використовуйте:

```markdown
![Опис](assets/images/image.png)
```

## Локальний перегляд

### Варіант 1: Jekyll (повний функціонал)

```bash
# Встановіть Ruby та Jekyll
gem install bundler jekyll

# Встановіть залежності
cd docs
bundle install

# Запустіть локальний сервер
bundle exec jekyll serve

# Відкрийте http://localhost:4000/BanyScanVir/
```

### Варіант 2: Простий HTTP сервер

```bash
# Python
cd docs
python -m http.server 8000

# Node.js
npx http-server docs -p 8000
```

## Публікація на GitHub Pages

1. **Commit файли:**

```bash
git add docs/
git commit -m "Додано файли для веб-сторінки"
git push origin main
```

2. **Налаштуйте GitHub Pages:**

   - Settings → Pages
   - Source: Deploy from a branch
   - Branch: `main`, Folder: `/docs`

3. **Очікуйте публікації** (1-2 хвилини)

4. **Перевірте сайт:**

```
https://yourusername.github.io/BanyScanVir/
```

## Кастомізація

### Зміна кольорів

Відредагуйте `assets/css/theme.css`:

```css
:root {
    --primary-color: #007bff;  /* Змініть на ваш колір */
    --secondary-color: #6c757d;
    /* ... */
}
```

### Зміна теми Jekyll

Відредагуйте `_config.yml`:

```yaml
theme: jekyll-theme-minimal  # або інша тема
```

### Додавання нових сторінок

1. Створіть новий `.md` файл у `docs/`
2. Додайте front matter:

```markdown
---
layout: default
title: Назва сторінки
permalink: /page-name.html
---
```

3. Додайте у навігацію у `_layouts/default.html`

## Перевірка

### Чеклист перед публікацією

- [ ] Оновлено `baseurl` у `_config.yml`
- [ ] Оновлено `url` у `_config.yml`
- [ ] Всі посилання працюють
- [ ] CSS та JS файли завантажуються
- [ ] Навігація працює
- [ ] 404 сторінка працює
- [ ] Адаптивний дизайн перевірено

### Тестування локально

```bash
# Перевірте що Jekyll працює
bundle exec jekyll build

# Перевірте що немає помилок
bundle exec jekyll serve --trace
```

---

<div class="alert alert-success">
  <strong>Готово!</strong> Всі файли для веб-сторінки створені та готові до публікації! 🚀
</div>

