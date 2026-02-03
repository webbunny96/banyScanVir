# 🚀 Інструкція з публікації веб-сторінки

## ✅ Створені файли

Всі файли для веб-сторінки GitHub Pages створені та готові до публікації!

### HTML файли
- ✅ `index.html` - Головна сторінка
- ✅ `404.html` - Сторінка помилки
- ✅ `_layouts/default.html` - Базовий layout

### CSS файли
- ✅ `assets/css/style.css` - Основні стилі
- ✅ `assets/css/theme.css` - Тематичні стилі

### JavaScript файли
- ✅ `assets/js/main.js` - Основний функціонал

### Конфігурація
- ✅ `_config.yml` - Jekyll конфігурація
- ✅ `.nojekyll` - Для GitHub Pages
- ✅ `sitemap.xml` - Sitemap
- ✅ `robots.txt` - Robots.txt

## 📋 Кроки для публікації

### 1. Оновіть конфігурацію

Відредагуйте `docs/_config.yml`:

```yaml
baseurl: "/BanyScanVir"  # Замініть на назву ВАШОГО репозиторію
url: "https://yourusername.github.io"  # Замініть на ВАШ GitHub username
```

**Важливо:** Замініть `yourusername` та `BanyScanVir` на реальні значення!

### 2. Commit та Push

```bash
git add docs/
git commit -m "Додано файли для веб-сторінки GitHub Pages"
git push origin main
```

### 3. Налаштуйте GitHub Pages

1. Перейдіть на GitHub у ваш репозиторій
2. Натисніть **Settings** (Налаштування)
3. У лівому меню знайдіть **Pages**
4. У розділі **Source**:
   - Виберіть **Deploy from a branch**
   - **Branch**: `main` (або `master`)
   - **Folder**: `/docs`
5. Натисніть **Save**

### 4. Очікуйте публікації

GitHub Pages зазвичай публікує сайт протягом **1-2 хвилин**.

Перевірити статус можна у **Settings → Pages → Build logs**.

### 5. Перевірте сайт

Після публікації ваш сайт буде доступний за адресою:

```
https://yourusername.github.io/BanyScanVir/
```

## 🎨 Особливості веб-сторінки

- ✅ **Адаптивний дизайн** - працює на мобільних пристроях
- ✅ **Сучасний UI** - градієнтний header, кольорові alert boxes
- ✅ **Інтерактивність** - копіювання коду, smooth scroll
- ✅ **SEO оптимізація** - sitemap, robots.txt, мета-теги
- ✅ **Навігація** - зручна навігація між розділами
- ✅ **Table of Contents** - автоматична генерація TOC

## 🔧 Локальний перегляд (опціонально)

Якщо хочете переглянути документацію локально перед публікацією:

```bash
# Встановіть Jekyll
gem install bundler jekyll

# Встановіть залежності
cd docs
bundle install

# Запустіть локальний сервер
bundle exec jekyll serve

# Відкрийте http://localhost:4000/BanyScanVir/
```

## 📝 Оновлення документації

Після змін у файлах `.md`:

```bash
git add docs/*.md
git commit -m "Оновлено документацію"
git push origin main
```

GitHub автоматично перебудує сайт.

## 🐛 Troubleshooting

### Сайт не публікується

1. Перевірте що файли у папці `docs/`
2. Перевірте що `_config.yml` правильний
3. Перевірте логи у **Settings → Pages → Build logs**

### Сторінки не знаходяться

Перевірте що `baseurl` у `_config.yml` відповідає назві репозиторію.

### CSS/JS не завантажуються

Перевірте що шляхи правильні у `_config.yml`:
- `baseurl: "/BanyScanVir"` має відповідати назві репозиторію

### Навігація не працює

Переконайтеся що посилання у `_layouts/default.html` використовують правильні шляхи з `baseurl`.

## ✅ Checklist перед публікацією

- [ ] Оновлено `baseurl` у `_config.yml`
- [ ] Оновлено `url` у `_config.yml`
- [ ] Всі файли у папці `docs/`
- [ ] Commit та Push виконано
- [ ] GitHub Pages налаштовано
- [ ] Сайт доступний за правильною адресою

---

<div class="alert alert-success">
  <strong>Готово!</strong> Ваша документація тепер доступна як професійний веб-сайт на GitHub Pages! 🎉
</div>

