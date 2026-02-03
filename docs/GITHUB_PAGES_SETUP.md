# Інструкція з налаштування GitHub Pages

Цей файл описує як опублікувати документацію BanyScanVir на GitHub Pages.

## Крок 1: Підготовка репозиторію

Переконайтеся що всі файли документації знаходяться у папці `docs/`:

```
BanyScanVir/
├── docs/
│   ├── index.md
│   ├── getting-started.md
│   ├── configuration.md
│   ├── api.md
│   ├── development.md
│   ├── contributing.md
│   ├── faq.md
│   ├── license.md
│   └── _config.yml
└── ...
```

## Крок 2: Налаштування GitHub Pages

1. Перейдіть у ваш репозиторій на GitHub
2. Натисніть **Settings** (Налаштування)
3. У лівому меню знайдіть **Pages**
4. У розділі **Source**:
   - Виберіть **Deploy from a branch**
   - Branch: виберіть `main` (або `master`)
   - Folder: виберіть `/docs`
5. Натисніть **Save**

## Крок 3: Оновлення _config.yml

Відредагуйте `docs/_config.yml` та змініть:

```yaml
baseurl: "/BanyScanVir"  # Замініть на назву вашого репозиторію
url: "https://yourusername.github.io"  # Замініть на ваш GitHub username
```

## Крок 4: Commit та Push

```bash
git add docs/
git commit -m "Додано документацію для GitHub Pages"
git push origin main
```

## Крок 5: Очікування публікації

GitHub Pages зазвичай публікує сайт протягом 1-2 хвилин. Ви можете перевірити статус у Settings → Pages.

## Крок 6: Перевірка

Після публікації ваш сайт буде доступний за адресою:

```
https://yourusername.github.io/BanyScanVir/
```

## Використання Jekyll теми

Якщо хочете використовувати іншу тему Jekyll:

1. Відредагуйте `docs/_config.yml`:

```yaml
theme: jekyll-theme-minimal  # або інша тема
```

Популярні теми:
- `jekyll-theme-minimal`
- `jekyll-theme-cayman`
- `jekyll-theme-hacker`
- `jekyll-theme-midnight`

## Кастомний CSS (опціонально)

Створіть файл `docs/assets/css/style.css`:

```css
.alert {
    padding: 15px;
    margin-bottom: 20px;
    border: 1px solid transparent;
    border-radius: 4px;
}

.alert-info {
    color: #31708f;
    background-color: #d9edf7;
    border-color: #bce8f1;
}

.alert-warning {
    color: #8a6d3b;
    background-color: #fcf8e3;
    border-color: #faebcc;
}

.alert-success {
    color: #3c763d;
    background-color: #dff0d8;
    border-color: #d6e9c6;
}
```

Додайте у `docs/_config.yml`:

```yaml
# Custom CSS
sass:
  style: compressed
```

## Troubleshooting

### Сайт не публікується

1. Перевірте що файли у папці `docs/`
2. Перевірте що `_config.yml` правильний
3. Перевірте логи у Settings → Pages → Build logs

### Сторінки не знаходяться

Перевірте що `baseurl` у `_config.yml` відповідає назві репозиторію.

### Навігація не працює

Переконайтеся що посилання у файлах використовують правильні шляхи:

```markdown
[Швидкий старт](getting-started.html)  # Правильно
[Швидкий старт](getting-started.md)     # Неправильно
```

## Оновлення документації

Після змін у документації:

```bash
git add docs/
git commit -m "Оновлено документацію"
git push origin main
```

GitHub автоматично перебудує сайт.

---

<div class="alert alert-success">
  <strong>Готово!</strong> Ваша документація тепер доступна на GitHub Pages!
</div>

