// Main JavaScript for BanyScanVir Documentation

(function() {
    'use strict';

    // Highlight active navigation item
    function highlightActiveNav() {
        const currentPath = window.location.pathname;
        const navLinks = document.querySelectorAll('.main-nav a');
        
        navLinks.forEach(link => {
            const linkPath = new URL(link.href).pathname;
            if (currentPath === linkPath || currentPath.endsWith(linkPath)) {
                link.classList.add('active');
            }
        });
    }

    // Smooth scroll for anchor links
    function initSmoothScroll() {
        document.querySelectorAll('a[href^="#"]').forEach(anchor => {
            anchor.addEventListener('click', function (e) {
                const href = this.getAttribute('href');
                if (href !== '#' && href.length > 1) {
                    e.preventDefault();
                    const target = document.querySelector(href);
                    if (target) {
                        target.scrollIntoView({
                            behavior: 'smooth',
                            block: 'start'
                        });
                    }
                }
            });
        });
    }

    // Copy code blocks
    function initCodeCopy() {
        document.querySelectorAll('pre code').forEach(block => {
            const button = document.createElement('button');
            button.className = 'copy-button';
            button.textContent = 'Копіювати';
            button.addEventListener('click', function() {
                const text = block.textContent;
                navigator.clipboard.writeText(text).then(() => {
                    button.textContent = 'Скопійовано!';
                    setTimeout(() => {
                        button.textContent = 'Копіювати';
                    }, 2000);
                });
            });
            
            const pre = block.parentElement;
            if (pre && !pre.querySelector('.copy-button')) {
                pre.style.position = 'relative';
                pre.appendChild(button);
            }
        });
    }

    // Table of contents generator
    function generateTOC() {
        const tocContainer = document.querySelector('#table-of-contents');
        if (!tocContainer) return;

        const headings = document.querySelectorAll('h2, h3');
        if (headings.length === 0) return;

        const tocList = document.createElement('ul');
        tocList.className = 'toc-list';

        headings.forEach((heading, index) => {
            const id = heading.id || `heading-${index}`;
            heading.id = id;

            const listItem = document.createElement('li');
            listItem.className = heading.tagName.toLowerCase();

            const link = document.createElement('a');
            link.href = `#${id}`;
            link.textContent = heading.textContent;
            link.addEventListener('click', function(e) {
                e.preventDefault();
                heading.scrollIntoView({ behavior: 'smooth' });
            });

            listItem.appendChild(link);
            tocList.appendChild(listItem);
        });

        tocContainer.appendChild(tocList);
    }

    // Initialize when DOM is ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    function init() {
        highlightActiveNav();
        initSmoothScroll();
        initCodeCopy();
        generateTOC();
    }
})();

