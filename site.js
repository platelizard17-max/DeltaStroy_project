"use strict";
(() => {
    const feed = document.querySelector('#feed');
    const topic = document.querySelector('#feed-topic');
    const order = document.querySelector('#feed-order');
    const count = document.querySelector('#feed-count');
    if (feed && topic && order && count) {
        const posts = [...feed.querySelectorAll('details')];
        const dates = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'long', timeZone: 'UTC' });
        for (const post of posts) {
            const time = post.querySelector('time');
            time.textContent = dates.format(new Date(time.dateTime));
            const category = post.dataset.topic;
            if (![...topic.options].some(option => option.value === category)) {
                topic.add(new Option(category, category));
            }
        }
        function matches(post, category) {
            if (category === 'Статьи')
                return post.dataset.topic !== 'Новости';
            return !category || category === post.dataset.topic;
        }
        const refresh = () => {
            const sorted = order.value === 'old' ? [...posts].reverse() : posts;
            let visible = 0;
            for (const post of sorted) {
                post.hidden = !matches(post, topic.value);
                if (!post.hidden)
                    visible++;
                feed.append(post);
            }
            count.textContent = visible ? 'Публикаций: ' + visible : 'Публикаций пока нет';
        };
        topic.addEventListener('change', refresh);
        order.addEventListener('change', refresh);
        refresh();
    }
    const featured = document.querySelector('#featured-projects');
    if (featured) {
        document.querySelectorAll('[data-featured-projects]').forEach(container => {
            container.append(featured.content.cloneNode(true));
        });
    }
    const projects = document.querySelector('#completed-projects');
    const projectControls = document.querySelector('.project-controls');
    if (projects && projectControls) {
        const [previous, next] = projectControls.querySelectorAll('button');
        const updateControls = () => {
            const end = projects.scrollWidth - projects.clientWidth;
            projectControls.hidden = end < 2;
            previous.disabled = projects.scrollLeft < 2;
            next.disabled = projects.scrollLeft >= end - 1;
        };
        const scrollByCard = (direction) => {
            const cards = Array.from(projects.children);
            const end = projects.scrollWidth - projects.clientWidth;
            const start = cards[0].offsetLeft;
            const stops = cards.map(card => Math.min(end, card.offsetLeft - start));
            const current = projects.scrollLeft;
            const target = direction > 0
                ? stops.find(stop => stop > current + 1)
                : stops.reverse().find(stop => stop < current - 1);
            if (target === undefined)
                return;
            const behavior = matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth';
            projects.scrollTo({ left: target, behavior });
            updateControls();
        };
        previous.addEventListener('click', () => scrollByCard(-1));
        next.addEventListener('click', () => scrollByCard(1));
        projects.addEventListener('scroll', updateControls, { passive: true });
        new ResizeObserver(updateControls).observe(projects);
        updateControls();
    }
    const menuToggle = document.querySelector('.menu-toggle');
    const mainMenu = document.getElementById('main-menu');
    if (menuToggle && mainMenu) {
        const mobile = window.matchMedia('(max-width:660px)');
        const setMenuOpen = (open) => menuToggle.setAttribute('aria-expanded', String(open));
        setMenuOpen(false);
        menuToggle.addEventListener('click', () => {
            setMenuOpen(menuToggle.getAttribute('aria-expanded') !== 'true');
        });
        mainMenu.addEventListener('click', event => {
            if (!mobile.matches || !(event.target instanceof Element) || !event.target.closest('a'))
                return;
            setMenuOpen(false);
            menuToggle.focus({ preventScroll: true });
        });
        window.addEventListener('keydown', event => {
            if (event.key !== 'Escape' || !mobile.matches || menuToggle.getAttribute('aria-expanded') !== 'true')
                return;
            setMenuOpen(false);
            menuToggle.focus({ preventScroll: true });
        });
        mobile.addEventListener('change', () => setMenuOpen(false));
        window.addEventListener('hashchange', () => setMenuOpen(false));
    }
    const homeSections = new Map([
        ['about', 'about'],
        ['home-services', 'services-overview'],
        ['home-projects', 'portfolio-overview'],
        ['home-contacts', 'footer-contacts'],
        ['request', 'request'],
    ]);
    const pages = Array.from(document.querySelectorAll('[data-page]'));
    function navigate(animate = false) {
        const route = location.hash.slice(1);
        const service = /^service-[1-4]$/.test(route) ? document.getElementById(route) : null;
        const page = pages.find(element => element.dataset.page === (service ? 'services' : route)) ?? pages[0];
        pages.forEach(element => { element.hidden = element !== page; });
        document.querySelectorAll('nav a').forEach(link => {
            const active = link.hash === location.hash ||
                (link.hash === '#home-services' && page.dataset.page === 'services') ||
                (link.hash === '#home-projects' && page.classList.contains('portfolio-page')) ||
                (link.hash === '#home-contacts' && page.dataset.page === 'contacts');
            if (active)
                link.setAttribute('aria-current', 'location');
            else
                link.removeAttribute('aria-current');
        });
        const sectionId = homeSections.get(route);
        if (sectionId) {
            const smooth = animate && !matchMedia('(prefers-reduced-motion: reduce)').matches;
            document.getElementById(sectionId)?.scrollIntoView({ behavior: smooth ? 'smooth' : 'instant' });
        }
        else if (service instanceof HTMLDetailsElement) {
            service.open = true;
            service.scrollIntoView();
        }
        else {
            window.scrollTo(0, 0);
        }
    }
    document.addEventListener('click', event => {
        if (event.defaultPrevented || event.button !== 0 ||
            event.ctrlKey || event.metaKey || event.shiftKey || event.altKey ||
            !(event.target instanceof Element))
            return;
        const link = event.target.closest('a[href^="#"]');
        if (!link || link.target || !homeSections.has(link.hash.slice(1)))
            return;
        event.preventDefault();
        if (location.hash !== link.hash)
            history.pushState(null, '', link.hash);
        navigate(true);
    });
    window.addEventListener('hashchange', () => navigate());
    navigate();
    const viewer = document.querySelector('#project-viewer');
    if (viewer && typeof viewer.showModal === 'function') {
        let galleryLinks = [];
        const preview = viewer.querySelector('img');
        const caption = viewer.querySelector('figcaption');
        let current = 0;
        const showImage = (index) => {
            current = (index + galleryLinks.length) % galleryLinks.length;
            const link = galleryLinks[current];
            const thumbnail = link.querySelector('img');
            if (preview && caption) {
                preview.src = link.href;
                preview.alt = thumbnail?.alt ?? '';
                const description = link.closest('figure')?.querySelector('figcaption')?.textContent ?? preview.alt;
                caption.textContent = `${description} · ${current + 1} / ${galleryLinks.length}`;
            }
        };
        document.querySelectorAll('[data-gallery-title]').forEach(section => {
            const links = [...section.querySelectorAll('.mgu-gallery a, .gallery-cover')];
            links.forEach((link, index) => {
                link.addEventListener('click', event => {
                    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)
                        return;
                    event.preventDefault();
                    galleryLinks = links;
                    viewer.setAttribute('aria-label', section.dataset.galleryTitle ?? 'Галерея проекта');
                    showImage(index);
                    viewer.showModal();
                });
            });
        });
        viewer.querySelector('.gallery-close')?.addEventListener('click', () => viewer.close());
        viewer.querySelector('.gallery-previous')?.addEventListener('click', () => showImage(current - 1));
        viewer.querySelector('.gallery-next')?.addEventListener('click', () => showImage(current + 1));
        viewer.addEventListener('keydown', event => {
            if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
                event.preventDefault();
                showImage(current + (event.key === 'ArrowLeft' ? -1 : 1));
            }
        });
        window.addEventListener('hashchange', () => {
            if (viewer.open)
                viewer.close();
        });
    }
    const form = document.getElementById('form');
    const status = document.getElementById('status');
    if (!(form instanceof HTMLFormElement) || !status)
        return;
    const submitButton = form.querySelector('button[type="submit"]');
    const phone = form.elements.namedItem('phone');
    const filesInput = form.elements.namedItem('files');
    if (!submitButton || !(phone instanceof HTMLInputElement) || !(filesInput instanceof HTMLInputElement))
        return;
    const controls = [...form.querySelectorAll('input, textarea, button')];
    const totalFileLimit = 20 * 1024 * 1024;
    const singleFileLimit = 10 * 1024 * 1024;
    let requestId;
    const showStatus = (message, state = '') => {
        status.dataset.state = state;
        status.textContent = message;
    };
    const fileDrop = filesInput.closest('.file-drop');
    if (fileDrop) {
        fileDrop.addEventListener('dragover', event => {
            if (!event.dataTransfer?.types.includes('Files'))
                return;
            event.preventDefault();
            event.dataTransfer.dropEffect = filesInput.disabled ? 'none' : 'copy';
            if (!filesInput.disabled)
                fileDrop.dataset.dragging = '';
        });
        fileDrop.addEventListener('dragleave', event => {
            if (event.relatedTarget instanceof Node && fileDrop.contains(event.relatedTarget))
                return;
            delete fileDrop.dataset.dragging;
        });
        fileDrop.addEventListener('drop', event => {
            const files = event.dataTransfer?.files;
            if (!files?.length)
                return;
            event.preventDefault();
            delete fileDrop.dataset.dragging;
            if (filesInput.disabled)
                return;
            filesInput.files = files;
            filesInput.dispatchEvent(new Event('input', { bubbles: true }));
        });
    }
    form.addEventListener('input', () => {
        requestId = undefined;
        if (status.dataset.state === 'success')
            showStatus('');
    });
    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        if (submitButton.disabled)
            return;
        const data = new FormData(form);
        if (!phone.value.trim() && !String(data.get('email') ?? '').trim()) {
            showStatus('Укажите телефон или электронную почту.', 'error');
            phone.focus();
            return;
        }
        const files = Array.from(filesInput.files ?? []);
        if (files.some(file => !/\.(pdf|dwg|doc|docx|xls|xlsx|zip)$/i.test(file.name))) {
            showStatus('Выберите PDF, DWG, DOC, DOCX, XLS, XLSX или ZIP.', 'error');
            filesInput.focus();
            return;
        }
        if (files.length > 5 || files.some(file => file.size > singleFileLimit) ||
            files.reduce((sum, file) => sum + file.size, 0) > totalFileLimit) {
            showStatus('Уменьшите количество или размер вложений.', 'error');
            filesInput.focus();
            return;
        }
        if (location.protocol === 'file:') {
            showStatus('В локальном просмотре форма недоступна. Напишите нам на почту или в Telegram.', 'error');
            return;
        }
        if (!globalThis.crypto?.randomUUID) {
            showStatus('Для отправки откройте защищённую версию сайта или напишите нам на почту.', 'error');
            return;
        }
        requestId ??= crypto.randomUUID();
        data.set('requestId', requestId);
        controls.forEach(control => { control.disabled = true; });
        showStatus('Отправляем заявку…');
        try {
            const response = await fetch('/api/requests', { method: 'POST', body: data });
            const result = await response.json();
            if (!response.ok || result?.ok !== true) {
                showStatus(typeof result?.error === 'string' && result.error ? result.error : 'Не удалось подтвердить отправку. Попробуйте ещё раз.', 'error');
                return;
            }
            form.reset();
            requestId = undefined;
            showStatus('Благодарим за вашу заявку! Ваша заявка принята, мы свяжемся с Вами в ближайшее время!', 'success');
            status.scrollIntoView({ block: 'nearest' });
        }
        catch {
            showStatus('Не удалось подтвердить отправку. Попробуйте ещё раз.', 'error');
        }
        finally {
            controls.forEach(control => { control.disabled = false; });
        }
    });
})();
