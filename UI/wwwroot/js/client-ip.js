window.talonClientIp = {
    get: function () {
        return fetch('/client-ip', { cache: 'no-store', credentials: 'same-origin' })
            .then(response => response.ok ? response.text() : null)
            .then(value => value && value.trim().length <= 45 ? value.trim() : null)
            .catch(() => null);
    }
};
