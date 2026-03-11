(function() {
    var observer = new IntersectionObserver(function(entries) {
        entries.forEach(function(e) {
            if (e.isIntersecting) {
                e.target.classList.add('msg-visible');
            } else {
                // Remove so the animation replays when scrolled back into view
                e.target.classList.remove('msg-visible');
            }
        });
    }, { threshold: 0.05 });

    function observeAll() {
        document.querySelectorAll('.message').forEach(function(m) {
            observer.observe(m);
        });
    }

    // Watch for new messages added to DOM
    var container = document.getElementById('messagesContainer');
    if (container) {
        new MutationObserver(observeAll).observe(container, { childList: true, subtree: true });
    }

    // Also re-scan when chatView is shown
    var chatView = document.getElementById('chatView');
    if (chatView) {
        new MutationObserver(function(muts) {
            muts.forEach(function(m) { if (m.type === 'attributes') observeAll(); });
        }).observe(chatView, { attributes: true, attributeFilter: ['class'] });
    }

    document.addEventListener('DOMContentLoaded', observeAll);
})();
