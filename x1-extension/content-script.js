/**
 * content-script.js — X1 link handler for regular web pages
 *
 * Runs in all page contexts. Responsibilities:
 *  1. Intercept clicks on xchat:// links and forward to service worker
 *     (the browser would normally show "unknown protocol" error)
 *  2. Linkify bare .x1 domain references (plain text, not yet links) → clickable links
 *  3. Intercept clicks on .x1 hyperlinks that would fail DNS, redirect via extension
 *
 * Security:
 *  - No innerHTML manipulation; text nodes processed via DOM APIs only
 *  - Links are only linkified if they match a strict .x1 domain pattern
 *  - xchat:// link targets are validated (base58 contactId format) before forwarding
 *  - No eval, no dynamic script injection
 */

(function () {
    'use strict';

    // Patterns
    const X1_LINK_RE   = /^https?:\/\/([a-zA-Z0-9][a-zA-Z0-9\-]*(\.[a-zA-Z0-9][a-zA-Z0-9\-]*)*)\.x1(\/[^\s]*)?$/i;
    const X1_TEXT_RE   = /\b([a-zA-Z0-9][a-zA-Z0-9\-]*(\.[a-zA-Z0-9][a-zA-Z0-9\-]*)*)\.x1\b/g;
    const XCHAT_URL_RE = /^xchat:\/\/[1-9A-HJ-NP-Za-km-z]{20,100}(@[a-zA-Z0-9._\-]{3,128})?$/;
    const XCHAT_LINK_RE = /^xchat:\/\//i;

    // Tags whose text we should NOT linkify (editable content, code, scripts, etc.)
    const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'TEXTAREA', 'INPUT', 'CODE', 'PRE', 'A']);

    // ── Click interception ─────────────────────────────────────────────────────

    document.addEventListener('click', (e) => {
        const a = e.target.closest('a[href]');
        if (!a) return;

        const href = a.href || '';

        // xchat:// links
        if (XCHAT_LINK_RE.test(href)) {
            if (!XCHAT_URL_RE.test(href)) return; // invalid format — let it fail naturally
            e.preventDefault();
            chrome.runtime.sendMessage({ type: 'xchat_link', href }, () => {
                if (chrome.runtime.lastError) {
                    // Service worker may be asleep — log and ignore
                    console.warn('[X1] Service worker unreachable:', chrome.runtime.lastError.message);
                }
            });
            return;
        }

        // .x1 links that are http(s) — will fail DNS; redirect via extension
        if (X1_LINK_RE.test(href)) {
            e.preventDefault();
            const extId      = chrome.runtime.id;
            const renderUrl  = `chrome-extension://${extId}/renderer/render.html?x1url=${encodeURIComponent(href)}`;
            window.open(renderUrl, '_blank');
        }
    }, true); // capture phase — intercept before page handlers

    // ── Text linkification ─────────────────────────────────────────────────────

    /**
     * Walk all text nodes in the document and wrap "domain.x1" occurrences
     * in <a> tags pointing to the renderer page.
     *
     * Uses TreeWalker for efficiency; avoids processing large live documents entirely.
     * Only runs once per page load.
     */
    function linkifyX1Text() {
        const walker = document.createTreeWalker(
            document.body,
            NodeFilter.SHOW_TEXT,
            {
                acceptNode(node) {
                    const parent = node.parentElement;
                    if (!parent) return NodeFilter.FILTER_REJECT;
                    if (SKIP_TAGS.has(parent.tagName)) return NodeFilter.FILTER_REJECT;
                    if (parent.isContentEditable) return NodeFilter.FILTER_REJECT;
                    if (!X1_TEXT_RE.test(node.textContent)) {
                        X1_TEXT_RE.lastIndex = 0;
                        return NodeFilter.FILTER_REJECT;
                    }
                    X1_TEXT_RE.lastIndex = 0;
                    return NodeFilter.FILTER_ACCEPT;
                },
            }
        );

        const nodes = [];
        let node;
        while ((node = walker.nextNode())) nodes.push(node);

        for (const textNode of nodes) {
            replaceTextNode(textNode);
        }
    }

    function replaceTextNode(textNode) {
        const text  = textNode.textContent;
        const frag  = document.createDocumentFragment();
        let   last  = 0;

        X1_TEXT_RE.lastIndex = 0;
        let match;
        while ((match = X1_TEXT_RE.exec(text)) !== null) {
            const [full] = match;
            const start  = match.index;

            if (start > last) {
                frag.appendChild(document.createTextNode(text.slice(last, start)));
            }

            const a    = document.createElement('a');
            const extId = chrome.runtime.id;
            const url   = `http://${full}`; // normalize to http for resolver
            a.href      = `chrome-extension://${extId}/renderer/render.html?x1url=${encodeURIComponent(url)}`;
            a.target    = '_blank';
            a.rel       = 'noopener noreferrer';
            a.textContent = full;
            a.style.cssText = 'color:#00ffff;text-decoration:underline;cursor:pointer;';
            frag.appendChild(a);

            last = start + full.length;
        }

        if (last < text.length) {
            frag.appendChild(document.createTextNode(text.slice(last)));
        }

        // Only replace if we actually found something
        if (frag.childNodes.length > 1 || (frag.firstChild && frag.firstChild.nodeType === 1)) {
            textNode.parentNode.replaceChild(frag, textNode);
        }
    }

    // Run linkification after DOM is ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', linkifyX1Text);
    } else {
        linkifyX1Text();
    }

})();
