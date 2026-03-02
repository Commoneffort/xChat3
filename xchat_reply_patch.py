f = "/home/jack/xchat3/webapp/public/xchat-1772375455.js"
with open(f) as fh:
    c = fh.read()

# 3. dblclick listener
old3 = "            const isSent = el.classList.contains('sent');\n\n            // Right-click"
new3 = "            const isSent = el.classList.contains('sent');\n            const msgDirection = isSent ? 'sent' : 'received';\n\n            // Double-click to reply\n            el.addEventListener('dblclick', (e) => { e.preventDefault(); setReplyTo(msgId, msgText, msgDirection); });\n\n            // Right-click"
assert old3 in c, "3 FAIL"
c = c.replace(old3, new3, 1)
print("3. dblclick")

# 4+5. Quote block + inject into template
old4 = "            // Build text content HTML\n            let textHtml = '';\n            if (textContent) {\n                textHtml = renderMarkdown(textContent);\n            }\n\n            html += `\n                <div class=\"message ${direction}${streamingClass}\" data-msg-id=\"${msg.id}\">"
new4 = "            // Build text content HTML\n            let textHtml = '';\n            if (textContent) {\n                textHtml = renderMarkdown(textContent);\n            }\n\n            let quoteHtml = '';\n            if (msg.replyTo && msg.replyTo.content) {\n                const qText = escapeHtml(msg.replyTo.content.slice(0, 100));\n                quoteHtml = '<div style=\"border-left:3px solid var(--accent,#7c3aed);padding:4px 8px;margin-bottom:4px;font-size:12px;color:var(--text-muted,#aaa);border-radius:2px;background:rgba(255,255,255,0.04);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;\">' + qText + (msg.replyTo.content.length > 100 ? '\\u2026' : '') + '</div>';\n            }\n\n            html += `\n                <div class=\"message ${direction}${streamingClass}\" data-msg-id=\"${msg.id}\">"
assert old4 in c, "4 FAIL"
c = c.replace(old4, new4, 1)
print("4. quote block")

old5 = "                    ${fileHtml}\n                    ${textHtml ? `<div class=\"message-content\">"
new5 = "                    ${quoteHtml}\n                    ${fileHtml}\n                    ${textHtml ? `<div class=\"message-content\">"
assert old5 in c, "5 FAIL"
c = c.replace(old5, new5, 1)
print("5. quoteHtml in template")

# 6. Extract replyTo in processIncomingMessage
old6 = "        const content = new TextDecoder().decode(plaintext);\n\n        return {"
new6 = "        const content = new TextDecoder().decode(plaintext);\n        let replyTo = null;\n        try { const p = JSON.parse(content); if (p && p.replyTo) replyTo = p.replyTo; } catch(_) {}\n\n        return {"
assert old6 in c, "6 FAIL"
c = c.replace(old6, new6, 1)
print("6. replyTo in processIncoming")

# 6b. Add replyTo field to the returned object
old6b = "            content,\n            timestamp: msg.timestamp,\n            direction: isSent ? 'sent' : 'received',"
new6b = "            content,\n            replyTo,\n            timestamp: msg.timestamp,\n            direction: isSent ? 'sent' : 'received',"
assert old6b in c, "6b FAIL"
c = c.replace(old6b, new6b, 1)
print("6b. replyTo field in return")

# 7. Add replyTo to send payload
old7 = "        // Backward-compat: pure text stays as plain string, not JSON\n        const finalContent = fileData ? JSON.stringify(messagePayload) : content;"
new7 = "        if (state.replyTo) messagePayload.replyTo = { id: state.replyTo.id, content: state.replyTo.content };\n        // Backward-compat: pure text (no file, no reply) stays as plain string\n        const finalContent = (fileData || state.replyTo) ? JSON.stringify(messagePayload) : content;"
assert old7 in c, "7 FAIL"
c = c.replace(old7, new7, 1)
print("7. replyTo in payload")

# 8. replyTo on local sent message
old8 = "            text: content,   // Include original text\n        };"
new8 = "            text: content,\n            replyTo: state.replyTo ? { id: state.replyTo.id, content: state.replyTo.content } : null,\n        };"
assert old8 in c, "8 FAIL"
c = c.replace(old8, new8, 1)
print("8. replyTo on local message")

# 9. clearReplyTo after send
old9 = "        input.value = '';\n        input.style.height = 'auto';\n        updateContactsList();\n        renderMessages();\n\n    } catch (e) {\n        console.error('Send failed:', e);"
new9 = "        input.value = '';\n        input.style.height = 'auto';\n        clearReplyTo();\n        updateContactsList();\n        renderMessages();\n\n    } catch (e) {\n        console.error('Send failed:', e);"
if old9 in c:
    c = c.replace(old9, new9, 1)
    print("9. clearReplyTo after send")
else:
    print("9. SKIP")

# 10. clearReplyTo on chat switch
old10 = "window.selectChat = function(address) {\n    try {\n        state.activeChat = address;\n"
new10 = "window.selectChat = function(address) {\n    try {\n        state.activeChat = address;\n        clearReplyTo();\n"
if old10 in c:
    c = c.replace(old10, new10, 1)
    print("10. clearReplyTo on chat switch")

with open(f, "w") as fh:
    fh.write(c)
print("DONE")
