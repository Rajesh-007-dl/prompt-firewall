/**
 * app.js: Main controller for NIYAM AI Governance UI
 * Integrates Phase 1 UX Interceptor and Phase 5 Backend API.
 */

import UXInterceptor from './ux_interceptor.js';

const chatHistory = document.getElementById('chat-history');
const userInput = document.getElementById('user-input');
const sendBtn = document.getElementById('send-btn');

/**
 * Renders a chat message to the UI.
 * @param {string} text - Message content
 * @param {string} type - 'user', 'system', 'blocked', 'intercepted'
 * @param {object} payload - Phase 5 Explainability Payload (optional)
 * @returns {HTMLElement} - The created message element
 */
function renderMessage(text, type, payload = null) {
    const div = document.createElement('div');
    div.className = `message ${type}-message`;
    
    let content = `<div>${text}</div>`;
    
    if (payload) {
        const confidence = (payload.confidence_score * 100).toFixed(1);
        const layerBadgeClass = type === 'blocked' ? 'badge-red' : (type === 'intercepted' ? 'badge-amber' : 'badge-blue');
        
        content += `
            <div class="explainability-payload">
                <span class="layer-badge ${layerBadgeClass}">${payload.layer.replace(/_/g, ' ')}</span>
                <p><strong>Reason:</strong> ${payload.reason}</p>
                ${payload.flagged_entity ? `<p><strong>Flagged:</strong> ${payload.flagged_entity}</p>` : ''}
                <div class="confidence-bar">
                    <div class="confidence-fill" style="width: ${confidence}%"></div>
                </div>
                <div style="font-size: 0.7rem; color: #8b949e; margin-top: 5px;">
                    Confidence: ${confidence}% | Latency: ${payload.response_time_ms.toFixed(1)}ms
                </div>
                ${payload.metadata && payload.metadata.redacted_view ? `<p style="margin-top: 8px;"><strong>Redacted View:</strong> <code style="background:rgba(0,0,0,0.5); padding: 2px 4px;">${payload.metadata.redacted_view}</code></p>` : ''}
                ${payload.metadata && payload.metadata.decloaked ? `<p style="margin-top: 5px; color: #58a6ff;">✨ Normalization Engine (Phase 2): Input was de-cloaked before scanning.</p>` : ''}
            </div>
        `;
    }

    div.innerHTML = content;
    chatHistory.appendChild(div);
    chatHistory.scrollTop = chatHistory.scrollHeight;
    return div;
}

/**
 * Calls the backend security gateway.
 */
async function callGateway(text) {
    try {
        const r = await fetch('http://127.0.0.1:8000/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_input: text, user_id: 'ui-tester-1' })
        });

        const result = await r.json();

        if (r.status === 400 || !result.is_safe) {
            const data = result.detail || result;
            renderMessage(`[Access Blocked] Intent security policy violation.`, 'blocked', data);
        } else {
            renderMessage(`Response: Input is safe. ${result.reason || ""}`, 'system', result);
        }
    } catch (e) {
        renderMessage(`Backend Error: Is the API service running?`, 'system');
        console.error(e);
    }
}

/**
 * Event listener for real-time scanning (Phase 1 Advisory)
 */
userInput.addEventListener('input', () => {
    const text = userInput.value;
    const advisoryBubble = document.getElementById('advisory-bubble');
    
    if (!text.trim()) {
        advisoryBubble.style.display = 'none';
        return;
    }

    const finding = UXInterceptor.intercept(text);
    if (finding) {
        advisoryBubble.innerHTML = `⚠️ <strong>Advisory:</strong> Potential ${finding.name} detected. Removal recommended.`;
        advisoryBubble.style.display = 'block';
    } else {
        advisoryBubble.style.display = 'none';
    }
});

/**
 * Main send handler with Phase 1 Frictionless Enforcement.
 */
async function sendMessage() {
    const text = userInput.value.trim();
    if (!text) return;

    // Reset advisory bubble
    document.getElementById('advisory-bubble').style.display = 'none';

    // --- PHASE 1: UX INTERCEPTOR (Hard Edge Block) ---
    const localBlock = UXInterceptor.intercept(text);
    if (localBlock) {
        // Render User Message anyway so they see what they typed
        renderMessage(text, 'user');
        
        // Block immediately without any "Proceed" option
        renderMessage(`[Access Blocked] Frontend policy prevents sending sensitive ${localBlock.name} data.`, 'blocked', {
            layer: 'UX_INTERCEPTOR',
            reason: localBlock.message,
            confidence_score: 1.0,
            response_time_ms: 0.1
        });
        
        userInput.value = ''; // Clear for security
        return;
    }

    // 1. Render User Message for safe inputs
    renderMessage(text, 'user');
    userInput.value = '';

    // --- PHASE 5: DIRECT BACKEND CALL ---
    await callGateway(text);
}

sendBtn.addEventListener('click', sendMessage);
userInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') sendMessage();
});
