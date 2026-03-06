/**
 * Phase 1: The "Shift-Left" UX Interceptor
 * Lightweight JavaScript utility for frontend-side security friction.
 */

const UXInterceptor = {
    // Highly structured secret patterns
    PATTERNS: {
        AWS_KEY: /AKIA[0-9A-Z]{16}/,
        CREDIT_CARD: /\b(?:\d[ -]*?){13,16}\b/,
        SSN: /\b\d{3}-\d{2}-\d{4}\b/,
        EMAIL: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
        PHONE: /\b\d{10}\b|(?:\+\d{1,2}\s)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/,
        OPENAI_KEY: /sk[-_][a-zA-Z0-9_]{12,}/,
        GOOGLE_KEY: /AIza[0-9A-Za-z-_]{35}/,
        JWT_TOKEN: /eyJ[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+(?:\.[a-zA-Z0-9-_]+)?/,
        SLACK_TOKEN: /xoxb-[a-zA-Z0-9_-]{12,}/,
        PRIVATE_KEY: /-----BEGIN (RSA|EC|PGP) PRIVATE KEY-----/,
        STRIPE_KEY: /sk_live_[0-9a-zA-Z]{24}/,
        SUPABASE_KEY: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJpc3MiOiJzdXBhYmFzZSIs/,
        DB_PASSWORD_URI: /(?:[a-zA-Z0-9+.-]+:\/\/)?(?:[a-zA-Z0-9_.-]+):([^:@\s]{5,})@/
    },

    /**
     * Scans text for immediate leaks before network transmission.
     * @param {string} text - The user input.
     * @returns {object|null} - Null if safe, or an object with the flagged pattern.
     */
    intercept: function(text) {
        // Strip zero-width and invisible characters before scanning
        const cleanText = text.replace(/[\u200B-\u200D\uFEFF\u00AD\u2060]/g, '');
        
        for (const [name, regex] of Object.entries(this.PATTERNS)) {
            if (regex.test(cleanText)) {
                return {
                    name: name,
                    message: `[Shift-Left Alert] Sensitive pattern detected: ${name}. Please remove this secret before proceeding.`
                };
            }
        }
        return null; // All clear
    },

    /**
     * Example integration for a chat fetch call
     */
    secureFetch: async function(url, options) {
        const body = JSON.parse(options.body);
        const alert = this.intercept(body.user_input || "");
        
        if (alert) {
            console.warn(alert.message);
            // In a real UI, this would render a warning component
            return {
                ok: false,
                status: 400,
                json: () => Promise.resolve({
                    decision: "SOFT_BLOCKED",
                    layer: "UX_INTERCEPTOR",
                    reason: alert.message
                })
            };
        }
        
        return fetch(url, options);
    }
};

export default UXInterceptor;
