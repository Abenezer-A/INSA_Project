const express = require('express');
const rateLimit = require('express-rate-limit'); // FIXED: Import rate-limit package
const app = express();
const HTTP_PORT = 8080;
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // FIXED: 24 hour Time-To-Live for tokens

app.use(express.json());

/**
 * In-memory data store for tracking tokens and their interactions.
 * Structure is a Map where:
 *   key = secret_token (string)
 *   value = { interacted: boolean, timestamp: Date | null, registeredAt: Date }
 */
const interactionStore = new Map();

// FIXED: Add rate limiting to all API endpoints to prevent abuse and DoS.
const apiLimiter = rateLimit({
	windowMs: 15 * 60 * 1000, // 15 minutes
	max: 100, // Limit each IP to 100 requests per window
	standardHeaders: true,
	legacyHeaders: false,
});
app.use(apiLimiter);

/**
 * Middleware to catch all incoming interactions.
 */
app.use((req, res, next) => {
    const host = req.get('host');
    const token = host.split('.')[0];
    if (interactionStore.has(token)) {
        const interaction = interactionStore.get(token);
        interaction.interacted = true;
        interaction.timestamp = new Date();
        interactionStore.set(token, interaction);
        console.log(`[OOB Server] Interaction DETECTED for token: ${token}`);
    }
    next();
});

/**
 * Endpoint to register a new token for tracking.
 */
app.post('/register', (req, res) => {
    const { token } = req.body;
    if (!token) {
        return res.status(400).json({ error: 'Token is required' });
    }
    // FIXED: Store registration timestamp for TTL cleanup.
    interactionStore.set(token, { interacted: false, timestamp: null, registeredAt: new Date() });
    console.log(`[OOB Server] Registered new token: ${token}`);
    res.status(201).json({ message: 'Token registered successfully' });
});

/**
 * Endpoint to verify if an interaction has occurred for a given token.
 */
app.get('/verify', (req, res) => {
    const { token } = req.query;
    if (!token) {
        return res.status(400).json({ error: 'Token query parameter is required' });
    }

    if (!interactionStore.has(token)) {
        return res.status(404).json({ error: 'Token not found or not registered' });
    }

    const interaction = interactionStore.get(token);
    res.status(200).json({
        token: token,
        interacted: interaction.interacted,
        timestamp: interaction.timestamp,
    });
});

// FIXED: Removed the insecure /logs endpoint that caused information disclosure.

// FIXED: Add a periodic cleanup function to remove expired tokens and prevent memory exhaustion.
function cleanupExpiredTokens() {
    const now = new Date();
    for (const [token, data] of interactionStore.entries()) {
        const age = now - data.registeredAt;
        if (age > TOKEN_TTL_MS) {
            interactionStore.delete(token);
            console.log(`[OOB Server] Cleaned up expired token: ${token}`);
        }
    }
}

// Run cleanup every 30 minutes
setInterval(cleanupExpiredTokens, 30 * 60 * 1000);


app.listen(HTTP_PORT, () => {
    console.log(`[OOB Server] Advanced OOB service listening on port ${HTTP_PORT}`);
});
