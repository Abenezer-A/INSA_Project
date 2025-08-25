const express = require('express');
const app = express();
const HTTP_PORT = 8080;

// Use Express's built-in JSON parser for request bodies
app.use(express.json());

/**
 * In-memory data store for tracking tokens and their interactions.
 * In a production system, this would be replaced with a database like Redis.
 * The structure is a Map where:
 *   key = secret_token (string)
 *   value = { interacted: boolean, timestamp: Date | null }
 */
const interactionStore = new Map();

/**
 * Middleware to catch all incoming interactions.
 * This runs for every request and checks if the hostname corresponds to a registered token.
 */
app.use((req, res, next) => {
    // Extract the subdomain, which should be the secret token
    const host = req.get('host'); // e.g., "abcde-123.awavs.oob:8080"
    const token = host.split('.')[0];

    // If the token exists in our store, mark it as interacted
    if (interactionStore.has(token)) {
        const interaction = interactionStore.get(token);
        interaction.interacted = true;
        interaction.timestamp = new Date();
        interactionStore.set(token, interaction);
        
        console.log(`[OOB Server] Interaction DETECTED for token: ${token}`);
    }
    
    // Continue to the next middleware or route handler
    next();
});

/**
 * Endpoint to register a new token for tracking.
 * POST /register
 * Body: { "token": "your-secret-token" }
 */
app.post('/register', (req, res) => {
    const { token } = req.body;
    if (!token) {
        return res.status(400).json({ error: 'Token is required' });
    }

    // Initialize the token in our store
    interactionStore.set(token, { interacted: false, timestamp: null });
    console.log(`[OOB Server] Registered new token: ${token}`);
    res.status(201).json({ message: 'Token registered successfully' });
});

/**
 * Endpoint to verify if an interaction has occurred for a given token.
 * GET /verify?token=your-secret-token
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

/**
 * A simple endpoint to view all logged interactions for debugging.
 */
app.get('/logs', (req, res) => {
    const logs = Object.fromEntries(interactionStore);
    res.status(200).json(logs);
});

app.listen(HTTP_PORT, () => {
    console.log(`[OOB Server] Advanced OOB service listening on port ${HTTP_PORT}`);
});