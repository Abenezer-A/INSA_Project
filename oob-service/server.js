const express = require('express');
const rateLimit = require('express-rate-limit');
const redis = require('redis');

const app = express();
const HTTP_PORT = 8080;
const TOKEN_TTL_SECONDS = 24 * 60 * 60; // 24 hours in seconds for Redis TTL

app.use(express.json());

// --- Redis Client Setup ---
const redisClient = redis.createClient({
    url: 'redis://redis:6379' // Connect to the Redis service defined in docker-compose
});

redisClient.on('error', (err) => console.log('[OOB Server] Redis Client Error', err));
redisClient.connect();

console.log('[OOB Server] Connecting to Redis...');

// Add rate limiting to all API endpoints to prevent abuse and DoS.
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
app.use(async (req, res, next) => {
    const host = req.get('host');
    const token = host.split('.')[0];
    
    try {
        const storedInteraction = await redisClient.get(token);
        if (storedInteraction) {
            const interaction = JSON.parse(storedInteraction);
            interaction.interacted = true;
            interaction.timestamp = new Date();
            // Update the record in Redis without changing its TTL
            await redisClient.set(token, JSON.stringify(interaction), { KEEPTTL: true });
            console.log(`[OOB Server] Interaction DETECTED for token: ${token}`);
        }
    } catch (err) {
        console.error(`[OOB Server] Redis error during interaction check: ${err}`);
    }
    next();
});

/**
 * Endpoint to register a new token for tracking.
 */
app.post('/register', async (req, res) => {
    const { token } = req.body;
    if (!token) {
        return res.status(400).json({ error: 'Token is required' });
    }
    try {
        const interaction = { 
            interacted: false, 
            timestamp: null, 
            registeredAt: new Date() 
        };
        await redisClient.set(token, JSON.stringify(interaction), {
            EX: TOKEN_TTL_SECONDS
        });
        console.log(`[OOB Server] Registered new token: ${token}`);
        res.status(201).json({ message: 'Token registered successfully' });
    } catch (err) {
        console.error(`[OOB Server] Failed to register token in Redis: ${err}`);
        res.status(500).json({ error: 'Internal server error' });
    }
});

/**
 * Endpoint to verify if an interaction has occurred for a given token.
 */
app.get('/verify', async (req, res) => {
    const { token } = req.query;
    if (!token) {
        return res.status(400).json({ error: 'Token query parameter is required' });
    }
    
    try {
        const storedInteraction = await redisClient.get(token);
        if (!storedInteraction) {
            return res.status(404).json({ error: 'Token not found or expired' });
        }

        const interaction = JSON.parse(storedInteraction);
        res.status(200).json({
            token: token,
            interacted: interaction.interacted,
            timestamp: interaction.timestamp,
        });
    } catch (err) {
        console.error(`[OOB Server] Failed to verify token in Redis: ${err}`);
        res.status(500).json({ error: 'Internal server error' });
    }
});

app.listen(HTTP_PORT, () => {
    console.log(`[OOB Server] Advanced OOB service listening on port ${HTTP_PORT}`);
});