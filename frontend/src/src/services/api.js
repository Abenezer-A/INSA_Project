import axios from 'axios';

const api = axios.create({
  baseURL: '/api/v1', // The proxy in package.json will handle the full URL
  headers: {
    'Content-Type': 'application/json',
  },
});

// --- Target Endpoints ---
export const getTargets = () => api.get('/targets/');
export const getTargetById = (id) => api.get(`/targets/${id}`);
export const createTarget = (targetData) => api.post('/targets/', targetData);
export const deleteTarget = (id) => api.delete(`/targets/${id}`);

// --- Scan Endpoints ---
export const getScans = () => api.get('/scans/');
export const getScanById = (id) => api.get(`/scans/${id}`);
export const createScan = (scanData) => api.post('/scans/', scanData);

// --- Health Endpoint ---
export const getHealth = () => axios.get('/health'); // Note: This uses axios directly to hit the root path

export default api;