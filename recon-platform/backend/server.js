const express = require('express');
const cors = require('cors');
const http = require('http');
const WebSocket = require('ws');
const { v4: uuidv4 } = require('uuid');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

app.use(cors());
app.use(express.json());

// In-memory scan storage (use Redis/DB in production)
const scans = new Map();
const clients = new Map();

// WebSocket connection handler
wss.on('connection', (ws, req) => {
  const scanId = new URL(req.url, 'ws://localhost').searchParams.get('scanId');
  if (scanId) {
    clients.set(scanId, ws);
    ws.on('close', () => clients.delete(scanId));
  }
});

// Broadcast progress to connected client
function broadcast(scanId, data) {
  const ws = clients.get(scanId);
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(data));
  }
}

// Routes
app.use('/api/scan', require('./routes/scan')(scans, broadcast));
app.use('/api/report', require('./routes/report')(scans));

const PORT = process.env.PORT || 3001;
server.listen(PORT, () => {
  console.log(`Recon Platform API running on port ${PORT}`);
});
