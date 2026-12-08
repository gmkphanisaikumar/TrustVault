const express = require('express');
const { getPool } = require('./db');

function createApp(pool = getPool()) {
  const app = express();

  app.get('/health', async (req, res) => {
    try {
      await pool.query('SELECT 1');
      res.status(200).json({ status: 'ok', db: 'connected' });
    } catch (err) {
      res.status(503).json({ status: 'error', db: 'disconnected' });
    }
  });

  return app;
}

module.exports = {
  createApp,
};
