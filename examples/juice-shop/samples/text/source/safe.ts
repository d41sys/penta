import express, { Request, Response } from 'express';
import axios from 'axios';
import { pool } from './pool';

export const orders = express.Router();

orders.get('/orders/:id', async (req: Request, res: Response) => {
  const rows = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);
  res.json(rows);
});

orders.post('/orders/webhook', async (req: Request, res: Response) => {
  const reply = await axios.get('http://127.0.0.1:3001/hooks/' + encodeURIComponent(req.body.hook));
  res.json({ status: reply.status });
});
