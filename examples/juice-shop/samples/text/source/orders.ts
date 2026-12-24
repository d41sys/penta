import express, { Request, Response } from 'express';
import axios from 'axios';
import { pool } from './pool';

export const orders = express.Router();

orders.get('/orders/:id', async (req: Request, res: Response) => {
  const rows = await pool.query(`SELECT * FROM orders WHERE id = ${req.params.id}`);
  res.json(rows);
});

orders.post('/orders/webhook', async (req: Request, res: Response) => {
  const reply = await axios.get(req.body.callback);
  res.json({ status: reply.status });
});
