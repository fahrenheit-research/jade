import express from "express";
import { createHash } from "crypto";

const app = express();
app.get("/health", (_req, res) => res.json({ ok: true, build: createHash("md5").update("1.8.0").digest("hex") }));
app.listen(8080);
