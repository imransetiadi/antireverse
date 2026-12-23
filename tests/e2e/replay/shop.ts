// The target of the detection replay (ticket 33): a small shop behind Shield, with the routes the corpus asks for.
// It keeps nothing. A user is the `x-user` header; the password "right" is right.
import type { Shield } from "@antireverse/shield-node";
import express, { type Express } from "express";

const PRODUCTS = 1_000;

export function createShop(shield: Shield): Express {
  const app = express();
  app.disable("x-powered-by");
  app.set("query parser", "extended");
  app.use(shield.express());
  app.use(express.json({ verify: shield.verifyBody }));
  app.use(express.urlencoded({ extended: true, verify: shield.verifyBody }));
  app.use(express.text({ type: "application/xml", verify: shield.verifyBody }));

  const user = (req: express.Request) => req.get("x-user");
  app.get("/", (_req, res) => void res.type("html").send("<h1>Shop</h1>"));
  app.get("/products", (req, res) => void res.json({ page: Number(req.query.page) || 1, products: [] }));
  app.get("/search", (_req, res) => void res.json({ results: [] }));
  app.get("/api/products/:id", (req, res) => {
    const id = Number(req.params.id);
    res.status(id >= 1 && id <= PRODUCTS ? 200 : 404).json({ id });
  });
  app.post("/api/login", (req, res) => {
    res.status(req.body?.password === "right" ? 200 : 401).json({});
  });
  app.get("/api/session", (req, res) => {
    res.status(user(req) !== undefined && req.query.expired === undefined ? 200 : 401).json({});
  });
  // No session lives long enough here to be renewed.
  app.post("/api/session/refresh", (_req, res) => void res.status(401).json({}));
  // Checks the owner: user-<n> owns the orders n, 1000 + n, 2000 + n, …
  app.get("/api/orders/:id", (req, res) => {
    const own = `user-${Number(req.params.id) % 1_000}` === user(req);
    res.status(own ? 200 : 403).json({});
  });
  // The hole of OWASP API1:2023: it does not check the owner.
  app.get("/api/invoices/:id", (req, res) => void res.json({ id: req.params.id }));
  // The same check, but it says "missing": whose note it is, is nobody's business.
  app.get("/api/notes/:id", (req, res) => {
    const own = `user-${Number(req.params.id) % 1_000}` === user(req);
    res.status(own ? 200 : 404).json({});
  });
  app.get("/api/pictures/:name", (req, res) => void res.status(req.params.name.startsWith("lost-") ? 404 : 200).end());
  app.get("/api/tiles/:x/:y", (_req, res) => void res.end());
  app.get("/api/films/:id/:piece", (_req, res) => void res.end());
  app.get("/api/jobs/:id", (_req, res) => void res.status(404).json({}));
  app.get("/api/articles/:id", (_req, res) => void res.status(404).json({}));
  // What becomes of the answer: the replay says it, and no visitor of a shop could.
  app.post(["/api/orders", "/api/cart"], (req, res) => {
    const fate = req.get("x-fate");
    if (fate === "dropped") req.socket.destroy();
    else if (fate === "who") res.set("www-authenticate", "NTLM").sendStatus(401);
    else if (fate === "back") res.redirect(307, req.originalUrl);
    else res.status(fate === "unavailable" ? 503 : 201).json({});
  });
  app.post("/api/accounts", (req, res) => void res.status(req.body?.user === "taken" ? 409 : 201).json({}));
  app.post("/api/comments", (_req, res) => void res.status(201).json({}));
  app.post("/api/import", (_req, res) => void res.status(202).json({}));
  app.get("/api/admin/reports", (_req, res) => void res.json({ reports: [] }));

  app.use(shield.errorHandler());
  app.use((error: { status?: number }, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    res.status(error.status ?? 500).json({});
  });
  return app;
}
