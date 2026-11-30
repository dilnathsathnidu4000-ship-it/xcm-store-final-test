import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import apiRouter from './server/api.js';
import { authMiddleware } from './server/auth.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
  const isProd = process.env.NODE_ENV === 'production';

  // Body parsers with support for large payment slip image/pdf base64 payloads
  app.use(express.json({ limit: '25mb' }));
  app.use(express.urlencoded({ extended: true, limit: '25mb' }));

  // Global Auth extraction
  app.use(authMiddleware);

  // Serve read-only product images written via verified admin server uploads
  app.use('/product-images', express.static(path.resolve(__dirname, 'public', 'product-images')));

  // Ensure curated showcase/product images in src/assets/images work in both dev & production builds
  app.use('/src/assets/images', express.static(path.resolve(__dirname, 'src', 'assets', 'images')));

  // Mount API router
  app.use('/api', apiRouter);

  // Connect direct .html page requests (e.g. /catalog.html, /admin.html, /support.html) to index.html SPA entry
  app.use((req, _res, next) => {
    if (
      req.method === 'GET' &&
      req.path.endsWith('.html') &&
      req.path !== '/index.html' &&
      !req.path.startsWith('/api/') &&
      !req.path.startsWith('/assets/')
    ) {
      req.url = '/index.html';
    }
    next();
  });

  if (!isProd) {
    // In dev, use Vite's dev server middleware
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    // In production, serve built assets
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`XCM Store backend running at http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
