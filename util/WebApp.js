const express = require("express");
const path    = require("path");
const fs      = require("fs");

const PUBLIC_DIR = path.join(__dirname, "..", "public");

function hasWebsite(publicDir = PUBLIC_DIR) {
    return fs.existsSync(path.join(publicDir, "index.html"));
}

// Website (Port 1001). Aus main.js extrahiert, damit sie ohne listen() testbar ist.
function createWebApp(publicDir = PUBLIC_DIR) {
    const app = express();

    app.use(express.static(publicDir, {
        index: false,          // disable auto-serving of index.html so our route controls it
        extensions: false,     // disable .html extension auto-resolution
    }));

    app.use('/fonts', express.static(path.join(publicDir, 'fonts'), {
        setHeaders(res, filePath) {
            if (filePath.endsWith('.woff2')) res.set('Content-Type', 'font/woff2');
            if (filePath.endsWith('.woff'))  res.set('Content-Type', 'font/woff');
        }
    }));

    app.get('/', (_req, res) => {
        res.sendFile(path.join(publicDir, 'index.html'));
    });

    app.get('/download', (_req, res) => {
        res.sendFile(path.join(publicDir, 'download.html'));
    });

    app.get('/legal', (_req, res) => {
        res.sendFile(path.join(publicDir, 'legal.html'));
    });

    // 404 fallback
    app.use((_req, res) => {
        res.status(404).sendFile(path.join(publicDir, 'index.html'));
    });

    return app;
}

module.exports = { createWebApp, hasWebsite };
