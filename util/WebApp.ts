import express from "express";
import path from "path";
import fs from "fs";

const PUBLIC_DIR = path.join(__dirname, "..", "public");

const PAGES = { "/": "index.html", "/download": "download.html", "/legal": "legal.html" };

// Alles, was außer den Seiten erreichbar ist. Neue Dateien der Website hier freigeben, sonst landet der Aufruf auf der Startseite.
const ASSETS = /^\/(favicon\.png|robots\.txt|fonts\/[\w-]+\.(woff2|ttf)|(apk|windows)\/(latest\.json|versions\.json|hazelnut-[\w.-]+\.(apk|exe|msi)))$/;

export function hasWebsite(publicDir = PUBLIC_DIR) {
    return fs.existsSync(path.join(publicDir, "index.html"));
}

// Website (Port 1001). Aus main.ts extrahiert, damit sie ohne listen() testbar ist.
export function createWebApp(publicDir = PUBLIC_DIR) {
    const app = express();
    app.set("env", "production"); // sonst zeigen Fehlerseiten Stacktraces mit Serverpfaden
    app.disable("x-powered-by");

    const read = (name: string) => fs.promises.readFile(path.join(publicDir, name), "utf8");

    // CSS und JavaScript stehen in der Seite, damit /style.css und /app.js keine eigenen Adressen haben.
    // Bei jedem Aufruf gelesen: Ein Pull in public/ ist ohne Neustart live.
    async function render(name: string) {
        const [html, css, js] = await Promise.all([read(name), read("style.css"), read("app.js")]);
        return html
            .replace(/<link rel="stylesheet" href="[^"]*style\.css[^"]*"[^>]*>/, () => `<style>${css}</style>`)
            .replace(/<script src="[^"]*app\.js[^"]*"><\/script>/, () => `<script>${js}</script>`);
    }

    for (const [route, name] of Object.entries(PAGES)) {
        app.get(route, async (_req, res) => { res.send(await render(name)); });
    }

    const assets = express.static(publicDir, { index: false, redirect: false });
    app.use((req, res, next) => ASSETS.test(req.path) ? assets(req, res, next) : res.redirect("/"));

    // Freigegeben, aber nicht vorhanden: 404 statt Startseite, daran erkennt /download, dass es z. B. noch keine Windows-Version gibt
    app.use((_req, res) => { res.sendStatus(404); });

    return app;
}
