const { req, ROOT } = require("./helpers/setup");
const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { createWebApp, hasWebsite } = req("util/WebApp.js");

describe("hasWebsite", () => {
    it("nur wahr, wenn der Ordner eine index.html enthält", () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hazelnut-web-"));
        try {
            assert.equal(hasWebsite(path.join(dir, "fehlt")), false);
            assert.equal(hasWebsite(dir), false);
            fs.writeFileSync(path.join(dir, "index.html"), "");
            assert.equal(hasWebsite(dir), true);
        } finally {
            fs.rmSync(dir, { recursive: true });
        }
    });
});

describe("WebApp (Port 1001, Website)", { skip: !hasWebsite() && "public/ fehlt" }, () => {
    let server, base;
    const publicDir = path.join(ROOT, "public");
    const file = (name) => fs.readFileSync(path.join(publicDir, name), "utf8");

    before(async () => {
        server = createWebApp().listen(0);
        await new Promise((r) => server.once("listening", r));
        base = `http://127.0.0.1:${server.address().port}`;
    });
    after(() => new Promise((r) => server.close(r)));

    for (const [route, html] of [["/", "index.html"], ["/download", "download.html"], ["/legal", "legal.html"]]) {
        it(`GET ${route} → ${html}`, async () => {
            const res = await fetch(base + route);
            assert.equal(res.status, 200);
            assert.match(res.headers.get("content-type"), /text\/html/);
            assert.equal(await res.text(), file(html));
        });
    }

    it("unbekannte Route → 404 mit index.html", async () => {
        const res = await fetch(base + "/gibts-nicht");
        assert.equal(res.status, 404);
        assert.equal(await res.text(), file("index.html"));
    });

    it("statische Dateien werden ausgeliefert (style.css)", async () => {
        const res = await fetch(base + "/style.css");
        assert.equal(res.status, 200);
        assert.match(res.headers.get("content-type"), /text\/css/);
    });

    it("keine .html-Auto-Endung (/legal.html ist Datei, /index ohne Endung 404)", async () => {
        assert.equal((await fetch(base + "/index")).status, 404);
    });

    it("/fonts liefert woff2 mit Content-Type font/woff2", async () => {
        const font = fs.readdirSync(path.join(publicDir, "fonts")).find((f) => f.endsWith(".woff2"));
        assert.ok(font, "mindestens eine woff2-Datei in public/fonts");
        const res = await fetch(`${base}/fonts/${font}`);
        assert.equal(res.status, 200);
        assert.equal(res.headers.get("content-type"), "font/woff2");
    });

    it("keine API-Routen (z. B. /api) → 404", async () => {
        assert.equal((await fetch(base + "/api/users")).status, 404);
    });
});
