const { req } = require("./helpers/setup");
const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const { createWebApp, hasWebsite } = req("util/WebApp.ts");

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

describe("WebApp (Port 1001, Website)", () => {
    const pages = [["/", "index.html"], ["/download", "download.html"], ["/legal", "legal.html"]];
    const allowed = [
        "favicon.png", "robots.txt", "fonts/manrope-400.ttf", "fonts/playfair-display-700-italic.woff2",
        "apk/latest.json", "apk/versions.json", "apk/hazelnut-1.0.2-arm64-v8a.apk",
        "windows/latest.json", "windows/versions.json", "windows/hazelnut-1.1.0-x64.exe", "windows/hazelnut-1.1.0-arm64.msi",
    ];
    const hidden = [
        "app.js", "style.css", "README.md", "geheim.txt", ".env", ".git/config", ".github/README.md",
        "fonts/.env", "fonts/LICENSE", "apk/release.ps1", "apk/latest.json.neu", "apk/unter/hazelnut-1.apk",
    ];
    const css = "body { content: '$&'; }", js = "const preis = '$1';";
    let root, server, port;

    // Nicht fetch: das löst ../ schon vor dem Senden auf
    const get = (url) => new Promise((resolve, reject) => {
        http.get({ port, path: url, agent: false }, (res) => {
            let body = "";
            res.on("data", (chunk) => body += chunk);
            res.on("end", () => resolve({ status: res.statusCode, type: res.headers["content-type"], location: res.headers.location, body }));
        }).on("error", reject);
    });

    before(async () => {
        root = fs.mkdtempSync(path.join(os.tmpdir(), "hazelnut-web-"));
        const write = (name, text) => {
            fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
            fs.writeFileSync(path.join(root, name), text);
        };
        write(".env", "GEHEIM");
        for (const name of [...allowed, ...hidden]) write(`public/${name}`, `GEHEIM ${name}`);
        for (const [, name] of pages) {
            write(`public/${name}`, `<!-- ${name} --><link rel="stylesheet" href="/style.css" /><script src="/app.js"></script>`);
        }
        write("public/style.css", css);
        write("public/app.js", js);
        server = createWebApp(path.join(root, "public")).listen(0, "127.0.0.1");
        await new Promise((r) => server.once("listening", r));
        port = server.address().port;
    });
    after(async () => {
        await new Promise((r) => server.close(r));
        fs.rmSync(root, { recursive: true });
    });

    for (const [route, name] of pages) {
        it(`GET ${route} → ${name} mit eingebettetem CSS und JavaScript`, async () => {
            const res = await get(route);
            assert.equal(res.status, 200);
            assert.match(res.type, /text\/html/);
            assert.equal(res.body, `<!-- ${name} --><style>${css}</style><script>${js}</script>`);
        });
    }

    it("freigegebene Dateien werden ausgeliefert", async () => {
        for (const name of allowed) {
            const res = await get(`/${name}`);
            assert.deepEqual([res.status, res.body], [200, `GEHEIM ${name}`], name);
        }
        assert.equal((await get("/fonts/playfair-display-700-italic.woff2")).type, "font/woff2");
        assert.match((await get("/apk/latest.json")).type, /application\/json/);
    });

    it("alles andere → Weiterleitung auf die Startseite, auch Ordner, Punktdateien und ../", async () => {
        const urls = [
            ...hidden.map((name) => `/${name}`), "/index.html", "/legal.html", "/index", "/gibts-nicht", "/api/users",
            "/apk", "/apk/", "/fonts/", "/windows/", "/app.js?v=2", "/%61pp.js", "/%2eenv", "/%2egit/config",
            "/../.env", "/%2e%2e/.env", "/..%2f.env", "/..%5c.env", "/..\\.env", "/fonts/../../.env", "/fonts/..%2f..%2f.env",
            "/apk/hazelnut-..%2f..%2f..%2f.env", "/apk/latest.json%00", "/apk/latest.json%0a", "/%ff", "/%", "//.env",
        ];
        for (const url of urls) {
            const res = await get(url);
            assert.deepEqual([res.status, res.location], [302, "/"], url);
            assert.doesNotMatch(res.body, /GEHEIM/, url);
        }
    });

    it("freigegebene, aber fehlende Datei → 404 ohne Weiterleitung", async () => {
        for (const url of ["/windows/hazelnut-9.9.9-x64.exe", "/fonts/fehlt.woff2"]) {
            assert.equal((await get(url)).status, 404, url);
        }
    });

    it("Fehlerseiten nennen keine Serverpfade", async () => {
        fs.renameSync(path.join(root, "public", "legal.html"), path.join(root, "legal.html"));
        try {
            const res = await get("/legal");
            assert.equal(res.status, 500);
            assert.doesNotMatch(res.body, /ENOENT|public|at /);
        } finally {
            fs.renameSync(path.join(root, "legal.html"), path.join(root, "public", "legal.html"));
        }
    });
});
