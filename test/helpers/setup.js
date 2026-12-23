// Muss in JEDER Testdatei als erstes require() stehen.
// - setzt Test-Env (JWT_SECRET wird von util/OtherUtil.js beim Laden gelesen)
// - ersetzt util/ServerControl.js (readline auf stdin würde den Testprozess offen halten)
// - ersetzt firebase-admin (kein echter FCM-Versand)
const Module = require("node:module");
const path   = require("node:path");
const { inspect } = require("node:util");

const ROOT = path.join(__dirname, "..", "..");

process.env.JWT_SECRET = "test-jwt-secret";
process.env.ID         = "test-identifier";
process.env.ED25519_PRIVATE_KEY = require("node:crypto").generateKeyPairSync("ed25519").privateKey
    .export({ format: "der", type: "pkcs8" }).toString("base64");

function stubModule(resolvedPath, exports) {
    const m = new Module(resolvedPath);
    m.filename = resolvedPath;
    m.loaded   = true;
    m.exports  = exports;
    require.cache[resolvedPath] = m;
}

// --- ServerControl (safeLog + REPL) ---
const logs = [];
stubModule(path.join(ROOT, "util", "ServerControl.js"), {
    safeLog: (...args) => logs.push(args),
    rl: { prompt() {}, on() {}, close() {} },
});

// --- firebase-admin ---
const pushes = { sent: [], failNext: false };
const fakeAdmin = {
    initializeApp() {},
    credential: { cert: () => ({}) },
    messaging: () => ({
        send: async (message) => {
            if (pushes.failNext) {
                pushes.failNext = false;
                throw new Error("fake FCM failure");
            }
            pushes.sent.push(message);
            return "fake-message-id";
        },
    }),
};
stubModule(require.resolve("firebase-admin", { paths: [ROOT] }), fakeAdmin);

// console.error/warn der Machines einsammeln statt die Testausgabe zu fluten
const consoleOutput = { error: [], warn: [] };
console.error = (...args) => consoleOutput.error.push(args);
console.warn  = (...args) => consoleOutput.warn.push(args);

/** Alles, was seit resetCaptures() in der Konsole gelandet wäre, als Text. */
const logged = () => inspect([logs, consoleOutput], { depth: null, maxStringLength: null, maxArrayLength: null });

function resetCaptures() {
    logs.length = 0;
    pushes.sent.length = 0;
    pushes.failNext = false;
    consoleOutput.error.length = 0;
    consoleOutput.warn.length = 0;
}

module.exports = {
    ROOT,
    JWT_SECRET: process.env.JWT_SECRET,
    ID: process.env.ID,
    logs,
    pushes,
    consoleOutput,
    logged,
    resetCaptures,
    req: (rel) => require(path.join(ROOT, rel)),
};
