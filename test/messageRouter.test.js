const { req, JWT_SECRET, ID, consoleOutput, logged, resetCaptures } = require("./helpers/setup");
const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");

const { WebSocketServer, WebSocket } = require("ws");
const { createActor } = require("xstate");

const { handleClientMessage, attachClient } = req("util/MessageRouter.js");
const { mainMachine } = req("machines/mainMachine.js");
const { createModels } = require("./helpers/fakeModel");
const { FakeClient, encFrame } = require("./helpers/fakes");

function fakeService() {
    const events = [];
    return { events, send: (e) => events.push(e) };
}

const raw = (obj) => Buffer.from(JSON.stringify(obj));

beforeEach(resetCaptures);

describe("MessageRouter.handleClientMessage", () => {
    it("ping → pong im Klartext, ohne Machine", async () => {
        const client = new FakeClient();
        const service = fakeService();
        await handleClientMessage(client, service, raw({ type: "ping" }));
        assert.deepEqual(client.sent.map((s) => JSON.parse(s)), [{ type: "pong" }]);
        assert.equal(service.events.length, 0);
    });

    it("key_exchange → WS_MESSAGE_MLKEM_KEY mit geparster Nachricht", async () => {
        const service = fakeService();
        const msg = { type: "key_exchange", publicKey: "abc", timestamp: 1 };
        await handleClientMessage(new FakeClient(), service, raw(msg));
        assert.deepEqual(service.events, [{ type: "WS_MESSAGE_MLKEM_KEY", parsed: msg }]);
    });

    it("key_confirmation → WS_MESSAGE_CONFIRM", async () => {
        const service = fakeService();
        const msg = { type: "key_confirmation", hash: "h", timestamp: 1, signature: "s" };
        await handleClientMessage(new FakeClient(), service, raw(msg));
        assert.deepEqual(service.events, [{ type: "WS_MESSAGE_CONFIRM", parsed: msg }]);
    });

    it("enc → entschlüsselt mit client.sessionKey → WS_MESSAGE_ENCRYPTED", async () => {
        const client = new FakeClient();
        const service = fakeService();
        const inner = { header: "auth", body: { type: "login" }, userId: "u1", authToken: "t" };
        await handleClientMessage(client, service, raw(await encFrame(client.sessionKey, inner)));
        assert.deepEqual(service.events, [{ type: "WS_MESSAGE_ENCRYPTED", parsed: inner }]);
    });

    it("wiederholter enc-Frame wird abgelehnt, auch mit anders geschriebenem IV", async () => {
        const client = new FakeClient();
        const service = fakeService();
        const frame = await encFrame(client.sessionKey, { header: "new_message" });
        await handleClientMessage(client, service, raw(frame));
        await assert.rejects(handleClientMessage(client, service, raw(frame)), /wiederholt/);
        await assert.rejects(handleClientMessage(client, service, raw({ ...frame, iv: " " + frame.iv })), /wiederholt/);
        assert.equal(service.events.length, 1);

        await handleClientMessage(client, service, raw(await encFrame(client.sessionKey, { header: "new_message" })));
        assert.equal(service.events.length, 2, "gleicher Inhalt in neuem Frame bleibt erlaubt");
    });

    it("Konsole zeigt weder Inhalt noch Token", async () => {
        const client = new FakeClient();
        const inner = { header: "new_message", body: { text: "GEHEIM" }, authToken: "GEHEIM" };
        await handleClientMessage(client, fakeService(), raw(await encFrame(client.sessionKey, inner)));
        await handleClientMessage(client, fakeService(), raw({ type: "foo", text: "GEHEIM" }));
        assert.match(logged(), /new_message/);
        assert.doesNotMatch(logged(), /GEHEIM/);
    });

    it("Konsole zitiert bei kaputtem JSON nicht den Inhalt", async () => {
        const client = Object.assign(new (require("node:events"))(), { closed: false, close() { this.closed = true; } });
        attachClient(client, { subscribe() {}, start() {}, send() {} });
        client.emit("message", Buffer.from("GEHEIM"));
        await new Promise((r) => setImmediate(r));
        assert.equal(client.closed, true);
        assert.match(logged(), /ungültiges JSON/);
        assert.doesNotMatch(logged(), /GEHEIM/);
    });

    it("enc mit falschem Schlüssel wird abgelehnt und nicht weitergeleitet", async () => {
        const client = new FakeClient();
        const service = fakeService();
        const frame = await encFrame(Buffer.alloc(32, 7), { header: "x" });
        await assert.rejects(handleClientMessage(client, service, raw(frame)));
        assert.equal(service.events.length, 0);
    });

    it("unbekannter type → nur Warnung, keine Antwort", async () => {
        const client = new FakeClient();
        const service = fakeService();
        await handleClientMessage(client, service, raw({ type: "foo" }));
        assert.equal(client.sent.length, 0);
        assert.equal(service.events.length, 0);
        assert.equal(consoleOutput.warn.length, 1);
    });

    it("kein JSON → wirft (attachClient schließt dann die Verbindung)", async () => {
        await assert.rejects(handleClientMessage(new FakeClient(), fakeService(), Buffer.from("nope")));
    });
});

// Echter ws-Server: ein unbehandelter Fehler würde hier (wie in main.js) den Prozess beenden.
describe("MessageRouter.attachClient", () => {
    async function connect(t, machineError) {
        const models = createModels({});
        const wss = new WebSocketServer({ port: 0, maxPayload: 10 * 1024 });
        t.after(() => { wss.clients.forEach((c) => c.terminate()); wss.close(); });
        wss.on("connection", (client) => {
            const service = createActor(mainMachine, { input: {
                wss, client, jwtSecretKey: JWT_SECRET, userModel: models.User, messageModel: models.Message, chatModel: models.Chat,
            } });
            attachClient(client, machineError ? failingService(machineError) : service);
        });
        await new Promise((r) => wss.on("listening", r));
        const open = async () => {
            const ws = new WebSocket("ws://127.0.0.1:" + wss.address().port);
            await new Promise((r) => ws.on("open", r));
            return ws;
        };
        return { open };
    }
    // Actor, der beim ersten Event mit einem Fehler endet (wie die error-Zustände der Machines)
    const { createMachine } = require("xstate");
    const failingService = (msg) => createActor(createMachine({
        on: { "*": { actions: () => { throw new Error(msg); } } },
    }));

    const cases = {
        "Frame über maxPayload": ["x".repeat(11 * 1024)],
        "kein JSON": ["x"],
        "JSON null": ["null"],
        "enc vor dem Handshake": [JSON.stringify({ type: "enc", iv: "", data: "", tag: "" })],
        "Fehler in der Machine": [JSON.stringify({ type: "key_exchange" }), "kaputt"],
    };
    for (const [name, [frame, machineError]] of Object.entries(cases)) {
        it(`${name} → nur diese Verbindung wird geschlossen`, async (t) => {
            const { open } = await connect(t, machineError);
            const other = await open();
            const bad = await open();
            const closed = new Promise((r) => bad.on("close", r));
            bad.send(frame);
            await closed;
            const pong = new Promise((r) => other.on("message", (m) => r(JSON.parse(m))));
            other.send(JSON.stringify({ type: "ping" }));
            assert.deepEqual(await pong, { type: "pong" });
        });
    }
});
