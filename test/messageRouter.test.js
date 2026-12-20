const { req, consoleOutput, resetCaptures } = require("./helpers/setup");
const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");

const { handleClientMessage } = req("util/MessageRouter.js");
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

    it("kein JSON → wirft (main.js fängt das nicht ab)", async () => {
        await assert.rejects(handleClientMessage(new FakeClient(), fakeService(), Buffer.from("nope")));
    });

    it("enc vor abgeschlossenem Handshake wird sauber abgewiesen", { todo: "wirft (unhandled rejection in main.js), Verbindung bleibt hängen; sollte ignorieren oder schließen" }, async () => {
        const client = new FakeClient({ sessionKey: undefined });
        const frame = await encFrame(Buffer.alloc(32), { header: "x" });
        await assert.doesNotReject(handleClientMessage(client, fakeService(), raw(frame)));
    });
});
