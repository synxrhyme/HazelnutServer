const { req, ID, resetCaptures } = require("./helpers/setup");
const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const { handshakeMachine } = req("machines/handshakeMachine.ts");
const { version: serverVersion } = req("package.json");
const { FakeClient, HandshakeClient, startActor, stateOf, statusOf, until } = require("./helpers/fakes");

beforeEach(resetCaptures);

/** Startet die Machine mit einer key_exchange-Nachricht des simulierten Clients. */
async function begin(keyExchangeOpts = {}, server = { identifier: ID }) {
    const sim = await HandshakeClient.create();
    const client = new FakeClient({ sessionKey: undefined });
    const msg = sim.keyExchange({ identifier: ID, ...keyExchangeOpts });
    const { actor, errors } = startActor(handshakeMachine, { client, initialMessage: msg, identifier: server.identifier });
    return { sim, client, actor, errors };
}

const finished = (actor) => statusOf(actor) !== "active";

describe("handshakeMachine — Gutfall", () => {
    it("key_exchange → key_exchange_response → key_confirmation → verschlüsseltes handshake_response", async () => {
        const { sim, client, actor, errors } = await begin();

        await until(() => stateOf(actor) === '"waitingForConfirmation"', { label: "waitingForConfirmation" });
        assert.equal(client.sent.length, 1);

        const response = JSON.parse(client.sent[0]);
        assert.equal(response.type, "key_exchange_response");
        assert.equal(response.statusCode, 0, "SUCCESS");
        assert.equal(response.status, undefined);
        for (const f of ["ciphertext", "mldsaPublicKeyRaw", "mldsaSignature", "ed25519PublicKey", "ed25519Signature", "timestamp"]) {
            assert.ok(response.body[f] !== undefined, `body.${f} fehlt`);
        }
        assert.equal(Buffer.from(response.body.ed25519PublicKey, "base64").length, 32, "Ed25519-Key raw 32 Byte");

        const { message, sessionKey, serverSignatureValid } = await sim.confirm(response);
        assert.ok(serverSignatureValid, "Client kann Server-Signatur prüfen");
        assert.deepEqual(client.sessionKey, sessionKey, "Server und Client haben denselben Session-Key");

        actor.send({ type: "WS_MESSAGE_CONFIRM", parsed: message });
        await until(() => finished(actor), { label: "Ende" });

        assert.equal(statusOf(actor), "done");
        assert.equal(stateOf(actor), '"done"');
        assert.deepEqual(await client.decrypted(1), { header: "handshake_response", statusCode: 0, version: serverVersion });
        assert.equal(client.closed, false);
        assert.deepEqual(errors, []);
    });

    it("ML-DSA-65-Signatur des Servers ist gültig", async () => {
        const { client, actor } = await begin();
        await until(() => client.sent.length === 1, { label: "response" });
        const body = JSON.parse(client.sent[0]).body;
        const liboqs = await import("@oqs/liboqs-js");
        const signer = await liboqs.createMLDSA65();
        const message = Buffer.concat([Buffer.from(body.ciphertext, "base64"), Buffer.from(body.timestamp.toString())]);
        assert.ok(signer.verify(new Uint8Array(message), new Uint8Array(Buffer.from(body.mldsaSignature, "base64")), new Uint8Array(Buffer.from(body.mldsaPublicKeyRaw, "base64"))));
        actor.stop();
    });
});

describe("handshakeMachine — Ablehnungen (Socket wird geschlossen)", () => {
    async function expectRejected(ctx, { sentFrames = 0 } = {}) {
        await until(() => finished(ctx.actor) || ctx.client.closed, { label: "Abbruch" });
        await until(() => finished(ctx.actor), { label: "Machine beendet" });
        assert.equal(ctx.client.closed, true, "Socket geschlossen");
        assert.equal(ctx.client.sent.length, sentFrames, "keine weitere Antwort an den Client");
        assert.notEqual(stateOf(ctx.actor), '"done"');
    }

    it("falsche ID", async () => {
        const ctx = await begin({ identifier: "falsche-id" });
        await expectRejected(ctx);
        assert.equal(stateOf(ctx.actor), '"IDNoMatchError"');
    });

    it("ID mit SHA-512 statt SHA-256 gehasht (alter Server-Stand)", async () => {
        const ctx = await begin({ idHashAlgo: "sha512" });
        await expectRejected(ctx);
    });

    it("Server ohne konfigurierte ID lehnt alles ab", async () => {
        const ctx = await begin({}, { identifier: undefined });
        await expectRejected(ctx);
    });

    it("ungültige Ed25519-Signatur im key_exchange", async () => {
        const ctx = await begin({ badSignature: true });
        await expectRejected(ctx);
        assert.equal(ctx.errors.length, 1);
        assert.equal(statusOf(ctx.actor), "error"); // error.confirmationInvalid (Zustandsname nicht sichtbar: Fehler-Entry wirft vor dem Wechsel)
    });

    it("fehlender authPublicKey", async () => {
        const ctx = await begin({ omitAuthKey: true });
        await expectRejected(ctx);
    });

    it("Signatur mit fremdem Key (authPublicKey passt nicht zur Signatur)", async () => {
        const sim = await HandshakeClient.create();
        const other = await HandshakeClient.create();
        const msg = sim.keyExchange({ identifier: ID });
        msg.authPublicKey = other.edRaw.toString("base64");
        const client = new FakeClient({ sessionKey: undefined });
        const { actor, errors } = startActor(handshakeMachine, { client, initialMessage: msg, identifier: ID });
        await expectRejected({ actor, client, errors });
    });

    it("key_confirmation mit SHA-512-Hash", async () => {
        const ctx = await begin();
        await until(() => ctx.client.sent.length === 1, { label: "response" });
        const { message } = await ctx.sim.confirm(ctx.client.sent[0], { hashAlgo: "sha512" });
        ctx.actor.send({ type: "WS_MESSAGE_CONFIRM", parsed: message });
        await expectRejected(ctx, { sentFrames: 1 });
        assert.equal(statusOf(ctx.actor), "error"); // error.confirmationHashInvalid (Zustandsname nicht sichtbar: Fehler-Entry wirft vor dem Wechsel)
    });

    it("key_confirmation mit ungültiger Signatur", async () => {
        const ctx = await begin();
        await until(() => ctx.client.sent.length === 1, { label: "response" });
        const { message } = await ctx.sim.confirm(ctx.client.sent[0], { badSignature: true });
        ctx.actor.send({ type: "WS_MESSAGE_CONFIRM", parsed: message });
        await expectRejected(ctx, { sentFrames: 1 });
        assert.equal(statusOf(ctx.actor), "error"); // error.confirmationInvalid (Zustandsname nicht sichtbar: Fehler-Entry wirft vor dem Wechsel)
    });

    it("key_confirmation mit Hash eines falschen Schlüssels", async () => {
        const ctx = await begin();
        await until(() => ctx.client.sent.length === 1, { label: "response" });
        const { message } = await ctx.sim.confirm(ctx.client.sent[0]);
        const wrongHash = crypto.createHash("sha256").update(crypto.randomBytes(32)).digest();
        const ts = Date.now();
        message.hash = wrongHash.toString("base64");
        message.timestamp = ts;
        message.signature = crypto.sign(null, Buffer.concat([wrongHash, Buffer.from(ts.toString())]), ctx.sim.ed.privateKey).toString("base64");
        ctx.actor.send({ type: "WS_MESSAGE_CONFIRM", parsed: message });
        await expectRejected(ctx, { sentFrames: 1 });
    });

    it("unvollständige key_confirmation (Felder fehlen) führt nicht zum Absturz", async () => {
        const ctx = await begin();
        await until(() => ctx.client.sent.length === 1, { label: "response" });
        ctx.actor.send({ type: "WS_MESSAGE_CONFIRM", parsed: { type: "key_confirmation" } });
        await expectRejected(ctx, { sentFrames: 1 });
    });

    it("keine key_confirmation innerhalb von 10 s", async (t) => {
        t.mock.timers.enable({ apis: ["setTimeout"] });
        const ctx = await begin();
        await until(() => stateOf(ctx.actor) === '"waitingForConfirmation"', { label: "waitingForConfirmation" });
        t.mock.timers.tick(9_999);
        assert.equal(statusOf(ctx.actor), "active");
        t.mock.timers.tick(1);
        await until(() => finished(ctx.actor), { label: "Timeout" });
        assert.equal(ctx.client.closed, true);
    });
});

describe("handshakeMachine — Versionsabgleich", () => {
    const major = parseInt(serverVersion, 10);

    async function answerTo(version) {
        const ctx = await begin({ version });
        await until(() => ctx.client.sent.length === 1, { label: "response" });
        const { message } = await ctx.sim.confirm(ctx.client.sent[0]);
        ctx.actor.send({ type: "WS_MESSAGE_CONFIRM", parsed: message });
        await until(() => finished(ctx.actor), { label: "Ende" });
        return { ...ctx, reply: await ctx.client.decrypted(1) };
    }

    it("gleiche Hauptversion wird angenommen", async () => {
        const { reply, client, actor } = await answerTo(`${major}.99.99`);
        assert.equal(reply.statusCode, 0);
        assert.equal(client.closed, false);
        assert.equal(statusOf(actor), "done");
    });

    for (const version of [`${major + 1}.0.0`, `${major - 1}.9.9`, "kaputt", {}]) {
        it(`App-Version ${JSON.stringify(version)} bekommt die Begründung, dann schließt der Socket`, async () => {
            const { reply, client, actor } = await answerTo(version);
            assert.deepEqual(reply, { header: "handshake_response", statusCode: 8, version: serverVersion });
            assert.equal(client.closed, true);
            assert.equal(statusOf(actor), "error");
        });
    }

    it("App ohne Versionsangabe (bis 1.0.1) gilt als 1.x", async () => {
        const { reply } = await answerTo(undefined);
        assert.equal(reply.statusCode, major === 1 ? 0 : 8);
    });
});

describe("handshakeMachine — fester Server-Schlüssel und Wiederholung", () => {
    it("Server-Ed25519-Key gehört zum Schlüssel aus der .env (pinnbar)", async () => {
        const expected = crypto.createPublicKey(crypto.createPrivateKey({
            key: Buffer.from(process.env.ED25519_PRIVATE_KEY, "base64"), format: "der", type: "pkcs8",
        })).export({ format: "der", type: "spki" }).subarray(-32).toString("base64");
        for (let i = 0; i < 2; i++) {
            const { client, actor } = await begin();
            await until(() => client.sent.length === 1, { label: "response" });
            actor.stop();
            assert.equal(JSON.parse(client.sent[0]).body.ed25519PublicKey, expected);
        }
    });

    // Darum braucht der Timestamp keine Prüfung (die nur Geräte mit falscher Uhr aussperren würde).
    it("mitgeschnittener Handshake lässt sich nicht erneut abspielen", async () => {
        const first = await begin();
        await until(() => first.client.sent.length === 1, { label: "response" });
        const { message } = await first.sim.confirm(first.client.sent[0]);
        first.actor.send({ type: "WS_MESSAGE_CONFIRM", parsed: message });
        await until(() => finished(first.actor), { label: "Ende" });
        assert.equal(statusOf(first.actor), "done");

        const client = new FakeClient({ sessionKey: undefined });
        const { actor } = startActor(handshakeMachine, { client, initialMessage: first.sim.keyExchange({ identifier: ID }), identifier: ID });
        await until(() => client.sent.length === 1, { label: "response" });
        actor.send({ type: "WS_MESSAGE_CONFIRM", parsed: message });
        await until(() => finished(actor), { label: "Abbruch" });
        assert.equal(statusOf(actor), "error");
        assert.equal(client.closed, true);
    });
});

describe("handshakeMachine — bekannte Schwächen", () => {
    it("bei Ablehnung bekommt der Client eine Fehlerantwort statt nur Close", { todo: "Server schließt ohne Begründung" }, async () => {
        const ctx = await begin({ identifier: "falsch" });
        await until(() => finished(ctx.actor), { label: "Ende" });
        assert.equal(ctx.client.sent.length, 1);
    });

});
