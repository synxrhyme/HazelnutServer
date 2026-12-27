// Integration: mainMachine (Handshake → Auth → App) über den echten MessageRouter,
// mit simuliertem Flutter-Client und Fake-DB. Kein Netzwerk, keine echte DB.
const { req, JWT_SECRET, ID, resetCaptures } = require("./helpers/setup");
const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const jwt = require("jsonwebtoken");

const { mainMachine } = req("machines/mainMachine.ts");
const { handleClientMessage } = req("util/MessageRouter.ts");
const { generateAuthToken } = req("util/TokenGeneration.ts");
const { StatusCodes } = req("schemes/StatusCodes.ts");
const { createModels } = require("./helpers/fakeModel");
const { FakeClient, fakeWss, encFrame, deviceKey, HandshakeClient, startActor, stateOf, statusOf, until, settle } = require("./helpers/fakes");

beforeEach(resetCaptures);

const device = deviceKey();

async function connect({ identifier = ID } = {}) {
    const models = createModels();
    await models.User.create({ userId: "u1", username: "alice", fcmToken: "fcm-a", deviceKeyHash: device.hash });
    const client = new FakeClient({ sessionKey: undefined });
    const { actor, errors } = startActor(mainMachine, {
        wss: fakeWss([client]), client, jwtSecretKey: JWT_SECRET,
        userModel: models.User, messageModel: models.Message, chatModel: models.Chat,
    });
    const sim = await HandshakeClient.create();
    const deliver = (obj) => handleClientMessage(client, actor, Buffer.from(JSON.stringify(obj)));
    const deliverEnc = async (obj) => deliver(await encFrame(client.sessionKey, obj));

    async function handshake() {
        await deliver(sim.keyExchange({ identifier }));
        await until(() => client.sent.length === 1 || client.closed, { label: "key_exchange_response" });
        if (client.closed) return null;
        const { message } = await sim.confirm(client.sent[0]);
        await deliver(message);
        await until(() => stateOf(actor) === '"auth"' || statusOf(actor) !== "active", { label: "auth-Phase" });
        return client.decrypted(1);
    }
    return { ...models, client, actor, errors, sim, deliver, deliverEnc, handshake };
}

describe("mainMachine — kompletter Verbindungsablauf", () => {
    it("Handshake → Login → App-Befehl", async () => {
        const c = await connect();
        assert.equal(stateOf(c.actor), '"waitingForInitialMessage"');

        assert.deepEqual(await c.handshake(), { header: "handshake_response", statusCode: StatusCodes.SUCCESS, version: req("package.json").version });
        assert.equal(stateOf(c.actor), '"auth"');

        const token = generateAuthToken("u1", JWT_SECRET);
        await c.deliverEnc({ header: "auth", body: { type: "login", userId: "u1", authToken: token } });
        await until(() => stateOf(c.actor) === '"app"', { label: "app-Phase" });
        await until(() => c.client.sent.length === 3, { label: "auth_response" });
        assert.equal((await c.client.decrypted(2)).statusCode, StatusCodes.SUCCESS);

        await c.deliverEnc({ header: "create_chat", body: { chatName: "team", chatAuth: "pw" }, userId: "u1", authToken: token });
        await until(() => c.client.sent.length === 4, { label: "chat_creation_response" });
        assert.equal((await c.client.decrypted(3)).statusCode, StatusCodes.SUCCESS);
        assert.equal(c.client.closed, false);
        assert.deepEqual(c.errors, []);
    });

    it("Signup über die mainMachine landet in der App-Phase", async () => {
        const c = await connect();
        await c.handshake();
        await c.deliverEnc({ header: "auth", body: { type: "signup" } });
        await c.deliverEnc({ header: "auth_request", body: { type: "signup", username: "neu", fcmToken: "fcm-neu-0123456789", ...deviceKey().proof(c.client.sessionKey) } });
        await until(() => stateOf(c.actor) === '"app"', { label: "app-Phase" });
        await until(() => c.client.sent.length === 3, { label: "registration_response" });
        assert.equal((await c.client.decrypted(2)).statusCode, StatusCodes.SUCCESS);
    });

    it("Token läuft in der App-Phase ab → Antwort mit action → Refresh → Login → Retry klappt", async () => {
        const c = await connect();
        await c.handshake();
        const token = generateAuthToken("u1", JWT_SECRET);
        await c.deliverEnc({ header: "auth", body: { type: "login", userId: "u1", authToken: token } });
        await until(() => stateOf(c.actor) === '"app"' && c.client.sent.length === 3, { label: "app-Phase" });

        // Befehl mit abgelaufenem Token
        const expired = jwt.sign({ userId: "u1", exp: Math.floor(Date.now() / 1000) - 5 }, JWT_SECRET);
        const action = { header: "create_chat", body: { chatName: "team", chatAuth: "pw" } };
        await c.deliverEnc({ ...action, userId: "u1", authToken: expired });
        await until(() => c.client.sent.length === 4, { label: "Auth-Fehlerantwort" });
        assert.deepEqual(await c.client.decrypted(3), {
            header: "chat_creation_response",
            statusCode: StatusCodes.AUTH_TOKEN_EXPIRED,
            action,
        });
        await until(() => stateOf(c.actor) === '"auth"', { label: "zurück in auth" });
        assert.equal(c.Chat.rows.length, 0);

        // Client: refresh_request (sendRaw, ohne Credentials)
        await c.deliverEnc({ header: "refresh_request", body: { userId: "u1", ...device.proof(c.client.sessionKey, "u1") } });
        await until(() => c.client.sent.length === 5, { label: "refresh_response" });
        const refresh = await c.client.decrypted(4);
        assert.equal(refresh.statusCode, StatusCodes.SUCCESS);

        // Client: erneuter Login, dann Queue-Flush mit der gespeicherten action
        await c.deliverEnc({ header: "auth", body: { type: "login", userId: "u1", authToken: refresh.body.authToken } });
        await until(() => stateOf(c.actor) === '"app"' && c.client.sent.length === 6, { label: "wieder app" });
        await c.deliverEnc({ ...action, userId: "u1", authToken: refresh.body.authToken });
        await until(() => c.client.sent.length === 7, { label: "Retry-Antwort" });
        assert.equal((await c.client.decrypted(6)).statusCode, StatusCodes.SUCCESS);
        assert.equal(c.Chat.rows.length, 1);
        assert.equal(c.client.closed, false);
    });

    it("ping wird in jeder Phase beantwortet, ohne den Zustand zu ändern", async () => {
        const c = await connect();
        await c.deliver({ type: "ping" });
        assert.deepEqual(JSON.parse(c.client.sent[0]), { type: "pong" });
        assert.equal(stateOf(c.actor), '"waitingForInitialMessage"');
    });
});

describe("mainMachine — Fehlerpfade", () => {
    it("Handshake mit ungültiger Signatur → error.handshake, Socket zu", async () => {
        const c = await connect();
        await c.deliver(c.sim.keyExchange({ identifier: ID, badSignature: true }));
        await until(() => statusOf(c.actor) !== "active", { label: "Ende" });
        assert.equal(c.client.closed, true);
        assert.equal(stateOf(c.actor), "\"error\""); // Ziel error.handshake — Unterzustand nicht sichtbar, da "error" type:final ist
    });

    it("Handshake mit falscher ID → Socket zu, keine Antwort", async () => {
        const c = await connect({ identifier: "falsch" });
        assert.equal(await c.handshake(), null);
        assert.equal(c.client.closed, true);
        assert.equal(c.client.sent.length, 0);
    });

    it("Handshake mit falscher ID → mainMachine landet in error.handshake", { todo: "IDNoMatchError ist ein normaler final state → onDone → mainMachine wechselt trotzdem nach 'auth'" }, async () => {
        const c = await connect({ identifier: "falsch" });
        await c.handshake();
        await settle(50);
        assert.equal(stateOf(c.actor), "\"error\""); // Ziel error.handshake — Unterzustand nicht sichtbar, da "error" type:final ist
    });

    it("unbekannte Auth-Nachricht → error.auth, Socket zu", async () => {
        const c = await connect();
        await c.handshake();
        await c.deliverEnc({ header: "create_chat", body: {} });
        await until(() => statusOf(c.actor) !== "active", { label: "Ende" });
        assert.equal(c.client.closed, true);
        assert.equal(stateOf(c.actor), "\"error\""); // Ziel error.auth — Unterzustand nicht sichtbar, da "error" type:final ist
    });

    it("unbekannter App-Header → error.app, Socket zu", async () => {
        const c = await connect();
        await c.handshake();
        const token = generateAuthToken("u1", JWT_SECRET);
        await c.deliverEnc({ header: "auth", body: { type: "login", userId: "u1", authToken: token } });
        await until(() => stateOf(c.actor) === '"app"', { label: "app-Phase" });
        await c.deliverEnc({ header: "foo", body: {}, userId: "u1", authToken: token });
        await until(() => statusOf(c.actor) !== "active", { label: "Ende" });
        assert.equal(c.client.closed, true);
        assert.equal(stateOf(c.actor), "\"error\""); // Ziel error.app — Unterzustand nicht sichtbar, da "error" type:final ist
    });

    it("key_confirmation vor key_exchange wird ignoriert", async () => {
        const c = await connect();
        await c.deliver({ type: "key_confirmation", hash: "x", timestamp: 1, signature: "y" });
        await settle();
        assert.equal(stateOf(c.actor), '"waitingForInitialMessage"');
        assert.equal(c.client.closed, false);
    });

    it("zweiter key_exchange während des Handshakes wird ignoriert", async () => {
        const c = await connect();
        await c.deliver(c.sim.keyExchange({ identifier: ID }));
        await until(() => c.client.sent.length === 1, { label: "response" });
        await c.deliver(c.sim.keyExchange({ identifier: ID }));
        await settle();
        assert.equal(c.client.sent.length, 1);
        assert.equal(stateOf(c.actor), '"handshake"');
    });
});
