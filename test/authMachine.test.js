const { req, JWT_SECRET, ID, logged, resetCaptures } = require("./helpers/setup");
const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const jwt = require("jsonwebtoken");

const { authMachine } = req("machines/authMachine.js");
const { StatusCodes } = req("schemes/StatusCodes.js");
const { generateAuthToken } = req("util/TokenGeneration.js");
const { createModels } = require("./helpers/fakeModel");
const { FakeClient, deviceKey, startActor, stateOf, statusOf, until, settle } = require("./helpers/fakes");

beforeEach(resetCaptures);

async function setup({ withUser = true } = {}) {
    const models = createModels();
    if (withUser) {
        await models.User.create({ userId: "u1", username: "alice", fcmToken: "fcm-alice-0123456789", refreshToken: "r1", createdTimestamp: "t0" });
    }
    const client = new FakeClient();
    const { actor, errors } = startActor(authMachine, {
        client, jwtSecretKey: JWT_SECRET, identifier: ID,
        userModel: models.User, messageModel: models.Message, chatModel: models.Chat,
    });
    const send = (parsed) => actor.send({ type: "WS_MESSAGE_ENCRYPTED", parsed });
    const reply = async (n = 1) => {
        await until(() => client.sent.length >= n, { label: `${n}. Antwort` });
        return client.decrypted(n - 1);
    };
    return { ...models, client, actor, errors, send, reply };
}

const login = (userId, authToken) => ({ header: "auth", body: { type: "login", userId, authToken } });
const expiredToken = (userId) => jwt.sign({ userId, exp: Math.floor(Date.now() / 1000) - 5 }, JWT_SECRET);
const signup = (s, username, fcmToken) => {
    s.send({ header: "auth", body: { type: "signup" } });
    s.send({ header: "auth_request", body: { type: "signup", username, fcmToken, ...deviceKey().proof(s.client.sessionKey) } });
};

describe("authMachine — Signup (zweistufig)", () => {
    it("auth/signup → auth_request/signup → registration_response SUCCESS", async () => {
        const s = await setup({ withUser: false });
        const device = deviceKey();
        s.send({ header: "auth", body: { type: "signup" } });
        assert.equal(stateOf(s.actor), '"waitingForSignup"');

        s.send({ header: "auth_request", body: { type: "signup", username: "bob", fcmToken: "fcm-bob-0123456789xyz", ...device.proof(s.client.sessionKey) } });
        const res = await s.reply();

        assert.equal(res.header, "registration_response");
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.equal(res.status, undefined, "kein altes String-Feld mehr");
        assert.deepEqual(Object.keys(res.body).sort(), ["authToken", "createdTimestamp", "fcmToken", "userId", "username"]);
        assert.equal(res.body.username, "bob");
        assert.equal(jwt.verify(res.body.authToken, JWT_SECRET).userId, res.body.userId);

        const stored = s.User.rows.find((u) => u.username === "bob");
        assert.equal(stored.userId, res.body.userId);
        assert.equal(stored.deviceKeyHash, device.hash, "nur der Hash des Geräteschlüssels");
        assert.equal(stored.refreshToken, undefined);
        assert.equal(statusOf(s.actor), "done");
        assert.equal(stateOf(s.actor), '"authenticatedThroughSignup"');

        assert.match(logged(), /registration_response/);
        for (const secret of [res.body.authToken, res.body.fcmToken]) {
            assert.ok(!logged().includes(secret), "Token darf nicht in der Konsole landen");
        }
    });

    it("vergebener Username → USERNAME_TAKEN, kein neuer User", async () => {
        const s = await setup();
        signup(s, "alice", "neu-0123456789");
        assert.deepEqual(await s.reply(), { header: "registration_response", statusCode: StatusCodes.USERNAME_TAKEN });
        assert.equal(s.User.rows.length, 1);
    });

    it("FCM-Token schon registriert → APP_ALREADY_REGISTERED", async () => {
        const s = await setup();
        signup(s, "neu", "fcm-alice-0123456789");
        assert.deepEqual(await s.reply(), { header: "registration_response", statusCode: StatusCodes.APP_ALREADY_REGISTERED });
        assert.equal(s.User.rows.length, 1);
    });

    for (const fcmToken of ["", "   ", undefined, 123]) {
        it("leeres/ungültiges FCM-Token (" + JSON.stringify(fcmToken) + ") → FCM_TOKEN_MISSING, kein neuer User", async () => {
            const s = await setup();
            signup(s, "neu", fcmToken);
            assert.deepEqual(await s.reply(), { header: "registration_response", statusCode: StatusCodes.FCM_TOKEN_MISSING });
            assert.equal(s.User.rows.length, 1);
            await until(() => stateOf(s.actor) === '"waitingForSignup"', { label: "waitingForSignup" });
        });
    }

    it("nach fehlgeschlagenem Signup bleibt die Verbindung offen und nimmt einen neuen Namen an", async () => {
        const s = await setup();
        signup(s, "alice", "neu-0123456789");
        await s.reply(1);
        await until(() => stateOf(s.actor) === '"waitingForSignup"', { label: "waitingForSignup" });
        assert.equal(statusOf(s.actor), "active");

        s.send({ header: "auth_request", body: { type: "signup", username: "alice2", fcmToken: "neu-0123456789", ...deviceKey().proof(s.client.sessionKey) } });
        const res = await s.reply(2);
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.equal(res.body.username, "alice2");
    });

    it("waitingForSignup ignoriert andere Nachrichten", async () => {
        const s = await setup();
        s.send({ header: "auth", body: { type: "signup" } });
        s.send(login("u1", generateAuthToken("u1", JWT_SECRET)));
        await settle();
        assert.equal(stateOf(s.actor), '"waitingForSignup"');
        assert.equal(s.client.sent.length, 0);
    });
});

describe("authMachine — Geräteschlüssel", () => {
    const refresh = (s, body) => s.send({ header: "refresh_request", body: { userId: "u1", ...body } });
    async function bound() {
        const s = await setup();
        const device = deviceKey();
        Object.assign(s.User.rows[0], { deviceKeyHash: device.hash, refreshToken: undefined });
        return { ...s, device, key: s.client.sessionKey };
    }

    it("Signup ohne gültige Unterschrift → kein Konto", async () => {
        const s = await setup({ withUser: false });
        s.send({ header: "auth", body: { type: "signup" } });
        s.send({ header: "auth_request", body: { type: "signup", username: "bob", fcmToken: "fcm-bob-0123456789" } });
        assert.deepEqual(await s.reply(), { header: "registration_response", statusCode: StatusCodes.UNKNOWN_ERROR });
        assert.equal(s.User.rows.length, 0);
    });

    it("passender Schlüssel → neuer Auth-Token", async () => {
        const s = await bound();
        refresh(s, s.device.proof(s.key, "u1"));
        const res = await s.reply();
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.equal(jwt.verify(res.body.authToken, JWT_SECRET).userId, "u1");
    });

    const attacks = {
        "fremder Schlüssel":                       (s) => deviceKey().proof(s.key, "u1"),
        "Unterschrift aus einer anderen Verbindung": (s) => s.device.proof(Buffer.alloc(32, 9), "u1"),
        "Unterschrift für ein anderes Konto":        (s) => s.device.proof(s.key, "u2"),
        "bekannter öffentlicher Schlüssel, fremde Unterschrift": (s) => ({ ...deviceKey().proof(s.key, "u1"), deviceKey: s.device.proof(s.key, "u1").deviceKey }),
        "nur der Hash aus der Datenbank":            (s) => ({ deviceKey: s.device.hash, deviceSignature: "" }),
        "altes Refresh-Token":                       () => ({ token: "r1" }),
        "keine Felder":                              () => ({}),
    };
    for (const [name, body] of Object.entries(attacks)) {
        it(`${name} → AUTH_TOKEN_INVALID`, async () => {
            const s = await bound();
            refresh(s, body(s));
            const res = await s.reply();
            assert.equal(res.statusCode, StatusCodes.AUTH_TOKEN_INVALID);
            assert.equal(res.body.authToken, undefined);
        });
    }

    it("altes Konto: Refresh-Token + Schlüssel hinterlegt den Schlüssel, danach gilt nur noch er", async () => {
        const s = await setup();
        const device = deviceKey();
        const proof = device.proof(s.client.sessionKey, "u1");
        refresh(s, { token: "r1", ...proof });
        assert.equal((await s.reply(1)).statusCode, StatusCodes.SUCCESS);
        assert.equal(s.User.rows[0].deviceKeyHash, device.hash);
        assert.equal(s.User.rows[0].refreshToken, undefined);

        await until(() => stateOf(s.actor) === '"idle"', { label: "idle" });
        refresh(s, { token: "r1" });
        assert.equal((await s.reply(2)).statusCode, StatusCodes.AUTH_TOKEN_INVALID);
        // Antwort verloren gegangen: die App schickt beides noch einmal
        await until(() => stateOf(s.actor) === '"idle"', { label: "idle" });
        refresh(s, { token: "r1", ...proof });
        assert.equal((await s.reply(3)).statusCode, StatusCodes.SUCCESS);
    });

    it("altes Konto: Schlüssel ohne gültiges Refresh-Token wird nicht hinterlegt", async () => {
        const s = await setup();
        refresh(s, { token: "falsch", ...deviceKey().proof(s.client.sessionKey, "u1") });
        assert.equal((await s.reply()).statusCode, StatusCodes.AUTH_TOKEN_INVALID);
        assert.equal(s.User.rows[0].deviceKeyHash, undefined);
        assert.equal(s.User.rows[0].refreshToken, "r1");
    });
});

describe("authMachine — Login", () => {
    it("gültiger Token → auth_response SUCCESS, Client ready, User online", async () => {
        const s = await setup();
        s.send(login("u1", generateAuthToken("u1", JWT_SECRET)));
        const res = await s.reply();

        assert.equal(res.header, "auth_response");
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.equal(typeof res.body.timestamp, "number");
        assert.equal(s.client.userId, "u1");
        assert.equal(s.client.ready, true);
        assert.equal(s.User.rows[0].online, true);
        assert.equal(stateOf(s.actor), '"authenticated"');
        assert.equal(statusOf(s.actor), "done");
    });

    const failures = [
        ["Token gehört anderem User", () => login("u1", generateAuthToken("u2", JWT_SECRET)), StatusCodes.AUTH_TOKEN_INVALID],
        ["kaputter/fremd signierter Token", () => login("u1", "kein.jwt.token"), StatusCodes.AUTH_TOKEN_INVALID],
        ["abgelaufener Token", () => login("u1", expiredToken("u1")), StatusCodes.AUTH_TOKEN_EXPIRED],
        ["User existiert nicht", () => login("ghost", generateAuthToken("ghost", JWT_SECRET)), StatusCodes.AUTH_USER_NOT_FOUND],
    ];

    for (const [name, msg, code] of failures) {
        it(`${name} → auth_response ${code}, bleibt in auth (idle), Verbindung offen`, async () => {
            const s = await setup();
            s.send(msg());
            const res = await s.reply();
            assert.equal(res.header, "auth_response");
            assert.equal(res.statusCode, code);
            await until(() => stateOf(s.actor) === '"idle"', { label: "idle" });
            assert.equal(statusOf(s.actor), "active");
            assert.equal(s.client.closed, false);
            assert.notEqual(s.client.ready, true);
        });
    }

    it("unbekannte Nachricht in idle → Verbindung wird geschlossen", async () => {
        const s = await setup();
        s.send({ header: "create_chat", body: {} });
        await until(() => statusOf(s.actor) !== "active", { label: "Ende" });
        assert.equal(s.client.closed, true);
        assert.equal(statusOf(s.actor), "error");
    });
});

describe("authMachine — Token-Refresh", () => {
    it("abgelaufen → refresh_request → neuer gültiger Token → Login klappt", async () => {
        const s = await setup();
        s.send(login("u1", expiredToken("u1")));
        assert.equal((await s.reply(1)).statusCode, StatusCodes.AUTH_TOKEN_EXPIRED);
        await until(() => stateOf(s.actor) === '"idle"', { label: "idle" });

        s.send({ header: "refresh_request", body: { userId: "u1", token: "r1" } });
        const refresh = await s.reply(2);
        assert.equal(refresh.header, "refresh_response");
        assert.equal(refresh.statusCode, StatusCodes.SUCCESS);
        assert.equal(jwt.verify(refresh.body.authToken, JWT_SECRET).userId, "u1");
        assert.ok(!Number.isNaN(Date.parse(refresh.body.timestamp)), "timestamp ist ISO-String");
        await until(() => stateOf(s.actor) === '"idle"', { label: "zurück in idle" });

        s.send(login("u1", refresh.body.authToken));
        assert.equal((await s.reply(3)).statusCode, StatusCodes.SUCCESS);
    });

    it("unbekannter User → AUTH_USER_NOT_FOUND, zurück in idle", async () => {
        const s = await setup();
        s.send({ header: "refresh_request", body: { userId: "ghost", token: "x" } });
        const res = await s.reply();
        assert.equal(res.header, "refresh_response");
        assert.equal(res.statusCode, StatusCodes.AUTH_USER_NOT_FOUND);
        await until(() => stateOf(s.actor) === '"idle"', { label: "idle" });
    });

    it("refresh_request ohne body → AUTH_USER_NOT_FOUND statt Absturz", async () => {
        const s = await setup();
        s.send({ header: "refresh_request" });
        assert.equal((await s.reply()).statusCode, StatusCodes.AUTH_USER_NOT_FOUND);
    });

    it("refresh_request ohne userId fragt die DB nicht mit leerem Filter ab (Mongoose: {userId: undefined} → {})", async () => {
        const s = await setup();
        s.User.calls.length = 0;
        s.send({ header: "refresh_request", body: { token: "r1" } });
        assert.equal((await s.reply()).statusCode, StatusCodes.AUTH_USER_NOT_FOUND);
        assert.equal(s.User.calls.filter(([op]) => op === "findOne").length, 0);
    });

    for (const token of ["geklaut-oder-falsch", "r2", "", undefined, null, { $ne: null }, ["r1"]]) {
        it(`falscher Refresh-Token (${JSON.stringify(token)}) → AUTH_TOKEN_INVALID ohne neuen Auth-Token`, async () => {
            const s = await setup();
            s.send({ header: "refresh_request", body: { userId: "u1", token } });
            const res = await s.reply();
            assert.equal(res.statusCode, StatusCodes.AUTH_TOKEN_INVALID);
            assert.equal(res.body.authToken, undefined);
        });
    }

    it("User ohne gespeicherten Refresh-Token: leerer Token gilt nicht", async () => {
        const s = await setup();
        s.User.rows[0].refreshToken = "";
        s.send({ header: "refresh_request", body: { userId: "u1", token: "" } });
        assert.equal((await s.reply()).statusCode, StatusCodes.AUTH_TOKEN_INVALID);
    });
});
