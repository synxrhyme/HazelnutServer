const crypto = require("node:crypto");
const { createActor } = require("xstate");
const { req } = require("./setup");
const { aesGcmEncrypt, aesGcmDecrypt, deriveAesKey } = req("util/CryptUtils.js");

// ---------- WebSocket-Client ----------
class FakeClient {
    constructor({ sessionKey = crypto.randomBytes(32), userId, ready } = {}) {
        this.sessionKey = sessionKey;
        this.sent = [];
        this.closed = false;
        this.closeArgs = null;
        if (userId !== undefined) this.userId = userId;
        if (ready !== undefined) this.ready = ready;
    }
    send(s) { this.sent.push(s); }
    close(...args) { this.closed = true; this.closeArgs = args; }

    /** Entschlüsselt Frame i und gibt den Klartext-String zurück. */
    async decryptRaw(i) {
        const f = JSON.parse(this.sent[i]);
        if (f.type !== "enc") throw new Error(`Frame ${i} ist nicht verschlüsselt: ${this.sent[i]}`);
        return aesGcmDecrypt(this.sessionKey, f.iv, f.data, f.tag);
    }
    async decrypted(i) { return JSON.parse(await this.decryptRaw(i)); }
    async lastDecrypted() { return this.decrypted(this.sent.length - 1); }
}

function fakeWss(clients = []) {
    return { clients: new Set(clients) };
}

async function encFrame(sessionKey, obj) {
    const enc = await aesGcmEncrypt(sessionKey, JSON.stringify(obj));
    return { type: "enc", ...enc };
}

/** Geräteschlüssel wie im Android-Keystore (P-256, ECDSA mit SHA-256). */
function deviceKey() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const der = publicKey.export({ format: "der", type: "spki" });
    return {
        hash: crypto.createHash("sha256").update(der).digest("base64"),
        /** Felder, die der Client an auth_request ("" als userId) und refresh_request hängt. */
        proof(sessionKey, userId = "") {
            const sessionHash = crypto.createHash("sha256").update(sessionKey).digest("base64");
            return {
                deviceKey: der.toString("base64"),
                deviceSignature: crypto.sign("sha256", Buffer.from(`hazelnut-device-v1|${userId}|${sessionHash}`), privateKey).toString("base64"),
            };
        },
    };
}

// ---------- Actor-Helfer ----------
function startActor(machine, input) {
    const errors = [];
    const actor = createActor(machine, { input });
    // Ohne error-Listener würfe xstate Fehler asynchron als uncaught exception.
    actor.subscribe({ error: (e) => errors.push(e) });
    actor.start();
    return { actor, errors };
}

const stateOf = (actor) => JSON.stringify(actor.getSnapshot().value);
const statusOf = (actor) => actor.getSnapshot().status;

/** Wartet ohne setTimeout (funktioniert auch mit gemockten Timern). */
async function until(pred, { timeout = 5000, label = "Bedingung" } = {}) {
    const start = Date.now();
    while (!(await pred())) {
        if (Date.now() - start > timeout) throw new Error(`Timeout beim Warten auf: ${label}`);
        await new Promise((r) => setImmediate(r));
    }
}

/** Kurz alle anstehenden Microtasks/Immediates abarbeiten lassen. */
async function settle(rounds = 20) {
    for (let i = 0; i < rounds; i++) await new Promise((r) => setImmediate(r));
}

// ---------- Simulierter Flutter-Client für den Handshake ----------
// Bildet packages/hazelnut_logic/lib/websocket_handshake.dart nach.
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

class HandshakeClient {
    static async create() {
        const liboqs = await import("@oqs/liboqs-js");
        const c = new HandshakeClient();
        c.kem = await liboqs.createMLKEM768();
        c.kemKeys = c.kem.generateKeyPair();
        c.ed = crypto.generateKeyPairSync("ed25519");
        c.edRaw = c.ed.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
        return c;
    }

    keyExchange({ identifier, idHashAlgo = "sha256", badSignature = false, omitAuthKey = false, timestamp = Date.now(), version } = {}) {
        const sig = badSignature
            ? Buffer.alloc(64, 1)
            : crypto.sign(null, Buffer.concat([Buffer.from(this.kemKeys.publicKey), Buffer.from(timestamp.toString())]), this.ed.privateKey);
        const msg = {
            type: "key_exchange",
            publicKey: Buffer.from(this.kemKeys.publicKey).toString("base64"),
            timestamp,
            authSignature: sig.toString("base64"),
            id: crypto.createHash(idHashAlgo).update(identifier).digest("base64"),
            version,
        };
        if (!omitAuthKey) msg.authPublicKey = this.edRaw.toString("base64");
        return msg;
    }

    /** Verarbeitet key_exchange_response, gibt key_confirmation + Session-Key zurück. */
    async confirm(responseFrame, { hashAlgo = "sha256", badSignature = false } = {}) {
        const body = (typeof responseFrame === "string" ? JSON.parse(responseFrame) : responseFrame).body;
        const serverKey = crypto.createPublicKey({
            key: Buffer.concat([SPKI_ED25519, Buffer.from(body.ed25519PublicKey, "base64")]),
            format: "der", type: "spki",
        });
        const serverSignatureValid = crypto.verify(
            null,
            Buffer.concat([Buffer.from(body.ciphertext, "base64"), Buffer.from(body.timestamp.toString())]),
            serverKey,
            Buffer.from(body.ed25519Signature, "base64"),
        );
        const shared = this.kem.decapsulate(new Uint8Array(Buffer.from(body.ciphertext, "base64")), this.kemKeys.secretKey);
        const sessionKey = await deriveAesKey(Buffer.from(shared));
        const hash = crypto.createHash(hashAlgo).update(sessionKey).digest();
        const ts = Date.now();
        const sig = badSignature
            ? Buffer.alloc(64, 2)
            : crypto.sign(null, Buffer.concat([hash, Buffer.from(ts.toString())]), this.ed.privateKey);
        return {
            sessionKey,
            serverSignatureValid,
            message: { type: "key_confirmation", hash: hash.toString("base64"), timestamp: ts, signature: sig.toString("base64") },
        };
    }
}

module.exports = {
    FakeClient, fakeWss, encFrame, deviceKey,
    startActor, stateOf, statusOf, until, settle,
    HandshakeClient,
};
