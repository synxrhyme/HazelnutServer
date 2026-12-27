import crypto from "crypto";
import type { DeviceProof } from "../schemes/Protocol";

export async function aesGcmDecrypt(aesKey: Buffer, ivBase64: string, ciphertextBase64: string, authTagBase64: string) {
    const iv = new Uint8Array(Buffer.from(ivBase64, "base64"));
    const data = Buffer.from(ciphertextBase64, "base64");
    const authTag = Buffer.from(authTagBase64, "base64");

    const ciphertext = Buffer.concat([data, authTag]);

    const crypt_key = await crypto.subtle.importKey(
        "raw",
        aesKey,
        { name: "AES-GCM" },
        false,
        ["decrypt"]
    );

    const decryptedBuffer = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        crypt_key,
        ciphertext
    );

    return new TextDecoder().decode(decryptedBuffer);
}

export async function aesGcmEncrypt(aesKey: Buffer, plaintextStr: string) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(plaintextStr);

    const cryptoKey = await crypto.subtle.importKey(
        "raw",
        aesKey,
        { name: "AES-GCM" },
        false,
        ["encrypt"]
    );

    const ciphertextBuffer = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        cryptoKey,
        plaintext
    );

    const fullBuffer = Buffer.from(ciphertextBuffer);
    const data       = fullBuffer.slice(0, -16);
    const authTag    = fullBuffer.slice(-16);

    return {
        iv:   Buffer.from(iv).toString("base64"),
        data: Buffer.from(data).toString("base64"),
        tag:  Buffer.from(authTag).toString("base64")
    };
}

export async function deriveAesKey(sharedSecret: Buffer, salt: Buffer | null = null, info: Buffer | null = null) {
    const actualSalt = salt ?? Buffer.alloc(32, 0);
    const actualInfo = info ?? Buffer.from('mlkem768-hkdf-aes256gcm-v1', 'utf8');

    const derivedKey = await crypto.hkdfSync(
        'sha256',        // Hash-Algorithmus
        sharedSecret,    // IKM (Input Key Material)
        actualSalt,      // Salt
        actualInfo,      // Info
        32               // 32 Bytes = 256-bit
    );

    return Buffer.from(derivedKey);
}

// Prüft die Unterschrift des Geräteschlüssels (P-256 im Android-Keystore) und gibt dessen Hash zurück, sonst null.
// Der Session-Key in der Unterschrift bindet sie an diese Verbindung: mitgeschnitten ist sie wertlos.
export function verifyDeviceKey(body: DeviceProof, userId: string, sessionKey: Buffer) {
    try {
        const der = Buffer.from(body.deviceKey, "base64");
        const sessionHash = crypto.createHash("sha256").update(sessionKey).digest("base64");
        const valid = crypto.verify(
            "sha256",
            Buffer.from(`hazelnut-device-v1|${userId}|${sessionHash}`),
            { key: der, format: "der", type: "spki" },
            Buffer.from(body.deviceSignature, "base64")
        );
        return valid ? crypto.createHash("sha256").update(der).digest("base64") : null;
    } catch {
        return null; // fehlende oder unlesbare Felder
    }
}
