import { createMachine, assign, fromPromise } from "xstate";
import { safeLog } from "../util/ServerControl";
import crypto from "node:crypto";
import { deriveAesKey, aesGcmEncrypt } from "../util/CryptUtils";
import { StatusCodes } from "../schemes/StatusCodes";
import { version as serverVersion } from "../package.json";
import type { MLDSA65, MLKEM768 } from "@oqs/liboqs-js";
import type { KeyConfirmation, KeyExchange } from "../schemes/Protocol";
import type { Client, ConfirmEvent } from "../types";

type HandshakeInput = {
    client: Client;
    initialMessage: KeyExchange | null;
    identifier?: string;
};

// Alles mit null füllt sich Schritt für Schritt. Ein "!" im Code heißt: ein früherer Zustand hat das Feld gesetzt.
type HandshakeContext = {
    client: Client;
    data: KeyExchange;
    identifier?: string;

    clientEd25519PublicKey: crypto.KeyObject | null;
    clientIsVerifiedInitial: boolean | null;
    clientIsVerifiedConfirm: boolean | null;

    kem: MLKEM768 | null;
    signer: MLDSA65 | null;

    mlkemPublicKeyBytes: Uint8Array | null;
    mldsaKeypair: { publicKey: Uint8Array; secretKey: Uint8Array } | null;

    ciphertext: Uint8Array | null;
    sharedSecret: Uint8Array | null;
    aesKey: Buffer | null;
    aesKeyHash: string | null;

    timestamp: number | null;
    messageToSign: Buffer | null;

    mldsaPublicKeyRaw: Uint8Array | null;
    mldsaSignature: Uint8Array | null;

    ed25519Signature: Buffer | null;

    replyPayload: object | null;
    keyConfirmationMessage: KeyConfirmation | null;
};

// Fester Server-Schlüssel, in der App hinterlegt (serverPublicKey in websocket_handshake.dart).
// Fehlt er in der .env, startet der Server absichtlich nicht.
const serverPrivateKey = crypto.createPrivateKey({
    key: Buffer.from(process.env.ED25519_PRIVATE_KEY ?? "", "base64"),
    format: "der",
    type: "pkcs8"
});
const serverPublicKeyRaw = crypto.createPublicKey(serverPrivateKey).export({ format: "der", type: "spki" }).subarray(-32);

// Nur gleiche Hauptversionen dürfen miteinander reden. Apps bis 1.0.1 schicken keine Version.
const isCompatible = (appVersion = "1.0.0") => parseInt(appVersion, 10) === parseInt(serverVersion, 10);

export const handshakeMachine = createMachine(
    {
        id: 'handshake',
        initial: 'verifyingClientPayload',

        types: {} as {
            context: HandshakeContext;
            events: ConfirmEvent;
            input: HandshakeInput;
        },

        context: ({ input }) => ({
            client:     input.client         ?? undefined,
            data:       input.initialMessage!,
            identifier: input.identifier     ?? undefined,

            clientEd25519PublicKey: null,
            clientIsVerifiedInitial: null,
            clientIsVerifiedConfirm: null,

            kem: null,
            signer: null,

            mlkemPublicKeyBytes: null,
            mldsaKeypair: null,

            ciphertext: null,
            sharedSecret: null,
            aesKey: null,
            aesKeyHash: null,

            timestamp: null,
            messageToSign: null,

            mldsaPublicKeyRaw: null,
            mldsaSignature: null,
            
            ed25519Signature: null,

            replyPayload: null,
            keyConfirmationMessage: null
        }),

        states: {
            verifyingClientPayload: {
                entry: [
                    //() => safeLog("Verifying Client Payload..."),
                    assign({
                        clientEd25519PublicKey: ({ context }) => {
                            try {
                                // Ed25519-Key des Clients (authPublicKey), NICHT der ML-KEM-Key (publicKey)
                                const rawPubKey = Buffer.from(context.data.authPublicKey ?? "", "base64");
                                if (rawPubKey.length !== 32) return null;

                                const spkiHeader = Buffer.from("302a300506032b6570032100", "hex");
                                const spkiKey = Buffer.concat([spkiHeader, rawPubKey]);

                                return crypto.createPublicKey({
                                    key: spkiKey,
                                    format: "der",
                                    type: "spki",
                                });
                            } catch (error) {
                                console.error("Invalid client Ed25519 public key:", error);
                                return null;
                            }
                        }
                    }),
                    assign({
                        clientIsVerifiedInitial: ({ context }) => {
                            try {
                                const messageToVerify = Buffer.concat([
                                    Buffer.from(context.data.publicKey, "base64"),
                                    Buffer.from(context.data.timestamp.toString(), "utf-8"),
                                ]);

                                const isValid = crypto.verify(
                                    null,
                                    messageToVerify,
                                    context.clientEd25519PublicKey!,
                                    Buffer.from(context.data.authSignature, "base64")
                                );

                                return isValid;
                            } catch (error) {
                                console.error("Error occurred while verifying client payload:", error);
                                return false;
                            }
                        }
                    }),
                ],
                always: [
                    {
                        guard: ({ context }) => context.clientIsVerifiedInitial === true,
                        target: 'loadingLibs'
                    },
                    {
                        target: 'error.confirmationInvalid',
                        actions: () => safeLog("Client payload verification failed, starting over!")
                    }
                ]
            },

            loadingLibs: {
                //entry: () => safeLog("Loading cryptographic libraries..."),
                invoke: {
                    src: 'loadLibs',
                    onDone: {
                        target: 'validatingID',
                        actions: [
                            assign({
                                kem: ({ event })    => { return event.output.kem; },
                                signer: ({ event }) => { return event.output.signer; },
                            })
                        ]
                    },
                    onError: {
                        target: 'error.libLoadError',
                        actions: ({ context, event }) => console.error("loadLibs error", event)
                    }
                }
            },

            validatingID: {
                //entry: () => safeLog("Validating ID..."),
                always: [
                    {
                        guard: 'isValidID',
                        target: 'generatingKeys'
                    },
                    { target: 'IDNoMatchError' }
                ]
            },

            generatingKeys: {
                entry: [
                    //() => safeLog("Generating Keys..."),
                    assign({
                        mlkemPublicKeyBytes: ({ context }) => {
                            const mlkemPublicKeyBytes = new Uint8Array(Buffer.from(context.data.publicKey, "base64"));
                            return mlkemPublicKeyBytes;
                        },
                        mldsaKeypair: ({ context }) => {
                            const mldsaKeypair = context.signer!.generateKeyPair();
                            return mldsaKeypair;
                        }
                    })                    
                ],
                always: 'encapsulating'
            },

            encapsulating: {
                entry: assign(({ context }) => {
                    //safeLog("Encapsulating...");
                    const { ciphertext, sharedSecret } = context.kem!.encapsulate(context.mlkemPublicKeyBytes!);
                    return {
                        ...context,
                        ciphertext,
                        sharedSecret
                    };
                }),
                always:  'derivingKey'
            },

            derivingKey: {
                //entry: () => safeLog("Deriving AES key..."),
                invoke: {
                    src: 'derivingKey',
                    input: ({ context }) => ({
                        sharedSecret: context.sharedSecret
                    }),
                    onDone: {
                        target: 'signingKeyPacket',
                        actions: assign({
                            aesKey: ({ event }) => {
                                //safeLog("Derived AES key successfully");
                                return event.output.key;
                            },
                            aesKeyHash: ({ event }) => {
                                //safeLog("Calculated AES key hash successfully");
                                return event.output.hash;
                            }
                        }),
                    },
                    onError: 'error.derivingKeyError'
                }
            },

            signingKeyPacket: {
                entry: [
                    //() => safeLog("Signing packet..."),
                    assign(({ context }) => {
                        const timestamp = Date.now();

                        const messageToSign = Buffer.concat([
                            Buffer.from(context.ciphertext!),
                            Buffer.from(timestamp.toString())
                        ]);

                        const mldsaSignature = context.signer!.sign(
                            new Uint8Array(messageToSign),
                            context.mldsaKeypair!.secretKey
                        );

                        const ed25519Signature = crypto.sign(
                            null,
                            messageToSign,
                            serverPrivateKey
                        );

                        const mldsaPublicKeyRaw   = context.mldsaKeypair!.publicKey;

                        return {
                            ...context,
                            timestamp,
                            messageToSign,
                            mldsaSignature,
                            ed25519Signature,
                            mldsaPublicKeyRaw
                        };
                    })
                ],
                always: 'buildingResponse'
            },

            buildingResponse: {
                entry: [
                    //() => safeLog("Building response payload..."),
                    assign({
                        replyPayload: ({ context }) => {
                            return {
                                type: "key_exchange_response",
                                statusCode: StatusCodes.SUCCESS,
                                body: {
                                    ciphertext:        Buffer.from(context.ciphertext!).toString("base64"),
                                    mldsaPublicKeyRaw: Buffer.from(context.mldsaKeypair!.publicKey).toString("base64"),
                                    mldsaSignature:    Buffer.from(context.mldsaSignature!).toString("base64"),
                                    ed25519PublicKey:  serverPublicKeyRaw.toString("base64"),
                                    ed25519Signature:  context.ed25519Signature!.toString("base64"),
                                    timestamp:         context.timestamp
                                }
                            }
                        }
                    }),
                ],
                always: 'sendingPlain'
            },

            sendingPlain: {
                entry: [
                    //() => safeLog("Sending response to client..."),
                    assign({
                        client: ({ context }) => {
                            context.client.sessionKey = context.aesKey!;
                            context.client.send(JSON.stringify(context.replyPayload));
                            return context.client;
                        }
                    })
                ],
                always: 'waitingForConfirmation'
            },

            waitingForConfirmation: {
                //entry: () => safeLog("Waiting for confirmation from client..."),
                on: {
                    WS_MESSAGE_CONFIRM: {
                        actions: assign({
                            keyConfirmationMessage: ({ event }) => event.parsed
                        }),
                        "target": "validatingConfirmation",
                    }
                },
                after: {
                    10000: { target: 'error.sendingPlainError' }
                }
            },

            validatingConfirmation: {
                entry: [
                    //() => safeLog("Validating confirmation from client..."),
                    assign({
                        clientIsVerifiedConfirm: ({ context }) => {
                            try {
                                const messageToVerify = Buffer.concat([
                                    Buffer.from(context.keyConfirmationMessage!.hash, "base64"),
                                    Buffer.from(context.keyConfirmationMessage!.timestamp.toString(), "utf-8")
                                ]);

                                return crypto.verify(
                                    null,
                                    messageToVerify,
                                    context.clientEd25519PublicKey!,
                                    Buffer.from(context.keyConfirmationMessage!.signature, "base64")
                                );
                            } catch (error) {
                                console.error("Error occurred while verifying key confirmation:", error);
                                return false;
                            }
                        }
                    })
                ],
                always: [
                    {
                        guard: "isValidConfirmation",
                        target: "checkingConfirmationHash",
                        actions: ({ context }) => {
                            //safeLog("Message signature valid, checking confirmation hash...");
                            context.client.sessionKey = context.aesKey!;
                        }
                    },
                    {
                        target: "error.confirmationInvalid",
                        actions: () => safeLog("Invalid confirmation received, starting over!")
                    }
                ]
            },

            checkingConfirmationHash: {
                always: [
                    {
                        guard: "isValidHash",
                        target: "informingClient",
                        actions: ({ context }) => {
                            //safeLog("Confirmation valid, imforming client...");
                            context.client.sessionKey = context.aesKey!;
                        }
                    },
                    {
                        target: "error.confirmationHashInvalid",
                        actions: () => safeLog("Invalid confirmation hash received, starting over!")
                    }
                ]
            },

            informingClient: {
                invoke: {
                    src: fromPromise<void, { client: Client; sessionKey: Buffer; compatible: boolean }>(async ({ input }) => {
                        const response = {
                            header: "handshake_response",
                            statusCode: input.compatible ? StatusCodes.SUCCESS : StatusCodes.VERSION_INCOMPATIBLE,
                            version: serverVersion
                        };

                        const enc = await aesGcmEncrypt(input.sessionKey, JSON.stringify(response));
                        const reply = JSON.stringify({ type: "enc", iv: enc.iv, data: enc.data, tag: enc.tag });
                        input.client.send(reply);

                        //safeLog("Client informed of success, finished handshake!");
                    }),
                    input: ({ context }) => ({
                        client: context.client,
                        sessionKey: context.client.sessionKey,
                        compatible: isCompatible(context.data.version)
                    }),
                    onDone: [
                        { guard: ({ context }) => isCompatible(context.data.version), target: 'done' },
                        { target: 'error.versionIncompatible' }
                    ],
                    onError: 'error.informingClientError'
                }
            },

            done: {
                type: 'final',
                output: ({ context }) => ({
                    sessionKey: context.aesKey
                })
            },

            IDNoMatchError: {
                entry: ({ context }) => {
                    console.error("Ungültige ID im Handshake");
                    context.client.close();
                },
                type: 'final'
            },

            error: {
                initial: "unknown",
                type: "final",
                states: {
                    unknown:                 {},
                    confirmationInvalid:     {},
                    libLoadError:            {},
                    derivingKeyError:        {},
                    sendingPlainError:       {},
                    confirmationHashInvalid: {},
                    informingClientError:    {},
                    versionIncompatible:     {}
                },
                entry: ({ context, self }) => {
                    console.error("Handshake Fehler:", self.getSnapshot().value);
                    context.client.close();
                    throw new Error(`Handshake failed at state: ${self.getSnapshot().value}`);
                }
            }
        }
    },
    {
        actors: {
            loadLibs: fromPromise(async () => {
                const liboqs = await import("@oqs/liboqs-js");

                const kem = await liboqs.createMLKEM768();
                const signer = await liboqs.createMLDSA65();

                return { kem, signer };
            }),

            derivingKey: fromPromise<{ key: Buffer; hash: string }, { sharedSecret: Uint8Array }>(async ({ input }) => {
                try {
                    const key = await deriveAesKey(Buffer.from(input.sharedSecret));
                    const algo = crypto.createHash('sha256');
                    algo.update(key);
                    const hash = algo.digest('base64');
                    return { key, hash };
                } catch (error) {
                    console.error("Error occurred while deriving key:", error);
                    throw error;
                }
            }),
        },

        guards: {
            isValidID: ({ context }) => {
                if (!context.identifier || typeof context.data?.id !== "string") return false;
                const hash = crypto.createHash('sha256').update(context.identifier, 'utf8').digest('base64');
                return context.data.id === hash;
            },
            isValidConfirmation: ({ context }) => context.clientIsVerifiedConfirm === true,
            isValidHash: ({ context }) =>
                typeof context.keyConfirmationMessage?.hash === "string" &&
                context.keyConfirmationMessage.hash === context.aesKeyHash
        }
    }
);
