import { createMachine, assign, forwardTo } from "xstate";
import { safeLog } from "../util/ServerControl";

import { handshakeMachine } from "./handshakeMachine";
import { authMachine } from "./authMachine";
import { appMachine } from "./appMachine";
import type { Connection } from "mongoose";
import type { KeyExchange } from "../schemes/Protocol";
import type { Client, ClientList, ConnectionEvent, Models } from "../types";

type MainInput = Models & {
    wss: ClientList;
    client: Client;
    dbConnection?: Connection;
    jwtSecretKey: string;
};

type MainContext = MainInput & { initialMessage: KeyExchange | null };

export const mainMachine = createMachine(
    {
        id: 'connection',
        initial: 'waitingForInitialMessage',

        types: {} as {
            context: MainContext;
            events: ConnectionEvent;
            input: MainInput;
        },

        context: ({ input }) => ({
            wss:          input.wss          ?? undefined,
            client:       input.client       ?? undefined,
            dbConnection: input.dbConnection ?? undefined,
            jwtSecretKey: input.jwtSecretKey ?? undefined,

            initialMessage: null,

            userModel:    input.userModel    ?? undefined,
            messageModel: input.messageModel ?? undefined,
            chatModel:    input.chatModel    ?? undefined,
        }),

        states: {
            waitingForInitialMessage: {
                on: {
                    WS_MESSAGE_MLKEM_KEY: {
                        target: 'handshake',
                        actions: assign({
                            initialMessage: ({ event }) => {
                                return event.parsed;
                            }
                        })
                    }
                }
            },

            handshake: {
                invoke: {
                    id: "handshake",
                    src: handshakeMachine,
                    input: ({ context }) => ({
                        client:         context.client,
                        initialMessage: context.initialMessage,
                        identifier:     process.env.ID
                    }),
                    onDone: {
                        actions: [
                            () => safeLog("Handshake successful, proceeding to authentication..."),
                            assign({
                                initialMessage: null
                            })
                        ],
                        target: 'auth'
                    },
                    onError: 'error.handshake'
                },
                on: {
                    WS_MESSAGE_CONFIRM: {
                        actions: "forwardToHandshake"
                    }
                }
            },

            auth: {
                invoke: {
                    id: "auth",
                    src: authMachine,
                    input: ({ context }) => ({
                        client:       context.client,
                        jwtSecretKey: context.jwtSecretKey,
                        identifier:   process.env.ID,

                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    onDone: {
                        actions: [
                            () => safeLog("Authentication successful, proceeding to application...")
                        ],
                        target: 'app'
                    },
                    onError: {
                        target: 'error.auth',
                        actions: ({ event }) => console.error("authMachine Fehler:", event.error)
                    }
                },
                on: {
                    WS_MESSAGE_ENCRYPTED: {
                        actions: [
                            () => safeLog("Forwarding encrypted message to authMachine..."),
                            "forwardToAuth"
                        ]
                    }
                }
            },

            app: {
                invoke: {
                    id: "app",
                    src: appMachine,
                    input: ({ context }) => ({
                        wss:          context.wss,
                        client:       context.client,
                        jwtSecretKey: context.jwtSecretKey,
                        identifier:   process.env.ID,

                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    // appMachine endet in 'authRequired' (Token abgelaufen/ungültig, User unbekannt)
                    // → zurück in die Auth-Phase, damit refresh_request/Login bedient werden
                    onDone: {
                        target: 'auth',
                        actions: () => safeLog("Re-Authentifizierung nötig, zurück zu auth...")
                    },
                    onError: {
                        target: 'error.app',
                        actions: ({ event }) => console.error("appMachine Fehler:", event.error)
                    }
                },
                on: {
                    WS_MESSAGE_ENCRYPTED: {
                        actions: [
                            () => safeLog("Forwarding encrypted message to appMachine..."),
                            "forwardToApp"
                        ]
                    }
                }
            },

            error: {
                type: 'final',
                entry: ({ self }) => {
                    console.error("Fehler State erreicht:", JSON.stringify(self.getSnapshot().value));
                },
                states: {
                    handshake: {},
                    auth:      {},
                    app:       {}
                }
            }
        }
    },
    {
        actions: {
            forwardToHandshake: forwardTo("handshake"),
            forwardToAuth:      forwardTo("auth"),
            forwardToApp:       forwardTo("app"),
        }
    }
);
