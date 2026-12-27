// Einheitliche Status-Codes für ALLE Antworten (Feld `statusCode`).
// Jede Bedeutung hat genau eine Zahl — unabhängig davon, welche Aktion beantwortet wird.
// Gegenstück im Client: packages/hazelnut_shared/lib/status_codes.dart (muss identisch sein).
// Zahlen sind Wire-Format: nur ergänzen, nie umnummerieren.
export const StatusCodes = Object.freeze({
    SUCCESS: 0,

    // Auth (Login, Refresh, Auth pro Nachricht)
    AUTH_USER_NOT_FOUND: 1,
    AUTH_TOKEN_INVALID: 2,
    AUTH_TOKEN_EXPIRED: 3,

    UNKNOWN_ERROR: 4,

    // Registrierung
    USERNAME_TAKEN: 5,
    APP_ALREADY_REGISTERED: 6,
    FCM_TOKEN_MISSING: 7,

    // handshake_response: Hauptversion von App und Server verschieden
    VERSION_INCOMPATIBLE: 8,

    // create_chat
    CHAT_ALREADY_EXISTS: 100,

    // join_chat
    CHAT_NOT_FOUND: 200,
    CHAT_WRONG_PASSWORD: 201,
    CHAT_ALREADY_JOINED: 202,

    // new_message
    MESSAGE_ID_TAKEN: 301,

    // fetch_history (CHAT_NOT_FOUND = 200 wird mitbenutzt)
    NOT_CHAT_MEMBER: 400,
} as const);

export type StatusCode = (typeof StatusCodes)[keyof typeof StatusCodes];

// Antwort-Header je Anfrage-Header (für Auth-/Fehlerantworten im App-State)
export const ResponseHeaders: Readonly<Record<string, string>> = Object.freeze({
    create_chat:      "chat_creation_response",
    join_chat:        "join_response",
    new_message:      "message_response",
    received_message: "received_message_response",
    read_message:     "read_message_response",
    sync_messages:    "sync_messages_response",
    fetch_history:    "fetch_history_response",
    delete_account:   "delete_account_response",
    set_push:         "set_push_response",
});
