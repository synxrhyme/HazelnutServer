import type { StatusCode } from "./StatusCodes";

// Nachrichten zwischen App und Server, wie sie über die Leitung gehen.
// Typen prüfen nur unseren Code, nicht was wirklich ankommt: Werte vom Client weiter zur Laufzeit prüfen.

// ---------- Handshake (unverschlüsselt) ----------
export type KeyExchange = {
    type: "key_exchange";
    publicKey: string;       // ML-KEM-768, base64
    timestamp: number;
    authPublicKey?: string;  // Ed25519, base64
    authSignature: string;
    id: string;
    version?: string;        // fehlt bei Apps bis 1.0.1
};

export type KeyConfirmation = {
    type: "key_confirmation";
    hash: string;
    timestamp: number;
    signature: string;
};

export type EncryptedFrame = { type: "enc"; iv: string; data: string; tag: string };

export type ClientFrame = { type: "ping" } | KeyExchange | KeyConfirmation | EncryptedFrame;

// ---------- Anmeldung (verschlüsselt, noch ohne Token) ----------
export type DeviceProof = { deviceKey: string; deviceSignature: string };

export type SignupData = DeviceProof & {
    type: "signup";
    username: string;
    notifications?: boolean; // fehlt bei alten Apps, dann ist fcmToken Pflicht
    fcmToken?: string;
    pushKey?: string;
};

export type LoginData = { type: "login"; userId: string; authToken: string };

export type RefreshData = DeviceProof & { userId: string };

export type AuthRequest =
    | { header: "auth"; body: { type: "signup" } | LoginData }
    | { header: "auth_request"; body: SignupData }
    | { header: "refresh_request"; body: RefreshData };

// ---------- App (verschlüsselt, jede Nachricht mit userId und authToken) ----------
type Request<Header extends string, Body> = {
    header: Header;
    body: Body;
    userId: string;
    authToken: string;
};

type MessageIds = { messageIds?: string[]; messageId?: string };

export type CreateChatRequest      = Request<"create_chat", { chatName: string; chatAuth: string }>;
export type JoinChatRequest        = Request<"join_chat", { chatName: string; chatAuth: string }>;
export type NewMessageRequest      = Request<"new_message", ChatMessage>;
export type ReceivedMessageRequest = Request<"received_message" | "read_message", MessageIds | undefined> & { messageId?: string };
export type SyncMessagesRequest    = Request<"sync_messages", {}>;
export type FetchHistoryRequest    = Request<"fetch_history", { chatId: number; beforeMessageId?: string; limit?: number }>;
export type DeleteAccountRequest   = Request<"delete_account", {}>;
export type SetPushRequest         = Request<"set_push", { fcmToken: string | null; pushKey?: string }>;

export type AppRequest =
    | CreateChatRequest
    | JoinChatRequest
    | NewMessageRequest
    | ReceivedMessageRequest
    | SyncMessagesRequest
    | FetchHistoryRequest
    | DeleteAccountRequest
    | SetPushRequest;

// ---------- Server an App ----------
export type ChatMessage = {
    messageId: string;
    chatId: number;
    senderId: string;
    senderName: string;
    text: string;
    sentTimestamp: string;
};

export type Receipt = { messageId: string; status: number };

export type ServerResponse = {
    header: string;
    statusCode: StatusCode;
    body?: object;
    action?: { header: string; body: unknown }; // Originalanfrage bei Auth-Fehlern
};

// Geht an alle verbundenen Clients aus receiversList
export type Broadcast = {
    header: "broadcast_message" | "chat_member_joined" | "message_receipts";
    body: { receiversList: { userId?: string | null }[]; [field: string]: unknown };
};
