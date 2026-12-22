// Minimaler In-Memory-Ersatz für Mongoose-Models — genau so viel, wie die Machines
// und REPL-Befehle benutzen: findOne/find (+ sort/populate/lean), create, updateOne,
// updateMany ($pull), deleteOne, deleteMany, Dokument.save()/populate().
//
// Wichtig, damit Tests echte Bugs zeigen statt sie zu verdecken:
// - Referenzen (z. B. chat.users) werden als _id gespeichert, NICHT als Objekte
//   (wie Mongoose ohne populate).
// - Eindeutigkeit gibt es nur, wenn `unique` explizit gesetzt ist (wie im echten Schema:
//   dort ist nichts unique).

let idCounter = 0;
const newId = () => `oid_${++idCounter}`;

const clone = (v) => (v === undefined ? undefined : structuredClone(v));

function fieldMatches(value, cond) {
    if (cond && typeof cond === "object" && !Array.isArray(cond) && "$lt" in cond) {
        return value !== undefined && value < cond.$lt;
    }
    if (cond && typeof cond === "object" && !Array.isArray(cond) && "$in" in cond) return cond.$in.includes(value);
    if (cond && typeof cond === "object" && !Array.isArray(cond) && "$size" in cond) return Array.isArray(value) && value.length === cond.$size;
    if (cond && typeof cond === "object" && !Array.isArray(cond) && "$elemMatch" in cond) {
        return Array.isArray(value) && value.some((e) => matches(e, cond.$elemMatch));
    }
    if (Array.isArray(value) && !Array.isArray(cond)) {
        return value.some((e) => e === cond);
    }
    return value === cond;
}

function matches(doc, filter = {}) {
    return Object.entries(filter).every(([key, cond]) => {
        if (key.includes(".")) {
            const [arrKey, field] = key.split(".");
            const arr = doc[arrKey];
            if (Array.isArray(arr)) return arr.some((e) => e && e[field] === cond);
            return doc[arrKey]?.[field] === cond;
        }
        return fieldMatches(doc[key], cond);
    });
}

class Query {
    constructor(model, filter, many) {
        this.model = model;
        this.filter = filter ?? {};
        this.many = many;
        this._sort = null;
        this._populate = [];
        this._lean = false;
    }
    sort(spec) { this._sort = spec; return this; }
    populate(pathOrOpts, select) {
        this._populate.push(typeof pathOrOpts === "string" ? { path: pathOrOpts, select } : pathOrOpts);
        return this;
    }
    lean() { this._lean = true; return this; }
    limit(n) { this._limit = n; return this; }

    async exec() {
        let rows = this.model.rows.filter((r) => matches(r, this.filter));
        if (this._sort) {
            const [key, dir] = Object.entries(this._sort)[0];
            rows = [...rows].sort((a, b) => (a[key] > b[key] ? 1 : a[key] < b[key] ? -1 : 0) * (dir < 0 ? -1 : 1));
        }
        if (this._limit) rows = rows.slice(0, this._limit);
        let docs = rows.map((r) => (this._lean ? clone(r) : this.model._hydrate(r)));
        for (const p of this._populate) {
            for (const d of docs) this.model._populateInto(d, p);
        }
        return this.many ? docs : (docs[0] ?? null);
    }
    then(resolve, reject) { return this.exec().then(resolve, reject); }
}

class FakeModel {
    constructor(name, { defaults = {}, refs = {}, unique = [] } = {}) {
        this.modelName = name;
        this.rows = [];
        this.defaults = defaults;   // { feld: wert | () => wert }
        this.refs = refs;           // { feld: () => FakeModel }
        this.unique = unique;       // ["messageId"] → create() wirft bei Duplikat
        this.calls = [];
    }

    _applyDefaults(doc) {
        for (const [k, v] of Object.entries(this.defaults)) {
            if (doc[k] === undefined) doc[k] = typeof v === "function" ? v() : clone(v);
        }
        return doc;
    }

    _hydrate(row) {
        const model = this;
        const doc = clone(row);
        Object.defineProperty(doc, "save", {
            enumerable: false,
            value: async function () {
                const idx = model.rows.findIndex((r) => r._id === doc._id);
                const plain = clone({ ...doc });
                if (idx >= 0) model.rows[idx] = plain; else model.rows.push(plain);
                return doc;
            },
        });
        Object.defineProperty(doc, "populate", {
            enumerable: false,
            value: async function (opts) {
                model._populateInto(doc, typeof opts === "string" ? { path: opts } : opts);
                return doc;
            },
        });
        return doc;
    }

    _populateInto(doc, { path, select }) {
        const refModel = this.refs[path]?.();
        if (!refModel) throw new Error(`FakeModel ${this.modelName}: kein ref für "${path}"`);
        const fields = select ? select.split(" ").filter(Boolean) : null;
        const resolve = (id) => {
            const r = refModel.rows.find((x) => x._id === id);
            if (!r) return null;
            if (!fields) return clone(r);
            const out = { _id: r._id };
            for (const f of fields) out[f] = clone(r[f]);
            return out;
        };
        const v = doc[path];
        doc[path] = Array.isArray(v) ? v.map(resolve).filter(Boolean) : resolve(v);
    }

    // --- Mongoose-API ---
    findOne(filter) { this.calls.push(["findOne", filter]); return new Query(this, filter, false); }
    find(filter)    { this.calls.push(["find", filter]);    return new Query(this, filter, true); }

    async create(doc) {
        this.calls.push(["create", doc]);
        for (const u of this.unique) {
            if (this.rows.some((r) => r[u] === doc[u])) {
                throw Object.assign(new Error(`E11000 duplicate key: ${u}`), { code: 11000 });
            }
        }
        const row = this._applyDefaults({ _id: newId(), ...clone(doc) });
        // Arrays von Subdokumenten bekommen Defaults wie im Schema nicht automatisch — reicht hier.
        this.rows.push(row);
        return this._hydrate(row);
    }

    async updateOne(filter, update) {
        this.calls.push(["updateOne", filter, update]);
        const row = this.rows.find((r) => matches(r, filter));
        if (!row) return { matchedCount: 0, modifiedCount: 0 };
        for (const [key, value] of Object.entries(update.$set ?? {})) {
            if (key.includes(".$.")) {
                const [arrKey, field] = key.split(".$.");
                const elemFilterKey = Object.keys(filter).find((k) => k.startsWith(arrKey + "."));
                const elemField = elemFilterKey?.split(".")[1];
                const elem = row[arrKey]?.find((e) => elemField && e[elemField] === filter[elemFilterKey]);
                if (elem) elem[field] = value;
            } else {
                row[key] = value;
            }
        }
        return { matchedCount: 1, modifiedCount: 1 };
    }

    async updateMany(filter, update) {
        this.calls.push(["updateMany", filter, update]);
        const hits = this.rows.filter((r) => matches(r, filter));
        for (const row of hits) {
            for (const [key, value] of Object.entries(update.$pull ?? {})) {
                if (Array.isArray(row[key])) row[key] = row[key].filter((e) => (value && typeof value === "object" ? !matches(e, value) : e !== value));
            }
            for (const [key, value] of Object.entries(update.$set ?? {})) row[key] = clone(value);
        }
        return { matchedCount: hits.length, modifiedCount: hits.length };
    }

    async deleteOne(filter) {
        this.calls.push(["deleteOne", filter]);
        const idx = this.rows.findIndex((r) => matches(r, filter));
        if (idx >= 0) this.rows.splice(idx, 1);
        return { deletedCount: idx >= 0 ? 1 : 0 };
    }

    async deleteMany(filter) {
        this.calls.push(["deleteMany", filter]);
        const before = this.rows.length;
        this.rows = this.rows.filter((r) => !matches(r, filter));
        return { deletedCount: before - this.rows.length };
    }
}

// Models mit denselben Defaults/Refs wie schemes/*.js
function createModels({ uniqueMessageId = false } = {}) {
    const User = new FakeModel("User", {
        defaults: { online: false, lastSeen: () => new Date().toISOString() },
    });
    const Chat = new FakeModel("Chat", { defaults: { users: [] }, refs: { users: () => User } });
    const Message = new FakeModel("Message", { unique: uniqueMessageId ? ["messageId"] : [] });
    return { User, Chat, Message };
}

module.exports = { FakeModel, createModels, matches };
