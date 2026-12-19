const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const apiSource = readFileSync(
    join(__dirname, "../../frontend/js/api.js"),
    "utf8"
);

function createAPI(fetch, timeout = 10000) {
    const storage = new Map([["infrasecure_api_key", "test-key"]]);
    const window = {
        APP_CONFIG: {
            API_BASE_URL: "http://localhost",
            API_TIMEOUT: timeout,
            API_KEY_SESSION_STORAGE_KEY: "infrasecure_api_key"
        },
        sessionStorage: {
            getItem: (key) => storage.get(key) || null,
            setItem: (key, value) => storage.set(key, value)
        },
        prompt: () => "test-key",
        setTimeout: (callback) => setTimeout(callback, 0),
        clearTimeout
    };

    vm.runInNewContext(apiSource, {
        window,
        fetch,
        AbortController,
        Promise,
        Error,
        TypeError
    });
    return window.API;
}

function jsonResponse(status, data) {
    return {
        status,
        ok: status >= 200 && status < 300,
        headers: { get: () => "application/json" },
        json: async () => data
    };
}

test("GET requests retry transient server failures and eventually succeed", async () => {
    let attempts = 0;
    const api = createAPI(async () => {
        attempts += 1;
        return attempts < 3
            ? jsonResponse(503, { message: "Temporarily unavailable" })
            : jsonResponse(200, { systems: [] });
    });

    assert.deepEqual(await api.getSystems(), { systems: [] });
    assert.equal(attempts, 3);
});

test("mutating requests are not retried after server failure", async () => {
    let attempts = 0;
    const api = createAPI(async () => {
        attempts += 1;
        return jsonResponse(503, { message: "Provisioner unavailable" });
    });

    await assert.rejects(api.monitorSystems(), /Provisioner unavailable/);
    assert.equal(attempts, 1);
});

test("authentication errors are surfaced without retrying", async () => {
    let attempts = 0;
    const api = createAPI(async () => {
        attempts += 1;
        return jsonResponse(401, { message: "Invalid API key" });
    });

    await assert.rejects(api.getSystems(), /Invalid API key/);
    assert.equal(attempts, 1);
});

test("backend connection failures retry and provide actionable feedback", async () => {
    let attempts = 0;
    const api = createAPI(async () => {
        attempts += 1;
        throw new TypeError("fetch failed");
    });

    await assert.rejects(
        api.getSystems(),
        /Unable to connect to the backend\. Check Flask status and API URL/
    );
    assert.equal(attempts, 3);
});

test("read timeouts retry and report backend timeout clearly", async () => {
    let attempts = 0;
    const api = createAPI(
        (_url, options) => {
            attempts += 1;
            return new Promise((_resolve, reject) => {
                options.signal.addEventListener("abort", () => {
                    const error = new Error("Aborted");
                    error.name = "AbortError";
                    reject(error);
                });
            });
        },
        1
    );

    await assert.rejects(
        api.getSystems(),
        /Request timed out\. Check whether the Flask backend is running/
    );
    assert.equal(attempts, 3);
});
