/*
 * Velode Identity: security keys and passkeys on the application's own pages.
 * The connector serves this file from the application's origin; it only calls the connector's own steps.
 */
(function () {
    "use strict";

    const script = document.currentScript;
    // The steps live beside this file, whatever context path the application is served under.
    const base = script ? new URL(script.src, globalThis.location.href).pathname.replace(/\/webauthn\.js$/, "")
        : "/velode-identity";

    function decode(value) {
        const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
        const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
        return Uint8Array.from(atob(padded), character => character.charCodeAt(0)).buffer;
    }

    function encode(buffer) {
        let binary = "";
        new Uint8Array(buffer).forEach(byte => {
            binary += String.fromCharCode(byte);
        });
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    function descriptors(list) {
        return (list || []).map(descriptor => ({ ...descriptor, id: decode(descriptor.id) }));
    }

    /** Serializes a PublicKeyCredential the way Identity's WebAuthn library reads it. */
    function credentialJson(credential) {
        const source = credential.response;
        const response = { clientDataJSON: encode(source.clientDataJSON) };
        if (source.attestationObject) {
            response.attestationObject = encode(source.attestationObject);
        } else {
            response.authenticatorData = encode(source.authenticatorData);
            response.signature = encode(source.signature);
            if (source.userHandle) {
                response.userHandle = encode(source.userHandle);
            }
        }
        return JSON.stringify({
            id: credential.id,
            rawId: encode(credential.rawId),
            type: credential.type,
            response,
            clientExtensionResults: {}
        });
    }

    /** One step of the connector: its JSON answer, {"next": ...} or {"error": ...}. */
    async function step(path, body) {
        try {
            const response = await fetch(base + path, {
                method: "POST",
                credentials: "same-origin",
                headers: { Accept: "application/json", "Content-Type": "application/json" },
                body: JSON.stringify(body || {})
            });
            return await response.json();
        } catch (failure) {
            return { error: "IDENTITY_UNAVAILABLE" };
        }
    }

    function supported() {
        return Boolean(globalThis.PublicKeyCredential && navigator.credentials);
    }

    /** Asks the browser to sign the options one step gives and hands the signature to the next. */
    async function sign(optionsPath, answerPath, extra) {
        if (!supported()) {
            return { error: "UNSUPPORTED" };
        }
        const offered = await step(optionsPath, {});
        if (offered.error) {
            return offered;
        }
        let credential;
        try {
            const options = JSON.parse(offered.options);
            credential = await navigator.credentials.get({
                publicKey: {
                    ...options,
                    challenge: decode(options.challenge),
                    allowCredentials: descriptors(options.allowCredentials)
                }
            });
        } catch (failure) {
            // The user closed the browser's dialog, or no key of theirs signs for this application.
            return { error: failure && failure.name === "NotAllowedError" ? "CANCELLED" : "UNSUPPORTED" };
        }
        return step(answerPath, { ...(extra || {}), credential: credentialJson(credential) });
    }

    globalThis.VelodeIdentityKeys = {
        /** Whether this browser can use security keys at all. */
        supported,

        /** The second factor of a sign-in whose methods include SECURITY_KEY. Answers {"next":"DONE"} or an error. */
        securityKey(turnstileToken) {
            return sign("/flow/security-key-options", "/flow/security-key", turnstileToken ? { turnstileToken } : {});
        },

        /** Signs in with a passkey, when options say passkeys are offered. Answers {"next":"DONE"} or an error. */
        passkey() {
            return sign("/flow/passkey-options", "/flow/passkey");
        },

        /**
         * Adds a security key for the signed-in user, from the application's settings page. Answers
         * {"available":…,"keys":[…]} or an error, such as RECENT_AUTHENTICATION_REQUIRED: sign in again first.
         */
        async register(name) {
            if (!supported()) {
                return { error: "UNSUPPORTED" };
            }
            const offered = await step("/account/security-keys/registration-options", {});
            if (offered.error) {
                return offered;
            }
            let credential;
            try {
                const options = JSON.parse(offered.options);
                credential = await navigator.credentials.create({
                    publicKey: {
                        ...options,
                        challenge: decode(options.challenge),
                        user: { ...options.user, id: decode(options.user.id) },
                        excludeCredentials: descriptors(options.excludeCredentials)
                    }
                });
            } catch (failure) {
                if (failure && failure.name === "InvalidStateError") {
                    // The authenticator already holds a key of this user.
                    return { error: "ALREADY_REGISTERED" };
                }
                return { error: failure && failure.name === "NotAllowedError" ? "CANCELLED" : "UNSUPPORTED" };
            }
            return step("/account/security-keys/register", { name, credential: credentialJson(credential) });
        }
    };
})();
