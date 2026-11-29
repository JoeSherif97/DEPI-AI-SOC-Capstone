"use strict";

// Phase 1B - analyst sign-in. The password is sent only to the local backend
// (same origin, POST body); nothing is stored in the browser.
(function () {
    const form = document.getElementById("login-form");
    const message = document.getElementById("login-message");
    const submit = document.getElementById("login-submit");

    function show(text) {
        message.textContent = text;
        message.hidden = false;
    }

    form.addEventListener("submit", async event => {
        event.preventDefault();
        message.hidden = true;

        const username = document.getElementById("username").value.trim();
        const password = document.getElementById("password").value;

        if (!username || !password) {
            show("Enter your username and password.");
            return;
        }

        submit.disabled = true;

        try {
            const response = await fetch("/api/auth/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "same-origin",
                cache: "no-store",
                body: JSON.stringify({ username, password })
            });

            let data = {};
            try { data = await response.json(); } catch (_) { /* ignore */ }

            if (!response.ok) {
                show(data.error || "Sign-in failed.");
                document.getElementById("password").value = "";
                return;
            }

            window.location.assign("/");

        } catch (error) {
            show("The SOC backend is not reachable.");
        } finally {
            submit.disabled = false;
        }
    });

    document.getElementById("username").focus();
}());
