/*
 * Passkey (WebAuthn) login on the login page and passkey management on the account page.
 * The server sends and expects the JSON of the Yubico library: binary fields are base64url strings.
 * Plain promises instead of async/await: the HtmlUnit browser of the Jenkins tests cannot parse them.
 */
(function () {
  "use strict";

  function toBytes(base64url) {
    var base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
    var binary = atob(base64 + "===".slice((base64.length + 3) % 4));
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function toBase64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function creationOptions(json) {
    var publicKey = json.publicKey;
    publicKey.challenge = toBytes(publicKey.challenge);
    publicKey.user.id = toBytes(publicKey.user.id);
    (publicKey.excludeCredentials || []).forEach(function (c) {
      c.id = toBytes(c.id);
    });
    return publicKey;
  }

  function requestOptions(json) {
    var publicKey = json.publicKey;
    publicKey.challenge = toBytes(publicKey.challenge);
    (publicKey.allowCredentials || []).forEach(function (c) {
      c.id = toBytes(c.id);
    });
    return publicKey;
  }

  function credentialJson(credential) {
    var r = credential.response;
    var response = { clientDataJSON: toBase64url(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = toBase64url(r.attestationObject);
      if (r.getTransports) {
        response.transports = r.getTransports();
      }
    } else {
      response.authenticatorData = toBase64url(r.authenticatorData);
      response.signature = toBase64url(r.signature);
      if (r.userHandle) {
        response.userHandle = toBase64url(r.userHandle);
      }
    }
    return JSON.stringify({
      type: credential.type,
      id: credential.id,
      rawId: toBase64url(credential.rawId),
      response: response,
      clientExtensionResults: credential.getClientExtensionResults(),
    });
  }

  /** POSTs with the crumb found on the element, resolves to the JSON answer. */
  function post(element, url, body) {
    var headers = { "Content-Type": "application/json" };
    headers[element.dataset.crumbField] = element.dataset.crumb;
    return fetch(url, { method: "POST", headers: headers, body: body || "{}", credentials: "same-origin" }).then(
      function (rsp) {
        return rsp
          .json()
          .catch(function () {
            return {}; // error page instead of JSON
          })
          .then(function (json) {
            if (!rsp.ok) {
              throw new Error(json.error || element.dataset.failed);
            }
            return json;
          });
      },
    );
  }

  function supported() {
    return window.PublicKeyCredential && navigator.credentials;
  }

  /** Shows the error under the given element, or removes it. */
  function showError(after, message) {
    var error = after.parentNode.querySelector(".oic-passkey-error");
    if (!message) {
      if (error) {
        error.remove();
      }
      return;
    }
    if (!error) {
      error = document.createElement("div");
      error.className = "oic-passkey-error jenkins-!-error-color";
      error.setAttribute("role", "alert");
      after.insertAdjacentElement("afterend", error);
    }
    error.textContent = message;
  }

  function setUpLogin(button) {
    if (!supported()) {
      button.disabled = true;
      return;
    }
    var pending = null;

    // one WebAuthn request at a time: the button cancels the autofill request
    function logIn(mediation) {
      if (pending) {
        pending.abort();
      }
      var controller = new AbortController();
      pending = controller;
      return post(button, button.dataset.optionsUrl)
        .then(function (options) {
          return navigator.credentials.get({
            publicKey: requestOptions(options),
            mediation: mediation,
            signal: controller.signal,
          });
        })
        .then(function (credential) {
          showError(button, null);
          var from = button.dataset.from ? "?from=" + encodeURIComponent(button.dataset.from) : "";
          return post(button, button.dataset.loginUrl + from, credentialJson(credential));
        })
        .then(function (result) {
          window.location.href = result.redirect;
        });
    }

    button.addEventListener("click", function () {
      logIn("optional").catch(function (e) {
        if (e.name === "AbortError") {
          return;
        }
        // NotAllowedError: cancelled by the user or no passkey for this site
        showError(button, e.name === "NotAllowedError" ? button.dataset.cancelled : e.message);
      });
    });

    // passkeys offered in the autofill of the username field (conditional UI)
    var username = document.getElementById("j_username");
    if (username && PublicKeyCredential.isConditionalMediationAvailable) {
      PublicKeyCredential.isConditionalMediationAvailable().then(function (available) {
        if (!available) {
          return;
        }
        username.setAttribute("autocomplete", "username webauthn");
        logIn("conditional").catch(function (e) {
          if (e.name !== "AbortError" && e.name !== "NotAllowedError") {
            showError(button, e.message);
          }
        });
      });
    }
  }

  function setUpAccount(section) {
    var add = section.querySelector(".oic-passkey-add");
    var name = section.querySelector(".oic-passkey-name");
    var endpoint = section.dataset.endpoint;
    if (!supported()) {
      add.disabled = true;
      return;
    }

    add.addEventListener("click", function () {
      if (!name.value.trim()) {
        name.focus();
        showError(add, section.dataset.nameRequired);
        return;
      }
      add.disabled = true;
      post(section, endpoint + "/registerOptions")
        .then(function (options) {
          return navigator.credentials.create({ publicKey: creationOptions(options) });
        })
        .then(function (credential) {
          return post(
            section,
            endpoint + "/register?name=" + encodeURIComponent(name.value),
            credentialJson(credential),
          );
        })
        .then(function () {
          window.location.reload();
        })
        .catch(function (e) {
          add.disabled = false;
          showError(add, e.name === "NotAllowedError" ? section.dataset.cancelled : e.message);
        });
    });
    // Enter would submit the whole account form
    name.addEventListener("keydown", function (e) {
      if (e.key === "Enter") {
        e.preventDefault();
        add.click();
      }
    });

    section.querySelectorAll(".oic-passkey-delete").forEach(function (button) {
      button.addEventListener("click", function () {
        if (!window.confirm(button.dataset.confirm)) {
          return;
        }
        post(section, endpoint + "/delete?id=" + encodeURIComponent(button.dataset.id))
          .then(function () {
            window.location.reload();
          })
          .catch(function (e) {
            showError(button, e.message);
          });
      });
    });
  }

  function init() {
    var button = document.getElementById("oic-passkey-login");
    if (button) {
      setUpLogin(button);
    }
    var section = document.getElementById("oic-passkeys");
    if (section) {
      setUpAccount(section);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
