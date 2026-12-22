/*
 * Two-factor authentication on the account page: set up with a QR code, recovery codes, turn off.
 * Plain promises instead of async/await: the HtmlUnit browser of the Jenkins tests cannot parse them.
 */
(function () {
  "use strict";

  /** POSTs with the crumb found on the section, resolves to the JSON answer. */
  function post(section, url) {
    var headers = {};
    headers[section.dataset.crumbField] = section.dataset.crumb;
    return fetch(url, { method: "POST", headers: headers, credentials: "same-origin" }).then(function (rsp) {
      return rsp
        .json()
        .catch(function () {
          return {}; // error page instead of JSON
        })
        .then(function (json) {
          if (!rsp.ok) {
            throw new Error(json.error || section.dataset.failed);
          }
          return json;
        });
    });
  }

  /** Shows the error under the given element, or removes it. */
  function showError(after, message) {
    var error = after.parentNode.querySelector(".oic-totp-error");
    if (!message) {
      if (error) {
        error.remove();
      }
      return;
    }
    if (!error) {
      error = document.createElement("div");
      error.className = "oic-totp-error jenkins-!-error-color";
      error.setAttribute("role", "alert");
      after.insertAdjacentElement("afterend", error);
    }
    error.textContent = message;
  }

  function showCodes(section, codes) {
    section.querySelectorAll(":scope > :not(.oic-totp-codes)").forEach(function (e) {
      e.hidden = true;
    });
    var box = section.querySelector(".oic-totp-codes");
    box.querySelector(".oic-totp-list").textContent = codes.join("\n");
    box.hidden = false;
  }

  function code(section, button) {
    var input = section.querySelector(".oic-totp-code");
    var value = input ? input.value.trim() : "";
    if (!value) {
      showError(button.parentNode, section.dataset.codeRequired);
      if (input) {
        input.focus();
      }
      return null;
    }
    return "?code=" + encodeURIComponent(value);
  }

  function init() {
    var section = document.getElementById("oic-totp");
    if (!section) {
      return;
    }
    var endpoint = section.dataset.endpoint;
    var setup = section.querySelector(".oic-totp-setup");
    var pending = section.querySelector(".oic-totp-pending");
    var enable = section.querySelector(".oic-totp-enable");
    var recovery = section.querySelector(".oic-totp-recovery");
    var disable = section.querySelector(".oic-totp-disable");
    var done = section.querySelector(".oic-totp-done");
    var input = section.querySelector(".oic-totp-code");

    if (setup) {
      setup.addEventListener("click", function () {
        setup.disabled = true;
        post(section, endpoint + "/setup")
          .then(function (json) {
            var qr = qrcode(0, "M");
            qr.addData(json.uri);
            qr.make();
            pending.querySelector(".oic-totp-qr").innerHTML = qr.createSvgTag(4, 0);
            pending.querySelector(".oic-totp-secret").textContent = json.secret;
            setup.hidden = true;
            pending.hidden = false;
            input.focus();
          })
          .catch(function (e) {
            setup.disabled = false;
            showError(setup, e.message);
          });
      });
    }

    if (enable) {
      enable.addEventListener("click", function () {
        var query = code(section, enable);
        if (!query) {
          return;
        }
        enable.disabled = true;
        post(section, endpoint + "/enable" + query)
          .then(function (json) {
            showCodes(section, json.codes);
          })
          .catch(function (e) {
            enable.disabled = false;
            showError(enable.parentNode, e.message);
          });
      });
    }

    if (recovery) {
      recovery.addEventListener("click", function () {
        var query = code(section, recovery);
        if (!query) {
          return;
        }
        recovery.disabled = true;
        post(section, endpoint + "/recoveryCodes" + query)
          .then(function (json) {
            showCodes(section, json.codes);
          })
          .catch(function (e) {
            recovery.disabled = false;
            showError(recovery.parentNode, e.message);
          });
      });
    }

    if (disable) {
      disable.addEventListener("click", function () {
        var query = "";
        if (!disable.dataset.admin) {
          query = code(section, disable);
          if (!query) {
            return;
          }
        }
        if (!window.confirm(section.dataset.confirmDisable)) {
          return;
        }
        disable.disabled = true;
        post(section, endpoint + "/disable" + query)
          .then(function () {
            window.location.reload();
          })
          .catch(function (e) {
            disable.disabled = false;
            showError(disable.parentNode, e.message);
          });
      });
    }

    if (done) {
      done.addEventListener("click", function () {
        window.location.reload();
      });
    }

    if (input) {
      // Enter would submit the whole account form
      input.addEventListener("keydown", function (e) {
        if (e.key === "Enter") {
          e.preventDefault();
          (enable || recovery).click();
        }
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
