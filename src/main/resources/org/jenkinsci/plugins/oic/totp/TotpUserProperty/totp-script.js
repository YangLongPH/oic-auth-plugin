/*
 * Two-factor authentication section of the account page: set up with a QR code, recovery codes, turn off.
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

  /** Shows the error at the end of the given row, or removes it. */
  function showError(row, message) {
    var error = row.querySelector(".oic-totp-error");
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
      row.appendChild(error);
    }
    error.textContent = message;
  }

  function copy(button, text, section) {
    var done = function () {
      var label = button.textContent;
      button.textContent = section.dataset.copied;
      setTimeout(function () {
        button.textContent = label;
      }, 1500);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {});
    }
  }

  function showCodes(section, codes) {
    Array.prototype.forEach.call(section.children, function (child) {
      child.hidden = !child.classList.contains("oic-totp__codes");
    });
    var list = section.querySelector(".oic-totp__code-list");
    list.innerHTML = "";
    codes.forEach(function (code) {
      var item = document.createElement("li");
      item.textContent = code;
      list.appendChild(item);
    });
    section.querySelector(".oic-totp-copy-codes").onclick = function () {
      copy(this, codes.join("\n"), section);
    };
    section.querySelector(".oic-totp-download-codes").onclick = function () {
      var blob = new Blob([codes.join("\n") + "\n"], { type: "text/plain" });
      var link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = "jenkins-recovery-codes.txt";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(link.href);
    };
  }

  /** @return the ?code= query of the input of the row, or null (and an error) when empty. */
  function codeQuery(section, row) {
    var input = row.querySelector(".oic-totp-code");
    var value = input ? input.value.trim() : "";
    if (!value) {
      showError(row, section.dataset.codeRequired);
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
    var enable = section.querySelector(".oic-totp-enable");
    var recovery = section.querySelector(".oic-totp-recovery");
    var disable = section.querySelector(".oic-totp-disable");
    var done = section.querySelector(".oic-totp-done");

    if (setup) {
      var start = section.querySelector(".oic-totp__start");
      var panel = section.querySelector(".oic-totp__setup");
      setup.addEventListener("click", function () {
        setup.disabled = true;
        post(section, endpoint + "/setup")
          .then(function (json) {
            var qr = qrcode(0, "M");
            qr.addData(json.uri);
            qr.make();
            panel.querySelector(".oic-totp__qr").innerHTML = qr.createSvgTag({ cellSize: 4, margin: 0, scalable: true });
            var secret = panel.querySelector(".oic-totp__secret");
            secret.textContent = json.secret;
            panel.querySelector(".oic-totp-copy-secret").addEventListener("click", function () {
              copy(this, json.secret.replace(/\s/g, ""), section);
            });
            start.hidden = true;
            panel.hidden = false;
            panel.querySelector(".oic-totp-code").focus();
          })
          .catch(function (e) {
            setup.disabled = false;
            showError(start, e.message);
          });
      });
    }

    if (enable) {
      var enableRow = enable.parentNode;
      enable.addEventListener("click", function () {
        var query = codeQuery(section, enableRow);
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
            showError(enableRow, e.message);
          });
      });
    }

    if (recovery) {
      var manageRow = recovery.parentNode;
      recovery.addEventListener("click", function () {
        var query = codeQuery(section, manageRow);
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
            showError(manageRow, e.message);
          });
      });
    }

    if (disable) {
      var disableRow = disable.parentNode;
      disable.addEventListener("click", function () {
        var query = "";
        if (!disable.dataset.admin) {
          query = codeQuery(section, disableRow);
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
            showError(disableRow, e.message);
          });
      });
    }

    if (done) {
      done.addEventListener("click", function () {
        window.location.reload();
      });
    }

    // Enter in a code field acts on its row instead of submitting the whole account form
    section.querySelectorAll(".oic-totp-code").forEach(function (input) {
      input.addEventListener("keydown", function (e) {
        if (e.key === "Enter") {
          e.preventDefault();
          var button = input.parentNode.querySelector(".oic-totp-enable, .oic-totp-recovery");
          if (button) {
            button.click();
          }
        }
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
