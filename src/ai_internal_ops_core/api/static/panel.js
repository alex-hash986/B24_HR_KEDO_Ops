"use strict";

const feedback = document.getElementById("request-error");

function showError(message) {
  feedback.textContent = message;
  feedback.hidden = false;
}

document.body.addEventListener("htmx:configRequest", (event) => {
  if (event.detail.verb !== "post") return;
  const token = document.getElementById("approval-token")?.value;
  if (!token) {
    event.preventDefault();
    showError("Введите локальный токен операции.");
    return;
  }
  feedback.hidden = true;
  event.detail.headers.Authorization = "Bearer " + token;
});

document.body.addEventListener("htmx:responseError", (event) => {
  const messages = {
    401: "Проверьте локальный токен.",
    403: "Операция недоступна в этом контуре или с этого адреса.",
    404: "Данные операции недоступны.",
    409: "Состояние изменилось. Обновите раздел перед повтором.",
  };
  showError(messages[event.detail.xhr.status] || "Запрос не выполнен.");
});

document.body.addEventListener("htmx:sendError", () => showError("Связь с локальной панелью прервана."));

document.body.addEventListener("htmx:afterRequest", (event) => {
  if (event.detail.successful && event.detail.requestConfig.verb === "post") {
    htmx.trigger(document.body, "metrics-changed");
  }
});

window.addEventListener("pagehide", () => {
  const field = document.getElementById("approval-token");
  if (field) field.value = "";
});
