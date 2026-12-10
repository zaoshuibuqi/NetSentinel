(() => {
    "use strict";

    document.querySelectorAll("[data-analyze-form]").forEach((form) => {
        const input = form.querySelector('input[type="file"]');
        const fileName = form.querySelector("[data-file-name]");
        const submit = form.querySelector('button[type="submit"]');
        if (!input || !fileName) {
            return;
        }
        input.addEventListener("change", () => {
            fileName.textContent = input.files.length
                ? input.files[0].name
                : "尚未选择文件";
        });
        form.addEventListener("submit", () => {
            if (submit) {
                submit.disabled = true;
                submit.textContent = "正在分析流量…";
            }
        });
    });

    document.querySelectorAll("form[data-confirm]").forEach((form) => {
        form.addEventListener("submit", (event) => {
            if (!window.confirm(form.dataset.confirm)) {
                event.preventDefault();
            }
        });
    });
})();
