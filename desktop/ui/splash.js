// Заставка на языке системы: видна несколько секунд, пока запускается локальный сервер.
(() => {
  const texts = {
    ru: ["Локальная защищённая память ИИ-агентов · CODE Eternal", "Запуск локального сервера защиты памяти (127.0.0.1)…"],
    es: ["Memoria local protegida para agentes de IA · CODE Eternal", "Iniciando el servidor local de protección de memoria (127.0.0.1)…"],
    zh: ["AI 智能体的本地受保护记忆 · CODE Eternal", "正在启动本地记忆保护服务器 (127.0.0.1)…"],
  };
  const lang = String(navigator.language || "en").slice(0, 2).toLowerCase();
  const found = texts[lang];
  if (!found) return;
  document.documentElement.lang = lang;
  document.getElementById("tagline").textContent = found[0];
  const status = document.querySelector(".status");
  if (!status.classList.contains("error")) status.textContent = found[1];
})();
