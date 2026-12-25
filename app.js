// ScamShield Message and QR Awareness Checker

const $ = id => document.getElementById(id);
const historyKey = "scamshieldHistory";

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[ch]);
}

// AUTO DETECT
function detectType(input, selected) {
  if (selected !== "auto") return selected;

  const value = input.trim();

  if (/^upi:\/\//i.test(value)) return "upi";

  if (/^[\w.+-]+@[\w.-]+\.[a-z]{2,}$/i.test(value)) {
    return "upi";
  }

  if (/\b(subject:|dear customer|unsubscribe|from:|invoice attached)\b/i.test(value)) {
    return "email";
  }

  return "message";
}

// MESSAGE / UPI ANALYSIS
function assessInput(input, selectedType) {
  const value = input.trim();
  const lower = value.toLowerCase();

  const type = detectType(value, selectedType);

  let score = 0;
  const reasons = [];
  const positives = [];

  const add = (points, reason) => {
    score += points;
    reasons.push(reason);
  };

  // UPI CHECK
  if (type === "upi") {
    const upiId =
      /^[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}$/.test(value);

    const upiUri = /^upi:\/\/pay\?/i.test(value);

    if (upiId) {
      add(12, "This matches a common UPI ID format. Format alone cannot verify its owner.");

      add(0, "Check the recipient name in your official UPI app.");
    } else if (upiUri) {
      add(25, "This is a UPI payment URI. It may initiate a payment flow.");

      if (/[?&]pa=/i.test(value)) {
        add(0, "A payee address is embedded. Verify the displayed payee.");
      }

      if (/[?&]am=/i.test(value)) {
        add(0, "An amount field is present. Confirm the amount.");
      }
    } else {
      add(20, "This does not match a simple UPI ID format.");
    }

    if (/collect|request|pay|amount/i.test(lower)) {
      add(15, "Payment request wording or fields are present.");
    }
  }

  // COMMON WARNING PATTERNS
  const rules = [
    [
      /urgent|immediately|within \d+ minutes|act now|அவசரம்/i,
      20,
      "Urgent wording may be trying to rush your decision."
    ],
    [
      /otp|one.time password|verification code|upi.?pin|atm.?pin|password/i,
      28,
      "The message mentions a secret code, password or PIN."
    ],
    [
      /click here|tap here|open this link|verify now|login now/i,
      18,
      "It asks you to click or verify through a link."
    ],
    [
      /account (?:blocked|suspended|will be closed)|kyc.{0,20}(?:expire|update|block)/i,
      22,
      "It threatens account restriction or asks for KYC updates."
    ],
    [
      /prize|lottery|winner|won a|free gift|cashback|reward/i,
      18,
      "An unexpected prize or reward claim is present."
    ],
    [
      /send money|transfer now|pay now|scan.{0,20}pay|collect request|request money/i,
      22,
      "It asks for a payment or mentions a collect request."
    ],
    [
      /bank details|card number|cvv|account number|aadhaar|pan details/i,
      22,
      "It requests financial or identity information."
    ],
    [
      /remote access|screen share|anydesk|teamviewer|install app/i,
      25,
      "It may ask you to install an app or share your screen."
    ],
    [
      /http:\/\/|bit\.ly|tinyurl|t\.co|cutt\.ly|rb\.gy/i,
      20,
      "An insecure or shortened link is present."
    ],
    [
      /you have been selected|claim your|limited time offer/i,
      12,
      "A limited-time claim or offer is present."
    ]
  ];

  if (
    type !== "upi" ||
    !/^[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}$/.test(value)
  ) {
    for (const [pattern, points, reason] of rules) {
      if (pattern.test(value)) {
        add(points, reason);
      }
    }
  }

  // URL CHECK
  const urls = value.match(/https?:\/\/[^\s<>"']+/gi) || [];

  for (const rawUrl of urls) {
    try {
      const url = new URL(rawUrl);

      if (url.protocol !== "https:") {
        add(15, "A link does not use HTTPS.");
      }

      if (url.hostname.includes("xn--")) {
        add(18, "The domain contains encoded characters.");
      }

      if (/login|verify|kyc|claim|wallet|bank|password/i.test(
        url.pathname + url.search
      )) {
        add(12, "The URL contains login or account-related terms.");
      }

    } catch {
      add(10, "A web address could not be checked reliably.");
    }
  }

  // EMAIL CHECK
  if (type === "email") {
    if (/dear (?:user|customer|account holder)/i.test(value)) {
      add(8, "The email uses a generic greeting.");
    }

    if (/attachment|attached|download the file/i.test(value)) {
      add(10, "The email mentions an attachment or download.");
    }

    if (/from:|reply-to:/i.test(value)) {
      positives.push(
        "Sender header text can be spoofed and is not authenticated here."
      );
    }
  }

  if (type === "whatsapp") {
    positives.push(
      "This checks pasted text only. It cannot verify the WhatsApp sender."
    );
  }

  if (type === "sms") {
    positives.push(
      "This checks pasted text only. It cannot authenticate the sender."
    );
  }

  if (
    type === "upi" &&
    /^[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}$/.test(value)
  ) {
    positives.push(
      "The UPI ID format looks familiar, but its owner is not verified."
    );
  }

  score = Math.min(100, score);

  if (!reasons.length) {
    reasons.push(
      "No obvious warning patterns were found. This does not prove the content is genuine."
    );
  }

  if (!positives.length && score < 25) {
    positives.push(
      "No strong warning pattern was detected. Verify independently."
    );
  }

  const label =
    score >= 60 ? "HIGH RISK INDICATORS" :
    score >= 30 ? "SUSPICIOUS — CHECK CAREFULLY" :
    score >= 15 ? "CAUTION" :
    "NO OBVIOUS WARNING DETECTED";

  return {
    score,
    reasons,
    positives,
    label,
    type
  };
}

// DISPLAY RESULT
function renderResult(target, data, original) {
  const cls = data.score >= 30 ? "danger" : "safe";

  target.innerHTML = `
    <div class="result ${cls}">

      <span class="pill">
        ${data.label}
      </span>

      <div class="score">
        ${data.score}/100
      </div>

      <p class="small muted">
        Awareness score, not verified fraud probability.
      </p>

      <h3 class="section-title">What you entered</h3>

      <div class="code">
        ${escapeHtml(original)}
      </div>

      <h3 class="section-title">Why this result?</h3>

      <ul class="reason-list">
        ${data.reasons.map(r =>
          `<li>${escapeHtml(r)}</li>`
        ).join("")}
      </ul>

      <h3 class="section-title">Other notes</h3>

      <ul class="reason-list">
        ${data.positives.map(r =>
          `<li>${escapeHtml(r)}</li>`
        ).join("")}
      </ul>

      <p class="footer-note">
        Never share OTP, passwords or UPI PIN.
        Verify independently before taking action.
      </p>

    </div>
  `;
}

// HISTORY
function loadHistory() {
  try {
    const value = JSON.parse(
      localStorage.getItem(historyKey) || "[]"
    );

    return Array.isArray(value) ? value : [];

  } catch {
    return [];
  }
}

function saveHistory(text, score, type) {
  const history = loadHistory();

  history.unshift({
    text: text.slice(0, 85),
    score,
    type,
    date: new Date().toLocaleString()
  });

  localStorage.setItem(
    historyKey,
    JSON.stringify(history.slice(0, 8))
  );

  showHistory();
}

function showHistory() {
  const list = $("historyList");

  if (!list) return;

  const history = loadHistory();

  list.innerHTML = history.length
    ? history.map(h => `
        <div class="history-item">
          <strong>
            ${escapeHtml(h.type || "Check")}
            · ${Number(h.score) || 0}/100
          </strong>
          <br>
          ${escapeHtml(h.text || "")}
          <br>
          <span class="muted">
            ${escapeHtml(h.date || "")}
          </span>
        </div>
      `).join("")
    : "No checks yet.";
}

// ANALYZE BUTTON
const analyzerForm = $("analyzerForm");

if (analyzerForm) {
  analyzerForm.addEventListener("submit", event => {
    event.preventDefault();

    const input = $("analysisInput").value.trim();
    const type = $("analysisType").value;

    if (!input) {
      $("analysisResult").textContent =
        "Please enter content first.";
      return;
    }

    if (input.length > 10000) {
      $("analysisResult").textContent =
        "Please keep content under 10,000 characters.";
      return;
    }

    const result = assessInput(input, type);

    renderResult($("analysisResult"), result, input);

    saveHistory(input, result.score, result.type);
  });
}

$("clearHistory")?.addEventListener("click", () => {
  localStorage.removeItem(historyKey);
  showHistory();
});

showHistory();

// DASHBOARD TABS
document.querySelectorAll("[data-tab]").forEach(button => {
  button.addEventListener("click", () => {
    document.querySelectorAll("[data-tab]").forEach(item => {
      item.classList.toggle("active", item === button);
    });

    $("messagePanel").hidden =
      button.dataset.tab !== "messagePanel";

    $("qrPanel").hidden =
      button.dataset.tab !== "qrPanel";
  });
});

// QR SCANNER
const qrFile = $("qrFile");
const chooseQrBtn = $("chooseQrBtn");
const qrPreview = $("qrPreview");
const qrStatus = $("qrStatus");
const qrResult = $("qrResult");
const qrCanvas = $("qrCanvas");

let currentQrObjectUrl = null;

chooseQrBtn?.addEventListener("click", () => {
  qrFile?.click();
});

qrFile?.addEventListener("change", () => {
  const file = qrFile.files?.[0];

  if (!file) return;

  qrResult.innerHTML = "";

  if (!/^image\/(png|jpeg|webp)$/.test(file.type)) {
    qrStatus.textContent = "Choose PNG, JPG or WEBP.";
    qrFile.value = "";
    return;
  }

  if (file.size > 8 * 1024 * 1024) {
    qrStatus.textContent = "Image must be under 8 MB.";
    qrFile.value = "";
    return;
  }

  if (typeof window.jsQR !== "function") {
    qrStatus.textContent =
      "QR decoder unavailable. Check internet and refresh.";
    return;
  }

  if (currentQrObjectUrl) {
    URL.revokeObjectURL(currentQrObjectUrl);
  }

  currentQrObjectUrl = URL.createObjectURL(file);

  qrPreview.onload = () => decodeQrImage(qrPreview);

  qrPreview.onerror = () => {
    qrStatus.textContent = "Could not read image.";
  };

  qrPreview.src = currentQrObjectUrl;
  qrPreview.style.display = "block";

  qrStatus.textContent = "Scanning QR image...";
});

function decodeQrImage(image) {
  try {
    const ctx = qrCanvas.getContext(
      "2d",
      { willReadFrequently: true }
    );

    qrCanvas.width = image.naturalWidth;
    qrCanvas.height = image.naturalHeight;

    ctx.drawImage(
      image,
      0,
      0
    );

    const pixels = ctx.getImageData(
      0,
      0,
      qrCanvas.width,
      qrCanvas.height
    );

    const decoded = window.jsQR(
      pixels.data,
      pixels.width,
      pixels.height,
      { inversionAttempts: "attemptBoth" }
    );

    if (!decoded) {
      qrStatus.textContent =
        "No readable QR found. Try a clearer image.";

      qrResult.innerHTML = `
        <div class="result danger">
          <h3>QR code could not be decoded</h3>
          <p>Try a clear photo with the full QR visible.</p>
        </div>
      `;

      return;
    }

    qrStatus.textContent =
      "QR decoded. No link was opened.";

    assessQrContent(decoded.data);

  } catch (error) {
    console.error(error);

    qrStatus.textContent =
      "Unable to scan this image.";
  }
}

// QR CONTENT ANALYSIS
function assessQrContent(value) {
  const lower = value.toLowerCase();

  let score = 5;

  const reasons = [
    "QR data was readable. Decoding does not prove its source."
  ];

  const notes = [];

  const urlMatch =
    value.match(/https?:\/\/[^\s]+/i);

  const upiUri =
    /^upi:\/\/pay\?/i.test(value);

  const upiId =
    /^[\w.-]+@[\w.-]+$/.test(value.trim());

  if (urlMatch) {
    try {
      const url = new URL(urlMatch[0]);

      reasons.push(
        "This QR contains a website link. Its owner is not authenticated."
      );

      if (url.protocol !== "https:") {
        score += 25;
        reasons.push("The link does not use HTTPS.");
      }

      if (/bit\.ly|tinyurl|t\.co|cutt\.ly|rb\.gy/i.test(url.hostname)) {
        score += 25;
        reasons.push("The link is shortened.");
      }

      if (/login|verify|kyc|claim|reward|wallet|bank|password/i.test(
        url.pathname + url.search
      )) {
        score += 15;
        reasons.push("The URL includes account-related terms.");
      }

      if (url.hostname.includes("xn--")) {
        score += 20;
        reasons.push("The domain contains encoded characters.");
      }

      notes.push(
        "Check the exact domain independently before visiting it."
      );

    } catch {
      score += 15;
      reasons.push("The website address could not be parsed.");
    }

  } else if (upiUri) {
    score += 25;

    reasons.push(
      "This appears to be a UPI payment URI."
    );

    reasons.push(
      "Verify the payee and amount in your official UPI app."
    );

  } else if (upiId) {
    score += 12;

    reasons.push(
      "This looks like a UPI ID. Its owner is not verified."
    );

    notes.push(
      "Confirm the payee name in your official UPI app."
    );

  } else {
    reasons.push(
      "The QR contains plain text or an unrecognised data format."
    );
  }

  if (/otp|password|passcode|upi.?pin/i.test(lower)) {
    score += 30;

    reasons.push(
      "QR content mentions a secret credential. Never share it."
    );
  }

  score = Math.min(score, 100);

  const label =
    score >= 50 ? "SUSPICIOUS INDICATORS" :
    score >= 25 ? "CAUTION — VERIFY FIRST" :
    "NO OBVIOUS WARNING DETECTED";

  if (!notes.length) {
    notes.push(
      "No independent source verification was performed."
    );
  }

  qrResult.innerHTML = `
    <div class="result ${score >= 50 ? "danger" : "safe"}">

      <span class="pill">${label}</span>

      <div class="score">${score}/100</div>

      <p class="small muted">
        QR awareness indicator, not verified fraud probability.
      </p>

      <h3 class="section-title">Decoded content</h3>

      <div class="code">${escapeHtml(value)}</div>

      <h3 class="section-title">Why this result?</h3>

      <ul class="reason-list">
        ${reasons.map(r =>
          `<li>${escapeHtml(r)}</li>`
        ).join("")}
      </ul>

      <h3 class="section-title">What to check next</h3>

      <ul class="reason-list">
        ${notes.map(n =>
          `<li>${escapeHtml(n)}</li>`
        ).join("")}
      </ul>

      <p class="footer-note">
        ScamShield cannot certify a QR as real or fake.
        Do not open unknown links or approve payments based on this score.
      </p>

    </div>
  `;
}