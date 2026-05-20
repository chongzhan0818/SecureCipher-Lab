const FIELD_DEFINITIONS = {
  data: { label: "数据", type: "textarea", rows: 5, placeholder: "输入明文、密文、待摘要内容或消息文本" },
  key: { label: "密钥", type: "textarea", rows: 3, placeholder: "可输入十六进制、文本或 Base64，取决于格式设置" },
  iv: { label: "IV / 初始向量", type: "text", placeholder: "CBC 模式下需要，示例：000102030405060708090a0b0c0d0e0f" },
  password: { label: "口令", type: "text", placeholder: "PBKDF2 口令" },
  salt: { label: "盐值", type: "text", placeholder: "PBKDF2 盐值" },
  public_key_pem: { label: "公钥 PEM / Base64", type: "textarea", rows: 6, placeholder: "可粘贴完整 PEM，或仅粘贴裸 Base64 公钥主体" },
  private_key_pem: { label: "私钥 PEM / Base64", type: "textarea", rows: 7, placeholder: "可粘贴完整 PEM，或仅粘贴裸 Base64 私钥主体" },
  private_key_hex: { label: "ECC 私钥（十六进制）", type: "text", placeholder: "输入 160 位 ECC 私钥十六进制" },
  public_key_hex: { label: "ECC 公钥（十六进制）", type: "textarea", rows: 4, placeholder: "输入未压缩公钥，04 开头" },
  peer_public_key_hex: { label: "对端公钥（十六进制）", type: "textarea", rows: 4, placeholder: "输入另一方未压缩 ECC 公钥" },
  signature: { label: "签名", type: "textarea", rows: 4, placeholder: "输入签名内容" },
  input_format: {
    label: "输入格式",
    type: "select",
    options: [
      { value: "utf8", label: "UTF-8" },
      { value: "hex", label: "十六进制" },
      { value: "base64", label: "Base64" },
    ],
  },
  output_format: {
    label: "输出格式",
    type: "select",
    options: [
      { value: "utf8", label: "UTF-8" },
      { value: "hex", label: "十六进制" },
      { value: "base64", label: "Base64" },
      { value: "auto", label: "自动" },
    ],
  },
  key_format: {
    label: "密钥格式",
    type: "select",
    options: [
      { value: "hex", label: "十六进制" },
      { value: "utf8", label: "UTF-8" },
      { value: "base64", label: "Base64" },
    ],
  },
  iv_format: {
    label: "IV 格式",
    type: "select",
    options: [
      { value: "hex", label: "十六进制" },
      { value: "utf8", label: "UTF-8" },
      { value: "base64", label: "Base64" },
    ],
  },
  password_format: {
    label: "口令格式",
    type: "select",
    options: [
      { value: "utf8", label: "UTF-8" },
      { value: "hex", label: "十六进制" },
      { value: "base64", label: "Base64" },
    ],
  },
  salt_format: {
    label: "盐值格式",
    type: "select",
    options: [
      { value: "utf8", label: "UTF-8" },
      { value: "hex", label: "十六进制" },
      { value: "base64", label: "Base64" },
    ],
  },
  signature_format: {
    label: "签名格式",
    type: "select",
    options: [
      { value: "hex", label: "十六进制" },
      { value: "base64", label: "Base64" },
    ],
  },
  mode: {
    label: "块模式",
    type: "select",
    options: [
      { value: "cbc", label: "CBC" },
      { value: "ecb", label: "ECB" },
    ],
  },
  padding: {
    label: "RSA 填充",
    type: "select",
    options: [
      { value: "pkcs1v15", label: "PKCS1 v1.5" },
      { value: "oaep-sha1", label: "OAEP-SHA1" },
      { value: "oaep-sha256", label: "OAEP-SHA256" },
    ],
  },
  hash: {
    label: "哈希算法",
    type: "select",
    options: [
      { value: "sha1", label: "SHA1" },
      { value: "sha256", label: "SHA256" },
    ],
  },
  iterations: { label: "迭代次数", type: "number", min: 1, placeholder: "100000" },
  dklen: { label: "派生长度", type: "number", min: 1, placeholder: "32" },
};

const ALGORITHMS = {
  "base64": {
    category: "encoding",
    title: "Base64",
    description: "字节与 Base64 文本之间的转换。",
    actions: {
      encode: {
        hint: "输入 UTF-8 文本或十六进制内容，转换为 Base64。",
        fields: ["data", "input_format"],
        defaults: { data: "SecureCipher Lab", input_format: "utf8" },
      },
      decode: {
        hint: "将 Base64 内容解码回文本或十六进制字节序列。",
        fields: ["data", "input_format", "output_format"],
        defaults: { data: "U2VjdXJlQ2lwaGVyIExhYg==", input_format: "base64", output_format: "utf8" },
      },
    },
  },
  "utf-8": {
    category: "encoding",
    title: "UTF-8",
    description: "文本与 UTF-8 字节序列之间的转换。",
    actions: {
      encode: {
        hint: "把字符串编码为十六进制或 Base64 的 UTF-8 字节流。",
        fields: ["data", "output_format"],
        defaults: { data: "密码算法实验", output_format: "hex" },
      },
      decode: {
        hint: "把字节流按 UTF-8 解码。",
        fields: ["data", "input_format", "output_format"],
        defaults: { data: "e5af86e7a081e7ae97e6b395e5ae9ee9aa8c", input_format: "hex", output_format: "utf8" },
      },
    },
  },
  "sha1": {
    category: "hash",
    title: "SHA1",
    description: "经典摘要算法，适合完成课程要求中的哈希演示。",
    actions: {
      digest: {
        hint: "对输入内容进行 SHA1 摘要计算。",
        fields: ["data", "input_format", "output_format"],
        defaults: { data: "network security", input_format: "utf8", output_format: "hex" },
      },
    },
  },
  "sha256": {
    category: "hash",
    title: "SHA256",
    description: "更常用的安全摘要算法。",
    actions: {
      digest: {
        hint: "对输入内容进行 SHA256 摘要计算。",
        fields: ["data", "input_format", "output_format"],
        defaults: { data: "hello world", input_format: "utf8", output_format: "hex" },
      },
    },
  },
  "sha3": {
    category: "hash",
    title: "SHA3-256",
    description: "课程要求中的 SHA3 实现使用 256-bit 版本。",
    actions: {
      digest: {
        hint: "对输入内容进行 SHA3-256 摘要计算。",
        fields: ["data", "input_format", "output_format"],
        defaults: { data: "post quantum ready", input_format: "utf8", output_format: "hex" },
      },
    },
  },
  "ripemd160": {
    category: "hash",
    title: "RIPEMD160",
    description: "160-bit 摘要算法。",
    actions: {
      digest: {
        hint: "适合与 SHA 系列形成对比展示。",
        fields: ["data", "input_format", "output_format"],
        defaults: { data: "message digest", input_format: "utf8", output_format: "hex" },
      },
    },
  },
  "hmac-sha1": {
    category: "hash",
    title: "HMAC-SHA1",
    description: "基于共享密钥的消息认证码。",
    actions: {
      digest: {
        hint: "输入消息和密钥，生成 HMAC-SHA1。",
        fields: ["data", "key", "input_format", "key_format", "output_format"],
        defaults: { data: "authenticated message", key: "shared secret", input_format: "utf8", key_format: "utf8", output_format: "hex" },
      },
    },
  },
  "hmac-sha256": {
    category: "hash",
    title: "HMAC-SHA256",
    description: "更常用的 HMAC 版本。",
    actions: {
      digest: {
        hint: "输入消息和密钥，生成 HMAC-SHA256。",
        fields: ["data", "key", "input_format", "key_format", "output_format"],
        defaults: { data: "authenticated message", key: "shared secret", input_format: "utf8", key_format: "utf8", output_format: "hex" },
      },
    },
  },
  "pbkdf2": {
    category: "hash",
    title: "PBKDF2",
    description: "口令派生函数，适合演示密码学参数化处理。",
    actions: {
      derive: {
        hint: "设置口令、盐值、迭代次数和派生长度。",
        fields: ["password", "salt", "password_format", "salt_format", "hash", "iterations", "dklen", "output_format"],
        defaults: {
          password: "hunter2",
          salt: "NaCl",
          password_format: "utf8",
          salt_format: "utf8",
          hash: "sha256",
          iterations: 5000,
          dklen: 32,
          output_format: "hex",
        },
      },
    },
  },
  "aes": {
    category: "symmetric",
    title: "AES",
    description: "标准分组加密算法，支持 ECB/CBC。",
    actions: {
      encrypt: {
        hint: "推荐使用 CBC 模式，并提供 16 字节 IV。",
        fields: ["data", "key", "iv", "mode", "input_format", "key_format", "iv_format", "output_format"],
        defaults: {
          data: "Network Security",
          key: "00112233445566778899aabbccddeeff",
          iv: "000102030405060708090a0b0c0d0e0f",
          mode: "cbc",
          input_format: "utf8",
          key_format: "hex",
          iv_format: "hex",
          output_format: "hex",
        },
      },
      decrypt: {
        hint: "把密文按所选格式解密回原始内容。",
        fields: ["data", "key", "iv", "mode", "input_format", "key_format", "iv_format", "output_format"],
        defaults: {
          data: "",
          key: "00112233445566778899aabbccddeeff",
          iv: "000102030405060708090a0b0c0d0e0f",
          mode: "cbc",
          input_format: "hex",
          key_format: "hex",
          iv_format: "hex",
          output_format: "utf8",
        },
      },
    },
  },
  "sm4": {
    category: "symmetric",
    title: "SM4",
    description: "国产分组密码算法，支持 ECB/CBC。",
    actions: {
      encrypt: {
        hint: "与 AES 共用同样的实验界面，便于对比。",
        fields: ["data", "key", "iv", "mode", "input_format", "key_format", "iv_format", "output_format"],
        defaults: {
          data: "SM4 Demo Text",
          key: "0123456789abcdeffedcba9876543210",
          iv: "000102030405060708090a0b0c0d0e0f",
          mode: "cbc",
          input_format: "utf8",
          key_format: "hex",
          iv_format: "hex",
          output_format: "hex",
        },
      },
      decrypt: {
        hint: "支持把十六进制或 Base64 密文解密为 UTF-8 文本。",
        fields: ["data", "key", "iv", "mode", "input_format", "key_format", "iv_format", "output_format"],
        defaults: {
          data: "",
          key: "0123456789abcdeffedcba9876543210",
          iv: "000102030405060708090a0b0c0d0e0f",
          mode: "cbc",
          input_format: "hex",
          key_format: "hex",
          iv_format: "hex",
          output_format: "utf8",
        },
      },
    },
  },
  "rc6": {
    category: "symmetric",
    title: "RC6",
    description: "纯 Python 实现，适合在作业中展示算法扩展能力。",
    actions: {
      encrypt: {
        hint: "支持 ECB/CBC，密钥长度可灵活配置。",
        fields: ["data", "key", "iv", "mode", "input_format", "key_format", "iv_format", "output_format"],
        defaults: {
          data: "RC6 Classroom Demo",
          key: "000102030405060708090a0b0c0d0e0f",
          iv: "000102030405060708090a0b0c0d0e0f",
          mode: "cbc",
          input_format: "utf8",
          key_format: "hex",
          iv_format: "hex",
          output_format: "hex",
        },
      },
      decrypt: {
        hint: "用于恢复由 RC6 加密得到的密文。",
        fields: ["data", "key", "iv", "mode", "input_format", "key_format", "iv_format", "output_format"],
        defaults: {
          data: "",
          key: "000102030405060708090a0b0c0d0e0f",
          iv: "000102030405060708090a0b0c0d0e0f",
          mode: "cbc",
          input_format: "hex",
          key_format: "hex",
          iv_format: "hex",
          output_format: "utf8",
        },
      },
    },
  },
  "rsa-1024": {
    category: "asymmetric",
    title: "RSA-1024",
    description: "支持密钥生成、加密、解密。",
    actions: {
      generate: { hint: "生成 1024-bit RSA 密钥对，并自动缓存到前端内存中。", fields: [], defaults: {} },
      encrypt: {
        hint: "输入公钥 PEM 或裸 Base64 公钥，对明文进行 RSA 加密。",
        fields: ["data", "public_key_pem", "padding", "input_format", "output_format"],
        defaults: { data: "RSA sample message", padding: "pkcs1v15", input_format: "utf8", output_format: "base64" },
      },
      decrypt: {
        hint: "输入私钥 PEM 或裸 Base64 私钥，对密文进行 RSA 解密。",
        fields: ["data", "private_key_pem", "padding", "input_format", "output_format"],
        defaults: { data: "", padding: "pkcs1v15", input_format: "base64", output_format: "utf8" },
      },
    },
  },
  "rsa-sha1": {
    category: "asymmetric",
    title: "RSA-SHA1",
    description: "基于 RSA 的签名与验签流程。",
    actions: {
      sign: {
        hint: "输入私钥 PEM 或裸 Base64 私钥，生成 RSA-SHA1 签名。",
        fields: ["data", "private_key_pem", "input_format", "output_format"],
        defaults: { data: "signature message", input_format: "utf8", output_format: "base64" },
      },
      verify: {
        hint: "输入公钥 PEM 或裸 Base64 公钥、消息和签名，验证签名真伪。",
        fields: ["data", "public_key_pem", "signature", "input_format", "signature_format"],
        defaults: { data: "signature message", input_format: "utf8", signature_format: "base64" },
      },
    },
  },
  "ecc-160": {
    category: "asymmetric",
    title: "ECC-160",
    description: "采用 secp160r1，支持密钥生成与共享密钥计算。",
    actions: {
      generate: { hint: "生成 160-bit ECC 私钥和未压缩公钥。", fields: [], defaults: {} },
      "shared-secret": {
        hint: "输入本方私钥和对端公钥，计算共享密钥。",
        fields: ["private_key_hex", "peer_public_key_hex"],
        defaults: { private_key_hex: "", peer_public_key_hex: "" },
      },
    },
  },
  "ecdsa": {
    category: "asymmetric",
    title: "ECDSA",
    description: "基于 ECC-160 的签名与验签。",
    actions: {
      sign: {
        hint: "输入 ECC 私钥和消息，生成签名。",
        fields: ["data", "private_key_hex", "input_format", "hash", "output_format"],
        defaults: { data: "elliptic curve message", input_format: "utf8", hash: "sha1", output_format: "hex" },
      },
      verify: {
        hint: "输入 ECC 公钥和签名，验证消息完整性。",
        fields: ["data", "public_key_hex", "signature", "input_format", "hash", "signature_format"],
        defaults: { data: "elliptic curve message", input_format: "utf8", hash: "sha1", signature_format: "hex" },
      },
    },
  },
};

const state = {
  algorithm: "sha256",
  action: "digest",
  keyVault: { rsa: null, ecc: null },
};

const CATEGORY_LABELS = {
  encoding: "编码",
  hash: "哈希",
  symmetric: "对称加密",
  asymmetric: "非对称加密",
};

const ACTION_LABELS = {
  encode: "编码",
  decode: "解码",
  digest: "摘要",
  derive: "派生",
  encrypt: "加密",
  decrypt: "解密",
  generate: "生成",
  sign: "签名",
  verify: "验签",
  "shared-secret": "共享密钥",
  "shared_secret": "共享密钥",
};

const ACTION_BUTTON_LABELS = {
  encode: "编码",
  decode: "解码",
  digest: "计算摘要",
  derive: "派生密钥",
  encrypt: "加密",
  decrypt: "解密",
  generate: "生成密钥",
  sign: "生成签名",
  verify: "验证签名",
  "shared-secret": "计算共享密钥",
  "shared_secret": "计算共享密钥",
};

const algorithmSelect = document.getElementById("algorithmSelect");
const dynamicFields = document.getElementById("dynamicFields");
const rawRequest = document.getElementById("rawRequest");
const rawResponse = document.getElementById("rawResponse");
const visualHint = document.getElementById("visualHint");
const executeActionBtn = document.getElementById("executeActionBtn");
const visualResultCard = document.getElementById("visualResultCard");
const visualResultTitle = document.getElementById("visualResultTitle");
const visualResultContent = document.getElementById("visualResultContent");

function getCategoryLabel(value) {
  return CATEGORY_LABELS[value] || value;
}

function getActionLabel(value) {
  return ACTION_LABELS[value] || value;
}

function getActionButtonLabel(value) {
  return ACTION_BUTTON_LABELS[value] || "执行请求";
}

function getSchema(algorithm = state.algorithm) {
  return ALGORITHMS[algorithm];
}

function getActionSchema(algorithm = state.algorithm, action = state.action) {
  return getSchema(algorithm).actions[action];
}

function getOperationValue(algorithm, action) {
  return `${algorithm}::${action}`;
}

function getResolvedFieldOptions(fieldName, options = []) {
  if (fieldName === "output_format") {
    if (["encrypt", "sign", "digest", "derive"].includes(state.action)) {
      return options.filter((option) => ["hex", "base64"].includes(option.value));
    }
    if (state.action === "decrypt") {
      return options.filter((option) => ["utf8", "hex", "base64"].includes(option.value));
    }
  }

  if (fieldName === "input_format" && state.action === "decrypt") {
    return options.filter((option) => ["hex", "base64"].includes(option.value));
  }

  return options;
}

function formatOperationLabel(schema, action, actionCount) {
  if (actionCount <= 1) {
    return schema.title;
  }
  return `${schema.title} · ${getActionLabel(action)}`;
}

function populateSelectors() {
  algorithmSelect.innerHTML = "";
  const groupedOperations = {};

  Object.entries(ALGORITHMS).forEach(([algorithm, schema]) => {
    if (!groupedOperations[schema.category]) {
      groupedOperations[schema.category] = [];
    }
    const actions = Object.keys(schema.actions);
    actions.forEach((action) => {
      groupedOperations[schema.category].push({
        value: getOperationValue(algorithm, action),
        label: formatOperationLabel(schema, action, actions.length),
      });
    });
  });

  Object.entries(groupedOperations).forEach(([category, items]) => {
    const group = document.createElement("optgroup");
    group.label = getCategoryLabel(category);
    items.forEach((item) => {
      const option = document.createElement("option");
      option.value = item.value;
      option.textContent = item.label;
      group.appendChild(option);
    });
    algorithmSelect.appendChild(group);
  });

  algorithmSelect.value = getOperationValue(state.algorithm, state.action);
}

function renderField(fieldName, value = "") {
  const field = FIELD_DEFINITIONS[fieldName];
  if (!field) {
    return "";
  }
  const colClass = field.type === "textarea" ? "col-12" : "col-lg-6";

  if (field.type === "textarea") {
    return `
      <div class="${colClass}">
        <label class="form-label">${field.label}</label>
        <textarea class="form-control glass-input dynamic-field" data-field="${fieldName}" rows="${field.rows || 4}" placeholder="${field.placeholder || ""}">${value || ""}</textarea>
      </div>
    `;
  }

  if (field.type === "select") {
    const resolvedOptions = getResolvedFieldOptions(fieldName, field.options || []);
    const resolvedValue = resolvedOptions.some((option) => String(value) === option.value) ? String(value) : (resolvedOptions[0]?.value ?? "");
    const options = resolvedOptions.map((option) => `<option value="${option.value}" ${resolvedValue === option.value ? "selected" : ""}>${option.label}</option>`).join("");
    return `
      <div class="${colClass}">
        <label class="form-label">${field.label}</label>
        <select class="form-select glass-input dynamic-field" data-field="${fieldName}">
          ${options}
        </select>
      </div>
    `;
  }

  return `
    <div class="${colClass}">
      <label class="form-label">${field.label}</label>
      <input class="form-control glass-input dynamic-field" data-field="${fieldName}" type="${field.type || "text"}" value="${value || ""}" ${field.min ? `min="${field.min}"` : ""} placeholder="${field.placeholder || ""}">
    </div>
  `;
}

function renderActiveForm() {
  populateSelectors();
  const actionSchema = getActionSchema();
  visualHint.textContent = actionSchema.hint;
  if (executeActionBtn) {
    executeActionBtn.textContent = getActionButtonLabel(state.action);
  }
  dynamicFields.innerHTML = actionSchema.fields.map((fieldName) => renderField(fieldName, actionSchema.defaults[fieldName])).join("");

  dynamicFields.querySelectorAll(".dynamic-field").forEach((input) => {
    input.addEventListener("input", updateRequestPreview);
    input.addEventListener("change", updateRequestPreview);
  });
  updateRequestPreview();
}

function collectVisualRequest() {
  const requestBody = {
    algorithm: state.algorithm,
    action: state.action,
    category: getSchema().category,
  };

  dynamicFields.querySelectorAll(".dynamic-field").forEach((input) => {
    const key = input.dataset.field;
    const value = input.value;
    if (value !== "") {
      requestBody[key] = input.type === "number" ? Number(value) : value;
    }
  });
  return requestBody;
}

function updateRequestPreview() {
  clearVisualResult();
  syncRawRequest();
}

function autoResizeTextarea(element) {
  if (!element) {
    return;
  }
  element.style.height = "auto";
  element.style.height = `${element.scrollHeight}px`;
}

function syncRawRequest() {
  rawRequest.value = JSON.stringify(collectVisualRequest(), null, 2);
  autoResizeTextarea(rawRequest);
}

function escapeHtml(value) {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function captureKeyVault(response) {
  if (!response || response.status !== 0 || !response.result) {
    return;
  }
  const result = response.result;
  if (result.private_key_pem && result.public_key_pem) {
    state.keyVault.rsa = result;
  }
  if (result.private_key_hex && result.public_key_hex) {
    state.keyVault.ecc = result;
  }
}

function formatKeyPairResult(result) {
  if (result.public_key_pem && result.private_key_pem) {
    return `公钥\n${result.public_key_pem}\n\n私钥\n${result.private_key_pem}`;
  }
  if (result.public_key_hex && result.private_key_hex) {
    return `公钥\n${result.public_key_hex}\n\n私钥\n${result.private_key_hex}`;
  }
  return "";
}

function getVisualResultTitleText(response) {
  if (response.status !== 0) {
    return "执行提示";
  }
  const algorithm = response.algorithm || state.algorithm;
  const action = response.action || state.action;
  const schema = ALGORITHMS[algorithm] || getSchema();
  const actionLabel = getActionLabel(action);
  return actionLabel ? `${schema.title} ${actionLabel}结果` : `${schema.title} 结果`;
}

function getVisualResultPayload(response) {
  if (response.status !== 0) {
    return {
      content: response.message || "请求失败",
    };
  }

  const result = response.result || {};
  const candidates = [
    result.output,
    result.digest,
    result.derived_key,
    result.ciphertext,
    result.plaintext,
    result.signature,
    result.shared_secret_hex,
    typeof result.verified === "boolean" ? (result.verified ? "验证通过" : "验证失败") : "",
    formatKeyPairResult(result),
  ];
  const content = candidates.find((value) => value !== undefined && value !== null && value !== "") || "";

  if (!content) {
    return null;
  }

  return {
    content,
  };
}

function clearVisualResult() {
  if (!visualResultCard || !visualResultContent) {
    return;
  }
  visualResultCard.classList.add("d-none");
  visualResultContent.textContent = "";
  if (visualResultTitle) {
    visualResultTitle.textContent = "执行结果";
  }
}

function updateResponseView(response) {
  const rendered = JSON.stringify(response, null, 2);
  rawResponse.textContent = rendered;
  if (visualResultCard && visualResultContent) {
    const visualResult = getVisualResultPayload(response);
    if (visualResult) {
      visualResultCard.classList.remove("d-none");
      if (visualResultTitle) {
        visualResultTitle.textContent = getVisualResultTitleText(response);
      }
      visualResultContent.textContent = visualResult.content;
    } else {
      clearVisualResult();
    }
  }
  captureKeyVault(response);
}

async function runRequest(payload) {
  const response = await fetch("/api/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return response.json();
}

function fillExample() {
  renderActiveForm();
  syncRawRequest();
}

function applyStoredKeys() {
  dynamicFields.querySelectorAll(".dynamic-field").forEach((input) => {
    if (input.dataset.field === "public_key_pem" && state.keyVault.rsa?.public_key_pem) {
      input.value = state.keyVault.rsa.public_key_pem;
    }
    if (input.dataset.field === "private_key_pem" && state.keyVault.rsa?.private_key_pem) {
      input.value = state.keyVault.rsa.private_key_pem;
    }
    if (input.dataset.field === "private_key_hex" && state.keyVault.ecc?.private_key_hex) {
      input.value = state.keyVault.ecc.private_key_hex;
    }
    if (input.dataset.field === "public_key_hex" && state.keyVault.ecc?.public_key_hex) {
      input.value = state.keyVault.ecc.public_key_hex;
    }
    if (input.dataset.field === "peer_public_key_hex" && state.keyVault.ecc?.public_key_hex) {
      input.value = state.keyVault.ecc.public_key_hex;
    }
  });
  updateRequestPreview();
}

function formatRawJson() {
  try {
    rawRequest.value = JSON.stringify(JSON.parse(rawRequest.value), null, 2);
    autoResizeTextarea(rawRequest);
  } catch (error) {
    rawResponse.textContent = JSON.stringify({ status: 1, message: "原始 JSON 格式错误" }, null, 2);
  }
}

function initEvents() {
  algorithmSelect.addEventListener("change", (event) => {
    const [algorithm, action] = event.target.value.split("::");
    state.algorithm = algorithm;
    state.action = action;
    renderActiveForm();
    syncRawRequest();
  });

  document.getElementById("visualForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const originalLabel = executeActionBtn ? executeActionBtn.textContent : "";
    if (executeActionBtn) {
      executeActionBtn.disabled = true;
      executeActionBtn.textContent = "处理中...";
    }
    try {
      const response = await runRequest(collectVisualRequest());
      updateResponseView(response);
    } finally {
      if (executeActionBtn) {
        executeActionBtn.disabled = false;
        executeActionBtn.textContent = originalLabel;
      }
    }
  });

  document.getElementById("exampleBtn").addEventListener("click", fillExample);
  document.getElementById("syncRawBtn").addEventListener("click", syncRawRequest);
  document.getElementById("applyVaultBtn").addEventListener("click", applyStoredKeys);
  document.getElementById("formatRawBtn").addEventListener("click", formatRawJson);
  rawRequest.addEventListener("input", () => autoResizeTextarea(rawRequest));

  document.getElementById("runRawBtn").addEventListener("click", async () => {
    try {
      const payload = JSON.parse(rawRequest.value);
      const response = await runRequest(payload);
      updateResponseView(response);
    } catch (error) {
      rawResponse.textContent = JSON.stringify({ status: 1, message: "原始 JSON 格式错误" }, null, 2);
    }
  });

}

function initCanvas() {
  const canvas = document.getElementById("networkCanvas");
  const context = canvas.getContext("2d");
  const particles = [];
  const particleCount = 48;

  function resize() {
    canvas.width = window.innerWidth * window.devicePixelRatio;
    canvas.height = window.innerHeight * window.devicePixelRatio;
    canvas.style.width = `${window.innerWidth}px`;
    canvas.style.height = `${window.innerHeight}px`;
    context.setTransform(window.devicePixelRatio, 0, 0, window.devicePixelRatio, 0, 0);
  }

  function createParticle() {
    return {
      x: Math.random() * window.innerWidth,
      y: Math.random() * window.innerHeight,
      vx: (Math.random() - 0.5) * 0.45,
      vy: (Math.random() - 0.5) * 0.45,
      radius: Math.random() * 2 + 0.8,
    };
  }

  function initParticles() {
    particles.length = 0;
    for (let index = 0; index < particleCount; index += 1) {
      particles.push(createParticle());
    }
  }

  function step() {
    context.clearRect(0, 0, window.innerWidth, window.innerHeight);
    particles.forEach((particle) => {
      particle.x += particle.vx;
      particle.y += particle.vy;
      if (particle.x < -20) particle.x = window.innerWidth + 20;
      if (particle.x > window.innerWidth + 20) particle.x = -20;
      if (particle.y < -20) particle.y = window.innerHeight + 20;
      if (particle.y > window.innerHeight + 20) particle.y = -20;
    });

    for (let i = 0; i < particles.length; i += 1) {
      const a = particles[i];
      context.beginPath();
      context.fillStyle = "rgba(242, 198, 109, 0.65)";
      context.arc(a.x, a.y, a.radius, 0, Math.PI * 2);
      context.fill();

      for (let j = i + 1; j < particles.length; j += 1) {
        const b = particles[j];
        const dx = a.x - b.x;
        const dy = a.y - b.y;
        const distance = Math.sqrt(dx * dx + dy * dy);
        if (distance < 140) {
          const alpha = 1 - distance / 140;
          context.beginPath();
          context.strokeStyle = `rgba(77, 183, 197, ${alpha * 0.18})`;
          context.lineWidth = 1;
          context.moveTo(a.x, a.y);
          context.lineTo(b.x, b.y);
          context.stroke();
        }
      }
    }

    requestAnimationFrame(step);
  }

  resize();
  initParticles();
  step();
  window.addEventListener("resize", () => {
    resize();
    initParticles();
  });
}

function init() {
  populateSelectors();
  renderActiveForm();
  initEvents();
  autoResizeTextarea(rawRequest);
  initCanvas();
}

init();
