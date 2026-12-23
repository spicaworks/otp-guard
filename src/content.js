/**
 * OTP Guard 内容脚本：扫描并保护网页中的验证码输入框，支持动态弹窗、Shadow DOM 与手动点选。
 */
(function () {
  'use strict';

  const detector = globalThis.OtpGuardDetector;
  if (!detector) return;

  const DEFAULT_SETTINGS = {
    enabled: true,
    convertPasswordType: true,
    highlightProtected: false,
    disabledHosts: [],
    customSelectorsByHost: {}
  };

  const ATTR_ORIG_AUTOCOMPLETE = 'data-otp-guard-orig-ac';
  const ATTR_ORIG_TYPE = 'data-otp-guard-orig-type';
  const ATTR_GUARD = 'data-otp-guard';
  const ATTR_KIND = 'data-otp-guard-kind';
  const ATTR_REASON = 'data-otp-guard-reason';

  const MUTATE_WINDOW_MS = 2000;
  const MUTATE_MAX_COUNT = 8;

  let currentSettings = { ...DEFAULT_SETTINGS };
  let settingsLoaded = false;
  let scanScheduled = false;
  let lastReportedSignature = '';

  const rateLimitMap = new WeakMap();
  const originalHighlightMap = new WeakMap();
  const observedRoots = new WeakSet();
  const protectedInputs = new Set();

  let mutationObserver = null;

  // 点选模式状态
  let pickerActive = false;
  let pickerBannerEl = null;
  let pickerHoveredInput = null;
  let pickerHoveredOrig = null;

  function getHostKey() {
    if (location.hostname) return location.hostname.toLowerCase();
    if (location.protocol === 'file:') return 'local-file';
    return location.host || 'unknown';
  }

  function isSitePaused(settings) {
    if (!settings.enabled) return true;
    const host = getHostKey();
    const list = Array.isArray(settings.disabledHosts)
      ? settings.disabledHosts
      : [];
    return list.includes(host);
  }

  function canMutateInput(input) {
    const now = Date.now();
    let rec = rateLimitMap.get(input);
    if (!rec || now - rec.windowStart > MUTATE_WINDOW_MS) {
      rec = { windowStart: now, count: 1 };
      rateLimitMap.set(input, rec);
      return true;
    }
    if (rec.count >= MUTATE_MAX_COUNT) {
      return false;
    }
    rec.count += 1;
    return true;
  }

  function saveOriginalHighlight(input) {
    if (originalHighlightMap.has(input)) return;
    originalHighlightMap.set(input, {
      outline: input.style.outline || '',
      outlineOffset: input.style.outlineOffset || '',
      hasTitle: input.hasAttribute('title'),
      title: input.getAttribute('title') || ''
    });
  }

  function applyHighlight(input, reasonsText) {
    saveOriginalHighlight(input);
    input.style.outline = '2px dashed #16a34a';
    input.style.outlineOffset = '1px';
    const orig = originalHighlightMap.get(input);
    if (!orig.hasTitle) {
      input.setAttribute(
        'title',
        `OTP Guard 已保护此验证码框${reasonsText ? '（' + reasonsText + '）' : ''}`
      );
    }
  }

  function clearHighlight(input) {
    const orig = originalHighlightMap.get(input);
    if (!orig) return;
    input.style.outline = orig.outline;
    input.style.outlineOffset = orig.outlineOffset;
    if (!orig.hasTitle) {
      input.removeAttribute('title');
    } else {
      input.setAttribute('title', orig.title);
    }
    originalHighlightMap.delete(input);
  }

  function restoreInput(input) {
    clearHighlight(input);

    const origAc = input.getAttribute(ATTR_ORIG_AUTOCOMPLETE);
    if (origAc !== null) {
      if (origAc === '__NONE__') {
        input.removeAttribute('autocomplete');
      } else {
        input.setAttribute('autocomplete', origAc);
      }
      input.removeAttribute(ATTR_ORIG_AUTOCOMPLETE);
    }

    const origType = input.getAttribute(ATTR_ORIG_TYPE);
    if (origType === 'password' && input.type !== 'password') {
      try {
        input.setAttribute('type', 'password');
      } catch (_err) {
        // 忽略少数受限 DOM 环境异常
      }
    }
    input.removeAttribute(ATTR_ORIG_TYPE);

    input.removeAttribute(ATTR_GUARD);
    input.removeAttribute(ATTR_KIND);
    input.removeAttribute(ATTR_REASON);
    input.removeAttribute('data-1p-ignore');
    input.removeAttribute('data-lpignore');
    input.removeAttribute('data-bwignore');
    input.removeAttribute('data-form-type');
  }

  function restoreAllProtected() {
    for (const input of Array.from(protectedInputs)) {
      restoreInput(input);
    }
    protectedInputs.clear();
  }

  function convertPasswordToTextSafe(input) {
    const curType = String(input.getAttribute('type') || input.type || 'text')
      .trim()
      .toLowerCase();
    if (curType !== 'password') return false;

    if (!input.hasAttribute(ATTR_ORIG_TYPE)) {
      input.setAttribute(ATTR_ORIG_TYPE, 'password');
    }

    const isFocused = document.activeElement === input;
    let selStart = null;
    let selEnd = null;
    if (isFocused) {
      try {
        selStart = input.selectionStart;
        selEnd = input.selectionEnd;
      } catch (_err) {
        // 忽略
      }
    }

    input.setAttribute('type', 'text');
    if (String(input.type).toLowerCase() === 'password') {
      input.type = 'text';
    }

    if (isFocused && selStart !== null && selEnd !== null) {
      try {
        input.setSelectionRange(selStart, selEnd);
      } catch (_err) {
        // 忽略
      }
    }
    return true;
  }

  function protectInput(input, result) {
    const needsAc = input.getAttribute('autocomplete') !== 'one-time-code';
    const curType = String(input.getAttribute('type') || input.type || 'text')
      .trim()
      .toLowerCase();
    const shouldConvert =
      Boolean(currentSettings.convertPasswordType) &&
      result.allowTypeConversion &&
      curType === 'password';
    const shouldRestoreType =
      !currentSettings.convertPasswordType &&
      input.getAttribute(ATTR_ORIG_TYPE) === 'password' &&
      curType !== 'password';
    const needsMarker = input.getAttribute(ATTR_GUARD) !== '1';

    if (needsAc || shouldConvert || shouldRestoreType || needsMarker) {
      if (!canMutateInput(input)) {
        return;
      }
    }

    if (!input.hasAttribute(ATTR_ORIG_AUTOCOMPLETE)) {
      const existingAc = input.getAttribute('autocomplete');
      input.setAttribute(
        ATTR_ORIG_AUTOCOMPLETE,
        existingAc !== null ? existingAc : '__NONE__'
      );
    }

    if (needsAc) {
      input.setAttribute('autocomplete', 'one-time-code');
      try {
        input.autocomplete = 'one-time-code';
      } catch (_err) {
        // 忽略
      }
    }

    if (input.getAttribute('data-1p-ignore') !== 'true') {
      input.setAttribute('data-1p-ignore', 'true');
    }
    if (input.getAttribute('data-lpignore') !== 'true') {
      input.setAttribute('data-lpignore', 'true');
    }
    if (input.getAttribute('data-bwignore') !== 'true') {
      input.setAttribute('data-bwignore', 'true');
    }
    if (input.getAttribute('data-form-type') !== 'otp') {
      input.setAttribute('data-form-type', 'otp');
    }

    const reasonText = (result.reasons || []).join('；');
    input.setAttribute(ATTR_GUARD, '1');
    input.setAttribute(ATTR_KIND, result.kind || 'sms_or_otp');
    input.setAttribute(ATTR_REASON, reasonText);

    if (shouldConvert) {
      convertPasswordToTextSafe(input);
    } else if (shouldRestoreType) {
      try {
        input.setAttribute('type', 'password');
      } catch (_err) {
        // 忽略
      }
    }

    if (currentSettings.highlightProtected) {
      applyHighlight(input, reasonText);
    } else {
      clearHighlight(input);
    }

    protectedInputs.add(input);
  }

  function matchCustomSelectors(allInputs) {
    const matched = new Set();
    const host = getHostKey();
    const map = currentSettings.customSelectorsByHost || {};
    const selectors = Array.isArray(map[host]) ? map[host] : [];
    if (!selectors.length) return matched;

    for (let i = 0; i < selectors.length; i++) {
      const sel = selectors[i];
      if (!sel || typeof sel !== 'string') continue;

      // 普通文档内直接查询
      try {
        const nodes = document.querySelectorAll(sel);
        for (let j = 0; j < nodes.length; j++) {
          if (nodes[j].tagName === 'INPUT') matched.add(nodes[j]);
        }
      } catch (_err) {
        // 非法选择器忽略
      }

      // 同时在已收集的含 Shadow DOM 输入框内匹配
      for (let k = 0; k < allInputs.length; k++) {
        const inp = allInputs[k];
        try {
          if (typeof inp.matches === 'function' && inp.matches(sel)) {
            matched.add(inp);
          }
        } catch (_err) {
          // 忽略
        }
      }
    }
    return matched;
  }

  function attachObserversDeep(root) {
    if (!mutationObserver || !root) return;
    if (!observedRoots.has(root)) {
      observedRoots.add(root);
      try {
        mutationObserver.observe(root, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ['autocomplete', 'type']
        });
      } catch (_err) {
        // 忽略未就绪节点异常
      }
    }

    const elements = detector.collectElementsDeep(root);
    for (let i = 0; i < elements.length; i++) {
      const el = elements[i];
      if (el.shadowRoot && !observedRoots.has(el.shadowRoot)) {
        attachObserversDeep(el.shadowRoot);
      }
    }
  }

  function buildFieldReport(input, result) {
    return {
      labelPreview: result.labelPreview || '未命名输入框',
      kind: result.kind || 'sms_or_otp',
      reasons: Array.isArray(result.reasons) ? result.reasons : [],
      convertedType: input.getAttribute(ATTR_ORIG_TYPE) === 'password'
    };
  }

  function reportToBackground(paused, fields) {
    const payload = {
      type: 'FRAME_REPORT',
      hostname: getHostKey(),
      paused,
      isTopFrame: window.top === window,
      fields
    };
    const sig = JSON.stringify(payload);
    if (sig === lastReportedSignature) return;
    lastReportedSignature = sig;

    try {
      chrome.runtime.sendMessage(payload, () => {
        // 消费可能出现的 lastError（如服务工作者休眠重启过渡期）
        void chrome.runtime.lastError;
      });
    } catch (_err) {
      // 忽略扩展上下文失效
    }
  }

  function scanAndProtect() {
    scanScheduled = false;
    const rootNode = document.documentElement || document;
    if (!rootNode) return;

    attachObserversDeep(rootNode);

    const paused = isSitePaused(currentSettings);
    if (paused) {
      restoreAllProtected();
      reportToBackground(true, []);
      return;
    }

    const allInputs = detector.collectInputsDeep(rootNode);
    const manualInputs = matchCustomSelectors(allInputs);
    const activeFields = [];
    const nextProtectedSet = new Set();

    for (let i = 0; i < allInputs.length; i++) {
      const input = allInputs[i];
      if (!detector.isCandidateInput(input)) continue;

      let result;
      if (manualInputs.has(input)) {
        const meta = detector.extractInputMetadata(input);
        const preview =
          meta.placeholder ||
          meta.labelText ||
          meta.ariaLabel ||
          meta.name ||
          meta.id ||
          '手动标记输入框';
        result = {
          isOtp: true,
          score: 10,
          kind: 'manual',
          allowTypeConversion: true,
          reasons: ['用户手动点选规则'],
          labelPreview:
            preview.length > 26 ? preview.slice(0, 25) + '…' : preview
        };
      } else {
        result = detector.analyzeInput(input);
      }

      if (result.isOtp) {
        protectInput(input, result);
        nextProtectedSet.add(input);
        activeFields.push(buildFieldReport(input, result));
      } else if (protectedInputs.has(input)) {
        restoreInput(input);
      }
    }

    // 清理已从 DOM 移除或不再匹配的旧记录
    for (const oldInput of Array.from(protectedInputs)) {
      if (!nextProtectedSet.has(oldInput)) {
        protectedInputs.delete(oldInput);
      }
    }

    reportToBackground(false, activeFields);
  }

  function scheduleScan() {
    if (scanScheduled) return;
    scanScheduled = true;
    queueMicrotask(() => {
      if (settingsLoaded) {
        scanAndProtect();
      } else {
        scanScheduled = false;
      }
    });
  }

  // -------------------- 手动点选模式 --------------------

  function restorePickerHover() {
    if (pickerHoveredInput && pickerHoveredOrig) {
      pickerHoveredInput.style.outline = pickerHoveredOrig.outline;
      pickerHoveredInput.style.outlineOffset = pickerHoveredOrig.outlineOffset;
    }
    pickerHoveredInput = null;
    pickerHoveredOrig = null;
  }

  function stopPickerMode() {
    if (!pickerActive) return;
    pickerActive = false;
    restorePickerHover();

    if (pickerBannerEl && pickerBannerEl.parentNode) {
      pickerBannerEl.parentNode.removeChild(pickerBannerEl);
    }
    pickerBannerEl = null;

    document.removeEventListener('mousemove', onPickerMouseMove, true);
    document.removeEventListener('click', onPickerClick, true);
    document.removeEventListener('keydown', onPickerKeyDown, true);
  }

  function escapeCssIdent(str) {
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
      return CSS.escape(str);
    }
    return String(str).replace(/([^\w-])/g, '\\$1');
  }

  function escapeCssAttrValue(str) {
    return String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  }

  function buildUniqueSelector(input) {
    const id = input.getAttribute('id');
    if (id) {
      const sel = `#${escapeCssIdent(id)}`;
      try {
        if (document.querySelectorAll(sel).length === 1) return sel;
      } catch (_err) {
        // 继续尝试下一候选
      }
      return sel;
    }

    const name = input.getAttribute('name');
    if (name) {
      const sel = `input[name="${escapeCssAttrValue(name)}"]`;
      try {
        if (document.querySelectorAll(sel).length === 1) return sel;
      } catch (_err) {
        // 继续尝试
      }
    }

    const dataTestId =
      input.getAttribute('data-testid') ||
      input.getAttribute('data-test') ||
      input.getAttribute('data-qa');
    if (dataTestId) {
      const attrName = input.hasAttribute('data-testid')
        ? 'data-testid'
        : input.hasAttribute('data-test')
          ? 'data-test'
          : 'data-qa';
      const sel = `input[${attrName}="${escapeCssAttrValue(dataTestId)}"]`;
      try {
        if (document.querySelectorAll(sel).length === 1) return sel;
      } catch (_err) {
        // 继续尝试
      }
    }

    const placeholder = input.getAttribute('placeholder');
    if (placeholder) {
      const sel = `input[placeholder="${escapeCssAttrValue(placeholder)}"]`;
      try {
        if (document.querySelectorAll(sel).length === 1) return sel;
      } catch (_err) {
        // 继续尝试
      }
    }

    // 结构化短路径回退
    const segments = [];
    let cur = input;
    let depth = 0;
    while (cur && cur.nodeType === 1 && depth < 5) {
      const tag = cur.tagName.toLowerCase();
      if (tag === 'html' || tag === 'body') break;
      const curId = cur.getAttribute('id');
      if (curId && depth > 0) {
        segments.unshift(`#${escapeCssIdent(curId)}`);
        break;
      }
      let seg = tag;
      const parent = cur.parentElement;
      if (parent) {
        const sameTags = Array.from(parent.children).filter(
          (c) => c.tagName === cur.tagName
        );
        if (sameTags.length > 1) {
          const idx = sameTags.indexOf(cur) + 1;
          seg += `:nth-of-type(${idx})`;
        }
      }
      segments.unshift(seg);
      cur = parent;
      depth++;
    }
    return segments.join(' > ') || 'input';
  }

  function findInputFromEvent(e) {
    if (typeof e.composedPath === 'function') {
      const path = e.composedPath();
      for (let i = 0; i < path.length; i++) {
        const node = path[i];
        if (node && node.tagName === 'INPUT') {
          return node;
        }
      }
    }
    const target = e.target;
    return target && target.tagName === 'INPUT' ? target : null;
  }

  function onPickerMouseMove(e) {
    if (!pickerActive) return;
    const inp = findInputFromEvent(e);
    if (inp === pickerHoveredInput) return;

    restorePickerHover();
    if (inp && detector.isCandidateInput(inp)) {
      pickerHoveredInput = inp;
      pickerHoveredOrig = {
        outline: inp.style.outline || '',
        outlineOffset: inp.style.outlineOffset || ''
      };
      inp.style.outline = '2px solid #2563eb';
      inp.style.outlineOffset = '2px';
    }
  }

  function onPickerClick(e) {
    if (!pickerActive) return;
    if (pickerBannerEl && pickerBannerEl.contains(e.target)) {
      return;
    }

    const inp = findInputFromEvent(e);
    if (!inp || !detector.isCandidateInput(inp)) {
      return;
    }

    e.preventDefault();
    e.stopPropagation();
    if (typeof e.stopImmediatePropagation === 'function') {
      e.stopImmediatePropagation();
    }

    const selector = buildUniqueSelector(inp);
    const host = getHostKey();
    stopPickerMode();

    try {
      chrome.runtime.sendMessage({ type: 'PICKER_DONE' }, () => {
        void chrome.runtime.lastError;
      });
    } catch (_err) {
      // 忽略
    }

    chrome.storage.local.get(DEFAULT_SETTINGS, (data) => {
      const map = { ...(data.customSelectorsByHost || {}) };
      const prevList = Array.isArray(map[host]) ? map[host] : [];
      if (!prevList.includes(selector)) {
        map[host] = [...prevList, selector];
        chrome.storage.local.set({ customSelectorsByHost: map }, () => {
          currentSettings = { ...data, customSelectorsByHost: map };
          scanAndProtect();
        });
      } else {
        scanAndProtect();
      }
    });
  }

  function notifyPickerDone() {
    try {
      chrome.runtime.sendMessage({ type: 'PICKER_DONE' }, () => {
        void chrome.runtime.lastError;
      });
    } catch (_err) {
      // 忽略
    }
  }

  function onPickerKeyDown(e) {
    if (e.key === 'Escape') {
      e.preventDefault();
      stopPickerMode();
      notifyPickerDone();
    }
  }

  function startPickerMode() {
    if (pickerActive) return;
    pickerActive = true;

    if (window.top === window && document.body) {
      const banner = document.createElement('div');
      banner.id = 'otp-guard-picker-banner';
      banner.style.cssText = [
        'position:fixed',
        'top:12px',
        'left:50%',
        'transform:translateX(-50%)',
        'z-index:2147483647',
        'background:#0f172a',
        'color:#f8fafc',
        'padding:10px 16px',
        'border-radius:10px',
        'box-shadow:0 8px 24px rgba(0,0,0,0.28)',
        'font-family:system-ui,-apple-system,"Microsoft YaHei",sans-serif',
        'font-size:13px',
        'display:flex',
        'align-items:center',
        'gap:12px',
        'border:1px solid #334155'
      ].join(';');

      const labelSpan = document.createElement('span');
      labelSpan.textContent =
        'OTP Guard：请点击要标记为验证码的输入框（按 Esc 取消）';

      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.textContent = '取消';
      cancelBtn.style.cssText = [
        'background:#334155',
        'color:#ffffff',
        'border:none',
        'border-radius:6px',
        'padding:4px 10px',
        'font-size:12px',
        'cursor:pointer'
      ].join(';');
      cancelBtn.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        stopPickerMode();
        notifyPickerDone();
      });

      banner.appendChild(labelSpan);
      banner.appendChild(cancelBtn);
      document.body.appendChild(banner);
      pickerBannerEl = banner;
    }

    document.addEventListener('mousemove', onPickerMouseMove, true);
    document.addEventListener('click', onPickerClick, true);
    document.addEventListener('keydown', onPickerKeyDown, true);
  }

  // -------------------- 初始化与事件绑定 --------------------

  mutationObserver = new MutationObserver((mutations) => {
    if (!settingsLoaded) return;
    let shouldRescan = false;

    for (let i = 0; i < mutations.length; i++) {
      const m = mutations[i];
      if (m.type === 'childList') {
        if (m.addedNodes.length > 0 || m.removedNodes.length > 0) {
          shouldRescan = true;
          break;
        }
      } else if (m.type === 'attributes') {
        const target = m.target;
        if (target && target.tagName === 'INPUT') {
          // 仅当页面脚本试图改掉我们的保护属性时触发重扫
          if (
            m.attributeName === 'autocomplete' &&
            protectedInputs.has(target) &&
            target.getAttribute('autocomplete') !== 'one-time-code'
          ) {
            shouldRescan = true;
            break;
          }
          if (
            m.attributeName === 'type' &&
            protectedInputs.has(target) &&
            currentSettings.convertPasswordType &&
            String(target.getAttribute('type')).toLowerCase() === 'password'
          ) {
            shouldRescan = true;
            break;
          }
        }
      }
    }

    if (shouldRescan) {
      scheduleScan();
    }
  });

  chrome.storage.local.get(DEFAULT_SETTINGS, (data) => {
    currentSettings = { ...DEFAULT_SETTINGS, ...data };
    settingsLoaded = true;
    scanAndProtect();
  });

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'local') return;
    for (const key of Object.keys(changes)) {
      currentSettings[key] = changes[key].newValue;
    }
    settingsLoaded = true;
    scanAndProtect();
  });

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || !msg.type) return false;
    if (msg.type === 'START_PICKER') {
      startPickerMode();
      sendResponse({ ok: true });
      return false;
    }
    if (msg.type === 'STOP_PICKER') {
      stopPickerMode();
      sendResponse({ ok: true });
      return false;
    }
    if (msg.type === 'RESCAN') {
      scanAndProtect();
      sendResponse({ ok: true });
      return false;
    }
    if (msg.type === 'GET_FRAME_INFO') {
      const paused = isSitePaused(currentSettings);
      const fields = [];
      for (const inp of protectedInputs) {
        if (!document.contains(inp) && !inp.isConnected) continue;
        fields.push({
          labelPreview:
            inp.getAttribute('placeholder') ||
            inp.getAttribute('name') ||
            inp.getAttribute('id') ||
            '验证码框',
          kind: inp.getAttribute(ATTR_KIND) || 'sms_or_otp',
          reasons: (inp.getAttribute(ATTR_REASON) || '')
            .split('；')
            .filter(Boolean),
          convertedType: inp.getAttribute(ATTR_ORIG_TYPE) === 'password'
        });
      }
      sendResponse({
        hostname: getHostKey(),
        paused,
        isTopFrame: window.top === window,
        fields
      });
      return false;
    }
    return false;
  });

  document.addEventListener('DOMContentLoaded', () => {
    if (settingsLoaded) scanAndProtect();
  });

  window.addEventListener('load', () => {
    if (settingsLoaded) scanAndProtect();
  });

  document.addEventListener(
    'focusin',
    () => {
      if (settingsLoaded) scheduleScan();
    },
    true
  );

  document.addEventListener(
    'submit',
    () => {
      if (settingsLoaded) scanAndProtect();
    },
    true
  );
})();
