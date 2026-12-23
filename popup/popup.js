/**
 * OTP Guard 弹窗交互脚本：展示当前页拦截摘要、开关设置、手动点选与单站规则管理。
 */
(function () {
  'use strict';

  const DEFAULT_SETTINGS = {
    enabled: true,
    convertPasswordType: true,
    highlightProtected: false,
    disabledHosts: [],
    customSelectorsByHost: {}
  };

  const KIND_LABELS = {
    sms_or_otp: '短信 / 动态码',
    captcha: '图形验证码',
    split_otp: '分格验证码',
    manual: '手动规则'
  };

  const SUPPORTED_PROTOCOLS = new Set(['http:', 'https:', 'file:']);
  const CHROME_PASSWORD_SETTINGS_URL = 'chrome://password-manager/settings';

  const elStatusPill = document.getElementById('statusPill');
  const elHostBadge = document.getElementById('hostBadge');
  const elProtectedCount = document.getElementById('protectedCount');
  const elMetricHint = document.getElementById('metricHint');

  const elToggleEnabled = document.getElementById('toggleEnabled');
  const elToggleSitePaused = document.getElementById('toggleSitePaused');
  const elToggleConvertType = document.getElementById('toggleConvertType');
  const elToggleHighlight = document.getElementById('toggleHighlight');

  const elBtnStartPicker = document.getElementById('btnStartPicker');
  const elBtnCopySettingsUrl = document.getElementById('btnCopySettingsUrl');
  const elBtnRescan = document.getElementById('btnRescan');
  const elToastMsg = document.getElementById('toastMsg');

  const elFieldsList = document.getElementById('fieldsList');
  const elManualRulesSection = document.getElementById('manualRulesSection');
  const elManualRulesList = document.getElementById('manualRulesList');

  let activeTabId = -1;
  let activeTabUrl = '';
  let activeHostname = '';
  let pageSupported = false;
  let currentSettings = { ...DEFAULT_SETTINGS };
  let toastTimer = null;

  function showToast(text, isError) {
    if (toastTimer) clearTimeout(toastTimer);
    elToastMsg.textContent = text;
    elToastMsg.className = isError ? 'toast toast-error' : 'toast';
    elToastMsg.hidden = false;
    toastTimer = setTimeout(() => {
      elToastMsg.hidden = true;
    }, 3200);
  }

  function analyzeUrl(url) {
    if (!url || typeof url !== 'string') {
      return { supported: false, hostname: '' };
    }
    try {
      const parsed = new URL(url);
      const supported = SUPPORTED_PROTOCOLS.has(parsed.protocol);
      const hostname =
        parsed.protocol === 'file:'
          ? 'local-file'
          : (parsed.hostname || '').toLowerCase();
      return { supported, hostname };
    } catch (_err) {
      return { supported: false, hostname: '' };
    }
  }

  function sendTabMessage(tabId, message) {
    return new Promise((resolve) => {
      if (typeof tabId !== 'number' || tabId < 0) {
        resolve({ ok: false, response: null });
        return;
      }
      chrome.tabs.sendMessage(tabId, message, (res) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, response: null });
          return;
        }
        resolve({ ok: true, response: res || null });
      });
    });
  }

  function sendRuntimeMessage(message) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(message, (res) => {
        if (chrome.runtime.lastError) {
          resolve(null);
          return;
        }
        resolve(res || null);
      });
    });
  }

  function renderFields(fields, supported, hasContentScript) {
    elFieldsList.innerHTML = '';

    if (!supported) {
      const div = document.createElement('div');
      div.className = 'empty-tip';
      div.textContent = '浏览器内置页面不支持注入保护脚本';
      elFieldsList.appendChild(div);
      return;
    }

    if (!hasContentScript && (!fields || fields.length === 0)) {
      const div = document.createElement('div');
      div.className = 'empty-tip';
      div.textContent =
        activeTabUrl.startsWith('file:')
          ? '如未生效，请在扩展详情页开启「允许访问文件网址」后刷新页面'
          : '若该页面在安装前已打开，请刷新网页后即可开始检测';
      elFieldsList.appendChild(div);
      return;
    }

    if (!fields || fields.length === 0) {
      const div = document.createElement('div');
      div.className = 'empty-tip';
      div.textContent = '当前页面暂未检测到验证码输入框';
      elFieldsList.appendChild(div);
      return;
    }

    for (let i = 0; i < fields.length; i++) {
      const field = fields[i];
      const item = document.createElement('div');
      item.className = 'field-item';

      const top = document.createElement('div');
      top.className = 'field-top';

      const nameEl = document.createElement('span');
      nameEl.className = 'field-name';
      nameEl.textContent = field.labelPreview || '未命名输入框';
      nameEl.title = field.labelPreview || '';

      const tagsEl = document.createElement('div');
      tagsEl.className = 'field-tags';

      const kindTag = document.createElement('span');
      kindTag.className = 'tag tag-kind';
      kindTag.textContent = KIND_LABELS[field.kind] || '验证码';
      tagsEl.appendChild(kindTag);

      if (field.convertedType) {
        const plainTag = document.createElement('span');
        plainTag.className = 'tag tag-plain';
        plainTag.textContent = '已转明文';
        tagsEl.appendChild(plainTag);
      }

      if (field.inIframe) {
        const frameTag = document.createElement('span');
        frameTag.className = 'tag tag-frame';
        frameTag.textContent = '子框架';
        tagsEl.appendChild(frameTag);
      }

      top.appendChild(nameEl);
      top.appendChild(tagsEl);

      const reasonsEl = document.createElement('div');
      reasonsEl.className = 'field-reasons';
      const reasons =
        Array.isArray(field.reasons) && field.reasons.length > 0
          ? field.reasons.join('；')
          : '已注入 one-time-code 保护属性';
      reasonsEl.textContent = reasons;

      item.appendChild(top);
      item.appendChild(reasonsEl);
      elFieldsList.appendChild(item);
    }
  }

  function renderManualRules(hostname) {
    const map = currentSettings.customSelectorsByHost || {};
    const rules = hostname && Array.isArray(map[hostname]) ? map[hostname] : [];

    elManualRulesList.innerHTML = '';
    if (!hostname || rules.length === 0) {
      elManualRulesSection.hidden = true;
      return;
    }

    elManualRulesSection.hidden = false;
    for (let i = 0; i < rules.length; i++) {
      const selector = rules[i];
      const row = document.createElement('div');
      row.className = 'rule-item';

      const code = document.createElement('span');
      code.className = 'rule-selector';
      code.textContent = selector;
      code.title = selector;

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'rule-del-btn';
      delBtn.textContent = '删除';
      delBtn.addEventListener('click', () => {
        removeManualRule(hostname, selector);
      });

      row.appendChild(code);
      row.appendChild(delBtn);
      elManualRulesList.appendChild(row);
    }
  }

  function renderHeaderAndControls(summary) {
    const disabledList = Array.isArray(currentSettings.disabledHosts)
      ? currentSettings.disabledHosts
      : [];
    const sitePaused =
      Boolean(activeHostname) && disabledList.includes(activeHostname);
    const effectivePaused = !currentSettings.enabled || sitePaused;

    elToggleEnabled.checked = Boolean(currentSettings.enabled);
    elToggleConvertType.checked = Boolean(currentSettings.convertPasswordType);
    elToggleHighlight.checked = Boolean(currentSettings.highlightProtected);
    elToggleSitePaused.checked = sitePaused;
    elToggleSitePaused.disabled = !pageSupported || !activeHostname;

    elBtnStartPicker.disabled = !pageSupported || effectivePaused;
    elBtnRescan.disabled = !pageSupported;

    if (!pageSupported) {
      elStatusPill.textContent = '仅支持网页';
      elStatusPill.className = 'pill pill-unsupported';
      elHostBadge.textContent = '浏览器内置页';
      elHostBadge.title = activeTabUrl || '';
      elProtectedCount.textContent = '0';
      elMetricHint.textContent = '请在普通网页或登录页面中使用';
      return;
    }

    elHostBadge.textContent =
      activeHostname === 'local-file' ? '本地文件 (file://)' : activeHostname || '当前网页';
    elHostBadge.title = activeHostname || '';

    if (effectivePaused) {
      elStatusPill.textContent = '已暂停';
      elStatusPill.className = 'pill pill-paused';
      elProtectedCount.textContent = '0';
      elMetricHint.textContent = !currentSettings.enabled
        ? '全局保护已关闭'
        : '已在此网站暂停保护';
    } else {
      elStatusPill.textContent = '保护中';
      elStatusPill.className = 'pill pill-active';
      const count = summary ? summary.totalCount : 0;
      elProtectedCount.textContent = String(count);
      elMetricHint.textContent =
        count > 0
          ? '已自动阻断 Chrome 密码保存提示'
          : '已就绪，发现验证码框将自动拦截';
    }
  }

  async function refreshSummary() {
    let summary = await sendRuntimeMessage({
      type: 'GET_TAB_SUMMARY',
      tabId: activeTabId,
      tabUrl: activeTabUrl
    });

    let hasContentScript = Boolean(summary && summary.hasReport);

    if (pageSupported && !hasContentScript && activeTabId >= 0) {
      const rescanRes = await sendTabMessage(activeTabId, { type: 'RESCAN' });
      if (rescanRes.ok) {
        hasContentScript = true;
        await new Promise((r) => setTimeout(r, 80));
        summary = await sendRuntimeMessage({
          type: 'GET_TAB_SUMMARY',
          tabId: activeTabId,
          tabUrl: activeTabUrl
        });
      }
    }

    if (summary && summary.hostname && !activeHostname) {
      activeHostname = summary.hostname;
    }

    renderHeaderAndControls(summary);
    renderFields(summary ? summary.fields : [], pageSupported, hasContentScript);
    renderManualRules(activeHostname);
  }

  function updateSetting(patch, afterSave) {
    currentSettings = { ...currentSettings, ...patch };
    chrome.storage.local.set(patch, () => {
      if (typeof afterSave === 'function') afterSave();
    });
  }

  function removeManualRule(hostname, selector) {
    const map = { ...(currentSettings.customSelectorsByHost || {}) };
    const list = Array.isArray(map[hostname]) ? map[hostname] : [];
    const nextList = list.filter((s) => s !== selector);
    if (nextList.length > 0) {
      map[hostname] = nextList;
    } else {
      delete map[hostname];
    }
    updateSetting({ customSelectorsByHost: map }, () => {
      sendTabMessage(activeTabId, { type: 'RESCAN' }).then(() => {
        setTimeout(refreshSummary, 80);
      });
    });
  }

  async function copyPasswordSettingsUrl() {
    let copied = false;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(CHROME_PASSWORD_SETTINGS_URL);
        copied = true;
      } catch (_err) {
        copied = false;
      }
    }

    if (!copied) {
      const ta = document.createElement('textarea');
      ta.value = CHROME_PASSWORD_SETTINGS_URL;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try {
        copied = document.execCommand('copy');
      } catch (_err) {
        copied = false;
      }
      document.body.removeChild(ta);
    }

    if (copied) {
      showToast(
        `已复制 ${CHROME_PASSWORD_SETTINGS_URL}，可粘贴到地址栏管理“永不保存”或删除旧误存记录`,
        false
      );
    } else {
      showToast(`请手动打开：${CHROME_PASSWORD_SETTINGS_URL}`, true);
    }
  }

  function bindEvents() {
    elToggleEnabled.addEventListener('change', () => {
      updateSetting({ enabled: elToggleEnabled.checked }, () => {
        setTimeout(refreshSummary, 80);
      });
    });

    elToggleConvertType.addEventListener('change', () => {
      updateSetting({ convertPasswordType: elToggleConvertType.checked }, () => {
        setTimeout(refreshSummary, 80);
      });
    });

    elToggleHighlight.addEventListener('change', () => {
      updateSetting({ highlightProtected: elToggleHighlight.checked }, () => {
        setTimeout(refreshSummary, 80);
      });
    });

    elToggleSitePaused.addEventListener('change', () => {
      if (!activeHostname) return;
      const list = Array.isArray(currentSettings.disabledHosts)
        ? [...currentSettings.disabledHosts]
        : [];
      const set = new Set(list);
      if (elToggleSitePaused.checked) {
        set.add(activeHostname);
      } else {
        set.delete(activeHostname);
      }
      updateSetting({ disabledHosts: Array.from(set) }, () => {
        setTimeout(refreshSummary, 80);
      });
    });

    elBtnStartPicker.addEventListener('click', async () => {
      if (!pageSupported || activeTabId < 0) return;
      const res = await sendTabMessage(activeTabId, { type: 'START_PICKER' });
      if (res.ok) {
        window.close();
      } else {
        showToast('无法连接当前页面，请刷新网页后再试', true);
      }
    });

    elBtnCopySettingsUrl.addEventListener('click', copyPasswordSettingsUrl);

    elBtnRescan.addEventListener('click', async () => {
      if (!pageSupported || activeTabId < 0) return;
      const res = await sendTabMessage(activeTabId, { type: 'RESCAN' });
      if (res.ok) {
        setTimeout(refreshSummary, 80);
        showToast('已完成重新扫描', false);
      } else {
        showToast('当前页面尚未加载内容脚本，请刷新页面后再试', true);
      }
    });
  }

  function init() {
    bindEvents();

    chrome.storage.local.get(DEFAULT_SETTINGS, (settings) => {
      currentSettings = { ...DEFAULT_SETTINGS, ...settings };

      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        const tab = tabs && tabs[0] ? tabs[0] : null;
        if (tab) {
          activeTabId = typeof tab.id === 'number' ? tab.id : -1;
          activeTabUrl = tab.url || '';
          const parsed = analyzeUrl(activeTabUrl);
          pageSupported = parsed.supported;
          activeHostname = parsed.hostname;
        }
        refreshSummary();
      });
    });
  }

  document.addEventListener('DOMContentLoaded', init);
})();
