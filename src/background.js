/**
 * OTP Guard MV3 后台服务脚本：汇总各标签页与子框架的保护状态并更新扩展徽标。
 */
'use strict';

const DEFAULT_SETTINGS = {
  enabled: true,
  convertPasswordType: true,
  highlightProtected: false,
  disabledHosts: [],
  customSelectorsByHost: {}
};

const SUPPORTED_PROTOCOLS = new Set(['http:', 'https:', 'file:']);

// Map<tabId, Map<frameId, { hostname, paused, isTopFrame, fields }>>
const tabReports = new Map();

function isSupportedPageUrl(url) {
  if (!url || typeof url !== 'string') return false;
  try {
    const parsed = new URL(url);
    return SUPPORTED_PROTOCOLS.has(parsed.protocol);
  } catch (_err) {
    return false;
  }
}

function parseHostnameFromUrl(url) {
  if (!url || typeof url !== 'string') return '';
  if (url.startsWith('file://')) return 'local-file';
  try {
    const parsed = new URL(url);
    return (parsed.hostname || '').toLowerCase();
  } catch (_err) {
    return '';
  }
}

function computeTabSummary(tabId, fallbackUrl) {
  const frameMap = tabReports.get(tabId);
  const supported = fallbackUrl ? isSupportedPageUrl(fallbackUrl) : Boolean(frameMap);

  if (!frameMap || frameMap.size === 0) {
    return {
      supported,
      hostname: parseHostnameFromUrl(fallbackUrl),
      paused: false,
      totalCount: 0,
      fields: [],
      hasReport: false
    };
  }

  let topHostname = '';
  let topPaused = false;
  let anyPaused = false;
  const aggregatedFields = [];

  for (const [, report] of frameMap.entries()) {
    if (report.isTopFrame) {
      topHostname = report.hostname || '';
      topPaused = Boolean(report.paused);
    }
    if (report.paused) {
      anyPaused = true;
    }
    const list = Array.isArray(report.fields) ? report.fields : [];
    for (let i = 0; i < list.length; i++) {
      aggregatedFields.push({
        labelPreview: list[i].labelPreview || '未命名输入框',
        kind: list[i].kind || 'sms_or_otp',
        reasons: Array.isArray(list[i].reasons) ? list[i].reasons : [],
        convertedType: Boolean(list[i].convertedType),
        inIframe: !report.isTopFrame
      });
    }
  }

  const hostname = topHostname || parseHostnameFromUrl(fallbackUrl);
  const paused = topHostname ? topPaused : anyPaused;

  return {
    supported,
    hostname,
    paused,
    totalCount: aggregatedFields.length,
    fields: aggregatedFields,
    hasReport: true
  };
}

function updateBadge(tabId) {
  const summary = computeTabSummary(tabId, '');
  let text = '';
  let color = '#16a34a';

  if (summary.paused) {
    text = 'OFF';
    color = '#64748b';
  } else if (summary.totalCount > 0) {
    text = summary.totalCount > 99 ? '99+' : String(summary.totalCount);
    color = '#16a34a';
  }

  chrome.action.setBadgeText({ tabId, text }, () => {
    void chrome.runtime.lastError;
  });
  if (text) {
    chrome.action.setBadgeBackgroundColor({ tabId, color }, () => {
      void chrome.runtime.lastError;
    });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get(null, (existing) => {
    const patch = {};
    for (const [key, val] of Object.entries(DEFAULT_SETTINGS)) {
      if (!(key in existing)) {
        patch[key] = val;
      }
    }
    if (Object.keys(patch).length > 0) {
      chrome.storage.local.set(patch);
    }
  });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabReports.delete(tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo && changeInfo.status === 'loading') {
    tabReports.delete(tabId);
    chrome.action.setBadgeText({ tabId, text: '' }, () => {
      void chrome.runtime.lastError;
    });
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return false;

  if (msg.type === 'FRAME_REPORT') {
    const tabId = sender && sender.tab ? sender.tab.id : undefined;
    const frameId = typeof sender.frameId === 'number' ? sender.frameId : 0;
    if (typeof tabId !== 'number' || tabId < 0) return false;

    let frameMap = tabReports.get(tabId);
    if (!frameMap) {
      frameMap = new Map();
      tabReports.set(tabId, frameMap);
    }

    frameMap.set(frameId, {
      hostname: String(msg.hostname || '').toLowerCase(),
      paused: Boolean(msg.paused),
      isTopFrame: Boolean(msg.isTopFrame),
      fields: Array.isArray(msg.fields) ? msg.fields : []
    });

    updateBadge(tabId);
    return false;
  }

  if (msg.type === 'PICKER_DONE') {
    const tabId = sender && sender.tab ? sender.tab.id : undefined;
    if (typeof tabId === 'number' && tabId >= 0) {
      chrome.tabs.sendMessage(tabId, { type: 'STOP_PICKER' }, () => {
        void chrome.runtime.lastError;
      });
    }
    return false;
  }

  if (msg.type === 'GET_TAB_SUMMARY') {
    const tabId = msg.tabId;
    const tabUrl = msg.tabUrl || '';
    if (typeof tabId !== 'number' || tabId < 0) {
      sendResponse({
        supported: false,
        hostname: '',
        paused: false,
        totalCount: 0,
        fields: [],
        hasReport: false
      });
      return false;
    }

    const summary = computeTabSummary(tabId, tabUrl);
    sendResponse(summary);
    return false;
  }

  return false;
});
