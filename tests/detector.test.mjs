import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const detector = require(path.join(ROOT_DIR, 'src', 'detector.js'));

/**
 * 轻量 DOM 节点桩：支持父子树、属性、文本收集、getRootNode 与 open ShadowRoot。
 */
class StubElement {
  constructor(tagName, attrs = {}, text = '') {
    this.nodeType = 1;
    this.tagName = tagName.toUpperCase();
    this._attrs = new Map();
    this.children = [];
    this.parentElement = null;
    this.parentNode = null;
    this.shadowRoot = null;
    this.disabled = false;
    this._ownText = text;

    for (const [k, v] of Object.entries(attrs)) {
      this.setAttribute(k, v);
    }
  }

  setAttribute(name, value) {
    const key = String(name).toLowerCase();
    this._attrs.set(key, String(value));
    if (key === 'disabled') this.disabled = true;
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }

  hasAttribute(name) {
    return this._attrs.has(String(name).toLowerCase());
  }

  get type() {
    return this.getAttribute('type') || (this.tagName === 'INPUT' ? 'text' : '');
  }

  get autocomplete() {
    return this.getAttribute('autocomplete') || '';
  }

  get inputMode() {
    return this.getAttribute('inputmode') || '';
  }

  get textContent() {
    let acc = this._ownText || '';
    for (const child of this.children) {
      acc += (acc && child.textContent ? ' ' : '') + child.textContent;
    }
    return acc;
  }

  get innerText() {
    return this.textContent;
  }

  appendChild(child) {
    child.parentElement = this.nodeType === 11 ? null : this;
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  attachShadow({ mode }) {
    if (mode !== 'open') {
      throw new Error('仅支持 open ShadowRoot 模拟');
    }
    const sr = new StubShadowRoot(this);
    this.shadowRoot = sr;
    return sr;
  }

  getRootNode() {
    let cur = this;
    while (cur.parentNode) {
      cur = cur.parentNode;
    }
    return cur;
  }
}

class StubShadowRoot {
  constructor(host) {
    this.nodeType = 11;
    this.tagName = '#SHADOW-ROOT';
    this.host = host;
    this.parentElement = null;
    this.parentNode = null;
    this.children = [];
  }

  appendChild(child) {
    child.parentElement = null;
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
}

function el(tag, attrs = {}, children = [], text = '') {
  const node = new StubElement(tag, attrs, text);
  for (const ch of children) {
    if (typeof ch === 'string') {
      node._ownText += (node._ownText ? ' ' : '') + ch;
    } else if (ch) {
      node.appendChild(ch);
    }
  }
  return node;
}

// =====================================================================
// 一、正样本识别测试
// =====================================================================

test('正样本：中文短信验证码且误设 type="password" + autocomplete="new-password"', () => {
  const input = el('input', {
    type: 'password',
    autocomplete: 'new-password',
    maxlength: '6',
    placeholder: '请输入短信验证码'
  });
  const form = el('div', {}, [input]);
  assert.ok(form);

  const res = detector.analyzeInput(input);
  assert.equal(res.isOtp, true);
  assert.equal(res.kind, 'sms_or_otp');
  assert.equal(res.allowTypeConversion, true);
});

test('正样本：驼峰英文命名（smsCode / verifyCodeInput / authCode）', () => {
  for (const attrs of [
    { name: 'smsCode', type: 'text' },
    { id: 'verifyCodeInput', type: 'tel' },
    { name: 'authCode', type: 'password' }
  ]) {
    const input = el('input', attrs);
    const res = detector.analyzeInput(input);
    assert.equal(res.isOtp, true, `期望识别为验证码: ${JSON.stringify(attrs)}`);
    assert.equal(res.allowTypeConversion, true);
  }
});

test('正样本：图形验证码（自身属性或邻近 img/换一张）', () => {
  const inputSelf = el('input', {
    type: 'text',
    placeholder: '请输入图形验证码',
    maxlength: '4'
  });
  const r1 = detector.analyzeInput(inputSelf);
  assert.equal(r1.isOtp, true);
  assert.equal(r1.kind, 'captcha');

  const inputNearby = el('input', { type: 'text', maxlength: '4' });
  const img = el('img', { alt: '验证码', src: 'captcha.png' });
  const btn = el('button', {}, [], '换一张');
  el('div', { class: 'row' }, [inputNearby, img, btn]);

  const r2 = detector.analyzeInput(inputNearby);
  assert.equal(r2.isOtp, true);
  assert.equal(r2.kind, 'captcha');
});

test('正样本：英文 2FA / TOTP / OTP / One-time password', () => {
  const cases = [
    { name: 'otp', type: 'text' },
    { id: 'totp_code', type: 'password' },
    { placeholder: 'Enter 2FA code', type: 'text' },
    { name: 'oneTimePassword', type: 'password' }
  ];
  for (const attrs of cases) {
    const input = el('input', attrs);
    const res = detector.analyzeInput(input);
    assert.equal(res.isOtp, true, `期望识别 2FA/OTP: ${JSON.stringify(attrs)}`);
  }
});

test('正样本：中文「动态密码 / 一次性密码」不被普通密码负规则误杀', () => {
  const input1 = el('input', {
    type: 'password',
    placeholder: '请输入手机动态密码'
  });
  const res1 = detector.analyzeInput(input1);
  assert.equal(res1.isOtp, true);
  assert.equal(res1.allowTypeConversion, true);

  const input2 = el('input', { type: 'password', maxlength: '6' });
  el('div', {}, [el('span', {}, [], '请输入动态密码'), input2]);
  const res2 = detector.analyzeInput(input2);
  assert.equal(res2.isOtp, true);
  assert.equal(res2.allowTypeConversion, true);

  const input3 = el('input', {
    type: 'password',
    'aria-label': '一次性密码'
  });
  assert.equal(detector.analyzeInput(input3).isOtp, true);
});

test('正样本：6 格与 4 格 maxlength="1" 分格 OTP 输入框组', () => {
  for (const count of [4, 6]) {
    const slots = [];
    for (let i = 0; i < count; i++) {
      slots.push(el('input', { type: 'text', maxlength: '1', inputmode: 'numeric' }));
    }
    el('div', { class: 'otp-slots' }, slots);
    for (const slot of slots) {
      const res = detector.analyzeInput(slot);
      assert.equal(res.isOtp, true);
      assert.equal(res.kind, 'split_otp');
      assert.equal(res.allowTypeConversion, true);
    }
  }
});

test('正样本：无关键词但 maxlength="6" 且紧邻「获取验证码」按钮', () => {
  const input = el('input', { type: 'text', maxlength: '6' });
  const btn = el('button', { type: 'button' }, [], '获取验证码');
  el('div', { class: 'sms-row' }, [input, btn]);

  const res = detector.analyzeInput(input);
  assert.equal(res.isOtp, true);
  assert.equal(res.allowTypeConversion, true);
});

test('正样本：Open Shadow DOM 内嵌验证码框可被递归发现并判定', () => {
  const host = el('div', { id: 'auth-widget' });
  const sr = host.attachShadow({ mode: 'open' });
  const label = el('label', { for: 'sr-otp' }, [], '两步验证码');
  const shadowInput = el('input', {
    id: 'sr-otp',
    type: 'password',
    maxlength: '6'
  });
  sr.appendChild(label);
  sr.appendChild(shadowInput);

  const pageRoot = el('div', {}, [host]);
  const found = detector.collectInputsDeep(pageRoot);
  assert.equal(found.length, 1);
  assert.equal(found[0], shadowInput);

  const res = detector.analyzeInput(found[0]);
  assert.equal(res.isOtp, true);
  assert.equal(res.allowTypeConversion, true);
});

// =====================================================================
// 二、负样本（零误伤红线）测试
// =====================================================================

test('负样本：普通登录密码框绝不误伤', () => {
  const input = el('input', {
    type: 'password',
    name: 'password',
    placeholder: '请输入登录密码'
  });
  assert.equal(detector.analyzeInput(input).isOtp, false);
});

test('负样本：6 位纯数字支付密码框绝不误伤', () => {
  const input = el('input', {
    type: 'password',
    maxlength: '6',
    inputmode: 'numeric',
    placeholder: '请输入6位支付密码'
  });
  const res = detector.analyzeInput(input);
  assert.equal(res.isOtp, false);
  assert.equal(res.allowTypeConversion, false);
});

test('负样本：6 格分格支付密码框绝不误伤', () => {
  const slots = [];
  for (let i = 0; i < 6; i++) {
    slots.push(el('input', { type: 'password', maxlength: '1' }));
  }
  const slotContainer = el('div', { class: 'six-grid' }, slots);
  el('div', { class: 'pay-modal' }, [
    el('p', {}, [], '请输入支付密码'),
    slotContainer
  ]);

  for (const slot of slots) {
    assert.equal(detector.analyzeInput(slot).isOtp, false);
  }
});

test('负样本：紧邻「获取验证码」按钮的手机号输入框绝不误判', () => {
  const phoneInput = el('input', {
    type: 'tel',
    maxlength: '11',
    placeholder: '请输入手机号'
  });
  const btn = el('button', { type: 'button' }, [], '获取验证码');
  el('div', { class: 'phone-row' }, [phoneInput, btn]);

  assert.equal(detector.analyzeInput(phoneInput).isOtp, false);
});

test('负样本：邮箱、用户名、银行卡号、CVV、邀请码、优惠码、邮编、搜索框全部不误判', () => {
  const negativeCases = [
    { type: 'text', name: 'email', placeholder: '请输入邮箱' },
    { type: 'text', name: 'username', placeholder: '请输入用户名' },
    { type: 'text', name: 'cardNumber', placeholder: '银行卡号' },
    { type: 'text', name: 'cvv', maxlength: '3', placeholder: '安全码 CVV' },
    { type: 'text', name: 'inviteCode', maxlength: '6', placeholder: '请输入邀请码' },
    { type: 'text', name: 'promoCode', maxlength: '8', placeholder: '请输入优惠码' },
    { type: 'text', name: 'zipCode', maxlength: '6', placeholder: '邮政编码' },
    { type: 'search', name: 'query', placeholder: '搜索商品' }
  ];

  for (const attrs of negativeCases) {
    const input = el('input', attrs);
    const res = detector.analyzeInput(input);
    assert.equal(res.isOtp, false, `不应误判为验证码: ${JSON.stringify(attrs)}`);
  }
});

// =====================================================================
// 三、静态合规与产物校验测试
// =====================================================================

test('静态合规：manifest.json 符合 MV3 最小权限要求且引用文件完整存在', () => {
  const manifestPath = path.join(ROOT_DIR, 'manifest.json');
  const raw = fs.readFileSync(manifestPath, 'utf8');
  const manifest = JSON.parse(raw);

  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ['storage', 'activeTab']);
  assert.equal(manifest.host_permissions, undefined);

  const referencedFiles = [
    manifest.background?.service_worker,
    manifest.action?.default_popup,
    ...Object.values(manifest.icons || {}),
    ...Object.values(manifest.action?.default_icon || {}),
    ...(manifest.content_scripts || []).flatMap((cs) => cs.js || [])
  ].filter(Boolean);

  for (const rel of referencedFiles) {
    const abs = path.join(ROOT_DIR, rel);
    assert.ok(fs.existsSync(abs), `缺少 manifest 引用的文件: ${rel}`);
  }
});

test('静态合规：源码中严禁出现联网请求或 http(s) 外链', () => {
  const sourceFiles = [
    'src/detector.js',
    'src/content.js',
    'src/background.js',
    'popup/popup.html',
    'popup/popup.css',
    'popup/popup.js',
    'test-fixture.html'
  ];

  const forbiddenPatterns = [
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bWebSocket\b/,
    /https?:\/\//i
  ];

  for (const rel of sourceFiles) {
    const content = fs.readFileSync(path.join(ROOT_DIR, rel), 'utf8');
    for (const re of forbiddenPatterns) {
      assert.equal(
        re.test(content),
        false,
        `文件 ${rel} 命中禁止的联网/外链模式: ${re}`
      );
    }
  }
});

test('产物校验：三个 PNG 图标魔数头与 IHDR 尺寸精确匹配', () => {
  const expected = [
    { file: 'icons/icon16.png', size: 16 },
    { file: 'icons/icon48.png', size: 48 },
    { file: 'icons/icon128.png', size: 128 }
  ];
  const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  for (const item of expected) {
    const buf = fs.readFileSync(path.join(ROOT_DIR, item.file));
    assert.ok(buf.length > 32, `${item.file} 文件过小`);
    assert.ok(buf.subarray(0, 8).equals(pngMagic), `${item.file} PNG 魔数头无效`);
    assert.equal(buf.subarray(12, 16).toString('ascii'), 'IHDR');
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    assert.equal(width, item.size, `${item.file} 宽度应为 ${item.size}`);
    assert.equal(height, item.size, `${item.file} 高度应为 ${item.size}`);
  }
});
